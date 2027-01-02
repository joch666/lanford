use std::{borrow::Cow, future::Future, net::Ipv4Addr, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::either::Either;

use crate::{
    Config, Decision, Inbound, Target,
    config::{Level, Protocol},
    connections::{Connection, Metered, Route},
    control, http,
    runtime::{Runtime, Snapshot},
    socks,
    target::Host,
};

const HANDSHAKE: Duration = Duration::from_secs(10);
const DIAL: Duration = Duration::from_secs(10);
const DRAIN: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Proxy {
    runtime: Arc<Runtime>,
    capacity: Arc<Semaphore>,
}

impl Proxy {
    pub fn new(config: Config) -> Self {
        Self {
            runtime: Arc::new(Runtime::new(config)),
            capacity: Arc::new(Semaphore::new(16384)),
        }
    }

    /// Bind all ports before serving any of them. A partial startup is an error.
    pub async fn run(self, stop: impl Future<Output = ()>) -> Result<()> {
        let mut listeners = Vec::new();
        let (ports, controller) = {
            let snapshot = self.runtime.active.load();
            (
                snapshot.config.listeners.clone(),
                snapshot.config.controller.clone(),
            )
        };
        for (kind, port) in ports {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
                .await
                .with_context(|| format!("cannot listen on 127.0.0.1:{port}"))?;
            listeners.push((kind, listener));
        }
        let (shutdown, _) = watch::channel(false);
        let mut tasks = JoinSet::new();
        if let Some(controller) = controller {
            let listener = TcpListener::bind(controller.address)
                .await
                .with_context(|| {
                    format!("cannot listen on control address {}", controller.address)
                })?;
            eprintln!("Controller on {}", listener.local_addr()?);
            tasks.spawn(control::serve(
                listener,
                self.runtime.clone(),
                controller,
                shutdown.subscribe(),
            ));
        }
        for (kind, listener) in listeners {
            eprintln!("Listening on {} ({kind:?})", listener.local_addr()?);
            let mut signal = shutdown.subscribe();
            let proxy = self.clone();
            tasks.spawn(async move {
                proxy
                    .serve(listener, kind, async move {
                        let _ = signal.changed().await;
                    })
                    .await
            });
        }
        tokio::select! {
            _ = stop => {}
            result = tasks.join_next() => {
                let joined = result.context("no listeners")?;
                joined.context("listener task failed")??;
                bail!("listener exited unexpectedly");
            }
        }
        shutdown.send_replace(true);
        while let Some(result) = tasks.join_next().await {
            result??;
        }
        Ok(())
    }

    pub async fn serve(
        &self,
        listener: TcpListener,
        kind: Inbound,
        stop: impl Future<Output = ()>,
    ) -> Result<()> {
        ensure!(
            listener.local_addr()?.ip().is_loopback(),
            "only loopback listeners are supported"
        );
        let mut sessions = JoinSet::new();
        tokio::pin!(stop);
        loop {
            tokio::select! {
                _ = &mut stop => break,
                Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                    if let Err(error) = result {
                        eprintln!("session task failed: {error}");
                    }
                }
                incoming = listener.accept() => {
                    let (client, _) = match incoming {
                        Ok(pair) => pair,
                        Err(err) => {
                            eprintln!("accept failed: {err}");
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = self.capacity.clone().try_acquire_owned() else {
                        continue;
                    };
                    let runtime = self.runtime.clone();
                    sessions.spawn(async move {
                        let _permit = permit;
                        // Client and upstream failures are isolated to their session.
                        if session(client, kind, &runtime).await.is_err() {
                            runtime.log(Level::Warning, "session failed");
                        }
                    });
                }
            }
        }
        drop(listener);
        let _ = timeout(DRAIN, async {
            while sessions.join_next().await.is_some() {}
        })
        .await;
        sessions.shutdown().await;
        Ok(())
    }
}

async fn session(mut client: TcpStream, kind: Inbound, runtime: &Arc<Runtime>) -> Result<()> {
    client.set_nodelay(true)?;
    let (is_socks, request, early) = timeout(HANDSHAKE, async {
        let mut input = BufReader::with_capacity(512, &mut client);
        let first = input.read_u8().await?;
        let is_socks = first == 5;
        match (kind, is_socks) {
            (Inbound::Http, true) | (Inbound::Socks5, false) => bail!("unexpected protocol"),
            (_, true) => {
                let target = socks::accept(&mut input).await?;
                Ok((true, target, input.buffer().to_vec()))
            }
            (_, false) => match http::accept(input, first).await {
                Ok((target, early)) => Ok((false, socks::Request::Connect(target), early)),
                Err(err) => {
                    client
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                        .await?;
                    Err(err)
                }
            },
        }
    })
    .await??;

    let target = match request {
        socks::Request::Connect(target) => target,
        socks::Request::Associate(source) => {
            ensure!(early.is_empty(), "unexpected UDP control data");
            return Box::pin(crate::udp::associate(client, source, runtime.clone())).await;
        }
    };

    // Pin one version across DNS and dialing, then release its entire rule set.
    let dial = {
        let snapshot = runtime.active.load_full();
        timeout(DIAL, connect(&snapshot, &target)).await
    };
    let (status, line) = match &dial {
        Ok(Ok(Some(_))) => (0, "HTTP/1.1 200 Connection Established\r\n\r\n"),
        Ok(Ok(None)) => {
            runtime.log(Level::Info, "connection rejected by policy");
            (2, "HTTP/1.1 403 Forbidden\r\n\r\n")
        }
        Ok(Err(_)) => (1, "HTTP/1.1 502 Bad Gateway\r\n\r\n"),
        Err(_) => (6, "HTTP/1.1 504 Gateway Timeout\r\n\r\n"),
    };
    if is_socks {
        socks::reply(&mut client, status).await?;
    } else {
        client.write_all(line.as_bytes()).await?;
    }
    if let Some((upstream, route)) = dial?? {
        if let Some(route) = route {
            let kind = if is_socks { "Socks5" } else { "HTTP" };
            let entry =
                runtime
                    .connections
                    .register(route, client.peer_addr()?, target, kind, "tcp");
            runtime.log(Level::Debug, "tunnel opened");
            tokio::select! {
                result = relay(client, upstream, early, Some(&entry.conn)) => result?,
                _ = entry.conn.cancel.notified() => (),
            }
            runtime.log(Level::Debug, "tunnel closed");
        } else {
            relay(client, upstream, early, None).await?;
        }
    }
    Ok(())
}

async fn relay(
    mut client: TcpStream,
    upstream: Upstream,
    early: Vec<u8>,
    conn: Option<&Connection>,
) -> Result<()> {
    // Borrow the plain TCP halves even when metering is enabled. Only the
    // encrypted stream needs Tokio's generic synchronized split.
    match upstream {
        Either::Left(mut stream) => {
            let (reader, writer) = stream.split();
            pump(&mut client, reader, writer, early, conn).await
        }
        Either::Right(stream) => {
            let (reader, writer) = tokio::io::split(stream);
            pump(&mut client, reader, writer, early, conn).await
        }
    }
}

async fn pump(
    client: &mut TcpStream,
    reader: impl AsyncRead + Unpin,
    writer: impl AsyncWrite + Unpin,
    early: Vec<u8>,
    conn: Option<&Connection>,
) -> Result<()> {
    let upstream_rx = Metered {
        stream: reader,
        conn,
    };
    let mut upstream_tx = Metered {
        stream: writer,
        conn,
    };
    if !early.is_empty() {
        timeout(DIAL, upstream_tx.write_all(&early)).await??;
    }
    drop(early);
    let (client_rx, client_tx) = client.split();
    tokio::try_join!(
        transfer(client_rx, upstream_tx),
        transfer(upstream_rx, client_tx)
    )?;
    Ok(())
}

// The scratch space belongs to one worker and never crosses a suspension.
// Only an unwritten tail needs to stay with a backpressured connection.
thread_local! {
    static SCRATCH: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0; 64 * 1024]);
}

async fn transfer(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
) -> std::io::Result<()> {
    use std::{
        future::poll_fn,
        io,
        pin::Pin,
        task::{Poll, ready},
    };
    use tokio::io::ReadBuf;
    loop {
        let tail = poll_fn(|cx| {
            SCRATCH.with_borrow_mut(|scratch| {
                loop {
                    let mut input = ReadBuf::new(scratch);
                    ready!(Pin::new(&mut reader).poll_read(cx, &mut input))?;
                    let mut bytes = input.filled();
                    if bytes.is_empty() {
                        return Poll::Ready(Ok::<_, io::Error>(None));
                    }
                    // Short writes are common with encrypted frames. Keep writing
                    // in place until the socket or Tokio's cooperative budget stalls.
                    while !bytes.is_empty() {
                        match Pin::new(&mut writer).poll_write(cx, bytes) {
                            Poll::Pending => return Poll::Ready(Ok(Some(bytes.to_vec()))),
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                            }
                            Poll::Ready(result) => bytes = &bytes[result?..],
                        }
                    }
                }
            })
        })
        .await?;
        match tail {
            None => return writer.shutdown().await,
            Some(bytes) => writer.write_all(&bytes).await?,
        }
    }
}

type Upstream = Either<TcpStream, Box<shadowsocks::ProxyClientStream<TcpStream>>>;

/// A single decision shared by both transports. If an IP rule caused DNS,
/// keep that exact address through the dial instead of resolving it twice.
pub(crate) struct Plan<'a> {
    pub destination: Cow<'a, Target>,
    pub outbound: &'a str,
    pub route: Option<Route>,
}

pub(crate) async fn resolve<'a>(
    snapshot: &'a Snapshot,
    target: &'a Target,
) -> Result<Option<Plan<'a>>> {
    let config = &snapshot.config;
    let mut decision = config.decide(target, None);
    let destination = if matches!(decision, Decision::NeedsDns { .. }) {
        let addr = target.resolve().await?;
        decision = config.decide(target, Some(addr.ip()));
        Cow::Owned(Target::address(addr.ip(), target.port)?)
    } else {
        Cow::Borrowed(target)
    };
    let Decision::Matched {
        outbound,
        policy,
        rule_index,
        dns_rule_index,
    } = decision
    else {
        bail!("unresolved route");
    };
    if outbound == "REJECT" {
        return Ok(None);
    }
    let route = config.controller.as_ref().map(|_| {
        let ip = match &destination.host {
            Host::Ip(ip) => Some(*ip),
            Host::Domain(_) => None,
        };
        Route::capture(
            config,
            snapshot.number,
            rule_index,
            dns_rule_index,
            ip,
            policy,
        )
    });
    Ok(Some(Plan {
        destination,
        outbound,
        route,
    }))
}

async fn connect(
    snapshot: &Snapshot,
    target: &Target,
) -> Result<Option<(Upstream, Option<Route>)>> {
    let Some(Plan {
        destination,
        outbound,
        mut route,
    }) = resolve(snapshot, target).await?
    else {
        return Ok(None);
    };
    let stream = match outbound {
        "DIRECT" => {
            let tcp = crate::dial::tcp(&destination).await?;
            tcp.set_nodelay(true)?;
            if let Some(route) = &mut route
                && route.destination.is_none()
            {
                route.destination = tcp.peer_addr().ok().map(|addr| addr.ip());
            }
            Either::Left(tcp)
        }
        name => match &snapshot
            .config
            .nodes
            .get(name)
            .context("missing node")?
            .protocol
        {
            Protocol::Socks5(node) => Either::Left(socks::connect(node, &destination).await?),
            Protocol::Shadowsocks(server) => {
                Either::Right(crate::ss::connect(server, &destination).await?)
            }
        },
    };
    Ok(Some((stream, route)))
}
