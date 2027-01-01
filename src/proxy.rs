use std::{future::Future, net::Ipv4Addr, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::either::Either;

use crate::{
    Config, Decision, Inbound, Target,
    config::{Level, Node},
    connections::{Metered, Route},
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

async fn session(mut client: TcpStream, kind: Inbound, runtime: &Runtime) -> Result<()> {
    client.set_nodelay(true)?;
    let (is_socks, target, early) = timeout(HANDSHAKE, async {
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
                Ok((target, early)) => Ok((false, target, early)),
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
            let entry = runtime
                .connections
                .register(route, client.peer_addr()?, target, kind);
            runtime.log(Level::Debug, "tunnel opened");
            let metered = Metered {
                stream: upstream,
                conn: &entry.conn,
            };
            tokio::select! {
                result = relay(client,metered,early) => result?,
                _ = entry.conn.cancel.notified() => (),
            }
            runtime.log(Level::Debug, "tunnel closed");
        } else if let Either::Left(mut stream) = upstream {
            write_early(&mut stream, &early).await?;
            drop(early);
            let (client_rx, client_tx) = client.split();
            let (server_rx, server_tx) = stream.split();
            tokio::try_join!(
                transfer(client_rx, server_tx),
                transfer(server_rx, client_tx)
            )?;
        } else {
            relay(client, upstream, early).await?;
        }
    }
    Ok(())
}

async fn write_early(writer: &mut (impl AsyncWrite + Unpin), early: &[u8]) -> Result<()> {
    if !early.is_empty() {
        timeout(DIAL, writer.write_all(early)).await??;
    }
    Ok(())
}

async fn relay(
    mut client: TcpStream,
    mut upstream: impl AsyncRead + AsyncWrite + Unpin,
    early: Vec<u8>,
) -> Result<()> {
    write_early(&mut upstream, &early).await?;
    drop(early);
    let (client_rx, client_tx) = client.split();
    let (upstream_rx, upstream_tx) = tokio::io::split(upstream);
    tokio::try_join!(
        transfer(client_rx, upstream_tx),
        transfer(upstream_rx, client_tx)
    )?;
    Ok(())
}

// Each half owns only its outstanding write. A FIN closes that direction
// while the peer may still have a response to send.
async fn transfer(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
) -> std::io::Result<()> {
    const SMALL: usize = 2048;
    const LARGE: usize = 65536;
    let mut buffer = vec![0; SMALL];
    let mut full = false;
    loop {
        let n = if buffer.len() == SMALL {
            reader.read(&mut buffer).await?
        } else {
            // A bulk transfer can turn into an idle keep-alive. Release its
            // oversized allocation without interrupting the TCP connection.
            match timeout(Duration::from_secs(2), reader.read(&mut buffer)).await {
                Ok(result) => result?,
                Err(_) => {
                    buffer = vec![0; SMALL];
                    full = false;
                    continue;
                }
            }
        };
        if n == 0 {
            return writer.shutdown().await;
        }
        writer.write_all(&buffer[..n]).await?;
        if full && n == buffer.len() && buffer.len() < LARGE {
            buffer = vec![0; (buffer.len() * 4).min(LARGE)];
            full = false;
        } else {
            full = n == buffer.len();
        }
    }
}

pub(crate) async fn dial_tcp(target: &Target) -> std::io::Result<TcpStream> {
    match &target.host {
        Host::Ip(ip) => TcpStream::connect((*ip, target.port)).await,
        Host::Domain(name) => TcpStream::connect((name.as_str(), target.port)).await,
    }
}

type Upstream = Either<TcpStream, Box<shadowsocks::ProxyClientStream<TcpStream>>>;

// None represents an explicit policy rejection. Never fall back to DIRECT on errors.
async fn connect(
    snapshot: &Snapshot,
    target: &Target,
) -> Result<Option<(Upstream, Option<Route>)>> {
    let config = &snapshot.config;
    let mut decision = config.decide(target, None);
    let pinned;
    let destination = if matches!(decision, Decision::NeedsDns { .. }) {
        let Host::Domain(host) = &target.host else {
            bail!("DNS requested for literal IP")
        };
        let addr = lookup_host((host.as_str(), target.port))
            .await?
            .next()
            .context("empty DNS answer")?;
        decision = config.decide(target, Some(addr.ip()));
        pinned = Target::address(addr.ip(), target.port)?;
        &pinned
    } else {
        target
    };
    let Decision::Matched {
        outbound,
        policy,
        rule_index,
        dns_rule_index,
    } = decision
    else {
        bail!("unresolved route")
    };
    let stream = match outbound {
        "REJECT" => return Ok(None),
        "DIRECT" => Either::Left(dial_tcp(destination).await?),
        name => match config.nodes.get(name).context("missing node")? {
            Node::Socks5(node) => Either::Left(socks::connect(node, destination).await?),
            Node::Shadowsocks(server) => {
                Either::Right(crate::ss::connect(server, destination).await?)
            }
        },
    };
    if let Either::Left(tcp) = &stream {
        tcp.set_nodelay(true)?;
    }
    let route = config.controller.as_ref().map(|_| {
        let ip = match &destination.host {
            Host::Ip(ip) => Some(*ip),
            Host::Domain(_) if outbound == "DIRECT" => match &stream {
                Either::Left(tcp) => tcp.peer_addr().ok().map(|addr| addr.ip()),
                Either::Right(_) => None,
            },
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
    Ok(Some((stream, route)))
}
