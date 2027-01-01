use std::{future::Future, net::Ipv4Addr, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use crate::{Config, Decision, Inbound, Target, http, socks, target::Host};

const HANDSHAKE: Duration = Duration::from_secs(10);
const DIAL: Duration = Duration::from_secs(10);
const DRAIN: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Proxy {
    config: Arc<Config>,
    capacity: Arc<Semaphore>,
}

impl Proxy {
    pub fn new(config: Config) -> Self {
        Self {
            config: Arc::new(config),
            capacity: Arc::new(Semaphore::new(16384)),
        }
    }

    /// Bind all ports before serving any of them. A partial startup is an error.
    pub async fn run(self, stop: impl Future<Output = ()>) -> Result<()> {
        let mut listeners = Vec::new();
        for &(kind, port) in &self.config.listeners {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
                .await
                .with_context(|| format!("cannot listen on 127.0.0.1:{port}"))?;
            listeners.push((kind, listener));
        }
        let (shutdown, _) = watch::channel(false);
        let mut tasks = JoinSet::new();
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
                    let config = self.config.clone();
                    sessions.spawn(async move {
                        let _permit = permit;
                        // Client and upstream failures are isolated to their session.
                        let _ = session(client, kind, &config).await;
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

async fn session(mut client: TcpStream, kind: Inbound, config: &Config) -> Result<()> {
    client.set_nodelay(true)?;
    let (is_socks, target, early) = timeout(HANDSHAKE, async {
        let first = client.read_u8().await?;
        let is_socks = first == 5;
        match (kind, is_socks) {
            (Inbound::Http, true) | (Inbound::Socks5, false) => bail!("unexpected protocol"),
            (_, true) => Ok((true, socks::accept(&mut client).await?, Vec::new())),
            (_, false) => match http::accept(&mut client, first).await {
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

    let dial = timeout(DIAL, connect(config, &target)).await;
    let (status, line) = match &dial {
        Ok(Ok(Some(_))) => (0, "200 Connection Established"),
        Ok(Ok(None)) => (2, "403 Forbidden"),
        Ok(Err(_)) => (1, "502 Bad Gateway"),
        Err(_) => (6, "504 Gateway Timeout"),
    };
    if is_socks {
        socks::reply(&mut client, status).await?;
    } else {
        client
            .write_all(format!("HTTP/1.1 {line}\r\n\r\n").as_bytes())
            .await?;
    }
    if let Some(mut upstream) = dial?? {
        if !early.is_empty() {
            timeout(DIAL, upstream.write_all(&early)).await??;
        }
        drop(early);
        copy_bidirectional(&mut client, &mut upstream).await?;
    }
    Ok(())
}

// None represents an explicit policy rejection. Never fall back to DIRECT on errors.
async fn connect(config: &Config, target: &Target) -> Result<Option<TcpStream>> {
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
    let Decision::Matched { outbound, .. } = decision else {
        bail!("unresolved route")
    };
    let stream = match outbound {
        "REJECT" => return Ok(None),
        "DIRECT" => match &destination.host {
            Host::Ip(ip) => TcpStream::connect((*ip, destination.port)).await?,
            Host::Domain(name) => TcpStream::connect((name.as_str(), destination.port)).await?,
        },
        name => {
            socks::connect(config.nodes.get(name).context("missing node")?, destination).await?
        }
    };
    stream.set_nodelay(true)?;
    Ok(Some(stream))
}
