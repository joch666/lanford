//! Local-only load generator for benches/compare.py. The proxy is a separate process.
use std::{io, net::Ipv4Addr, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, ValueEnum};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, sleep_until, timeout, timeout_at},
};

#[path = "loopback/udp.rs"]
mod udp;

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const LIMIT: Duration = Duration::from_secs(5);
const BLOCK: &[u8] = &[0x5a; 65536];

#[derive(Clone, Copy, ValueEnum, PartialEq)]
enum Mode {
    Upload,
    Download,
    Short,
    Idle,
    Udp,
}

#[derive(Clone, Copy, ValueEnum)]
enum Transport {
    Http,
    Socks5,
}

#[derive(Parser)]
struct Run {
    #[arg(value_enum)]
    mode: Mode,
    /// Omit to connect directly to the loopback target.
    #[arg(long, value_enum, requires = "port")]
    transport: Option<Transport>,
    #[arg(long, requires = "transport", value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    #[arg(long, default_value = "32", value_parser = clap::value_parser!(u32).range(1..=16384))]
    connections: u32,
    #[arg(long, default_value = "10", value_parser = clap::value_parser!(u32).range(1..=600))]
    seconds: u32,
    #[arg(long, default_value = "2", value_parser = clap::value_parser!(u32).range(0..=120))]
    warmup: u32,
    #[arg(long, default_value = "1000", value_parser = clap::value_parser!(u32).range(1..=100000))]
    rate: u32,
    /// Interleaved senders sharing one fixed aggregate UDP packet rate.
    #[arg(long, default_value = "1", value_parser = clap::value_parser!(u32).range(1..=4))]
    udp_senders: u32,
    /// Use a blocking worker for the load generator's first TCP connect.
    #[arg(long)]
    blocking_connect: bool,
}

#[derive(Clone, Copy)]
struct Path {
    target: u16,
    via: Option<(Transport, u16)>,
    blocking_connect: bool,
}

impl Path {
    async fn dial(self) -> Result<(TcpStream, Instant)> {
        let port = self.via.map_or(self.target, |(_, port)| port);
        let mut stream = if self.blocking_connect {
            let socket = tokio::task::spawn_blocking(move || {
                std::net::TcpStream::connect_timeout(&(LOCAL, port).into(), LIMIT)
            })
            .await??;
            socket.set_nonblocking(true)?;
            TcpStream::from_std(socket)?
        } else {
            TcpStream::connect((LOCAL, port)).await?
        };
        let connected = Instant::now();
        stream.set_nodelay(true)?;
        match self.via {
            None => {}
            Some((Transport::Http, _)) => {
                let addr = format!("{LOCAL}:{}", self.target);
                stream
                    .write_all(
                        format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes(),
                    )
                    .await?;
                let mut head = Vec::with_capacity(64);
                while !head.ends_with(b"\r\n\r\n") {
                    ensure!(head.len() < 16384, "oversized CONNECT response");
                    head.push(stream.read_u8().await?);
                }
                ensure!(
                    head.starts_with(b"HTTP/1.1 200 ") || head.starts_with(b"HTTP/1.0 200 "),
                    "CONNECT rejected"
                );
            }
            Some((Transport::Socks5, _)) => {
                stream.write_all(&[5, 1, 0]).await?;
                ensure!(
                    stream.read_u16().await? == 0x0500,
                    "SOCKS5 authentication required"
                );
                let [hi, lo] = self.target.to_be_bytes();
                stream
                    .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo])
                    .await?;
                let mut head = [0; 4];
                stream.read_exact(&mut head).await?;
                ensure!(head[..3] == [5, 0, 0], "SOCKS5 CONNECT rejected");
                let len = match head[3] {
                    1 => 4,
                    4 => 16,
                    3 => stream.read_u8().await? as usize,
                    _ => bail!("bad SOCKS5 address"),
                };
                stream.read_exact(&mut [0; 257][..len + 2]).await?;
            }
        }
        Ok((stream, connected))
    }
}

async fn echo(stream: &mut TcpStream, id: u32) -> Result<()> {
    let mut sent = [0x5a; 1024];
    sent[..4].copy_from_slice(&id.to_be_bytes());
    stream.write_all(&sent).await?;
    let mut received = [0; 1024];
    stream.read_exact(&mut received).await?;
    ensure!(received == sent, "echo mismatch");
    Ok(())
}

async fn serve_echo(listener: TcpListener) -> io::Result<()> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        tokio::spawn(async move {
            let mut data = [0; 1024];
            if stream.read_exact(&mut data).await.is_ok() {
                let _ = stream.write_all(&data).await;
            }
        });
    }
}

fn percentile(sorted: &[u32], p: usize) -> Option<u32> {
    sorted
        .get((sorted.len() * p).div_ceil(100).checked_sub(1)?)
        .copied()
}

fn micros(elapsed: Duration) -> u32 {
    elapsed.as_micros().try_into().unwrap_or(u32::MAX)
}

// Start on a fixed schedule. Include client queueing, dialing and negotiation in latency.
async fn short(path: Path, run: &Run) -> Result<Value> {
    let count = run.seconds * run.rate;
    let mut pending = JoinSet::new();
    let mut times = [const { Vec::new() }; 6];
    let mut first_error = None;
    let mut port_errors = 0;
    let mut timeouts = 0;
    let start = Instant::now();
    for id in 0..count {
        let due = start + Duration::from_nanos(u64::from(id) * 1_000_000_000 / u64::from(run.rate));
        // This runs on the main thread, outside the four I/O workers. Tokio's
        // millisecond timer can batch many arrivals on Windows.
        std::thread::sleep(due.saturating_duration_since(Instant::now()));
        pending.spawn(async move {
            timeout_at(due + LIMIT, async {
                let dispatched = Instant::now();
                let (mut conn, connected) = path.dial().await?;
                let negotiated = Instant::now();
                echo(&mut conn, id).await?;
                let done = Instant::now();
                Ok::<_, anyhow::Error>([
                    micros(done - due),
                    micros(dispatched - due),
                    micros(connected - dispatched),
                    micros(negotiated - connected),
                    micros(done - negotiated),
                    micros(done - connected),
                ])
            })
            .await
        });
        while !pending.is_empty() && (id + 1 == count || pending.len() >= 4096) {
            match pending.join_next().await.unwrap()? {
                Ok(Ok(sample)) => {
                    for (series, value) in times.iter_mut().zip(sample) {
                        series.push(value);
                    }
                }
                Err(_) => timeouts += 1,
                Ok(Err(error)) => {
                    if error.downcast_ref::<io::Error>().is_some_and(|e| {
                        matches!(
                            e.kind(),
                            io::ErrorKind::AddrInUse | io::ErrorKind::AddrNotAvailable
                        )
                    }) {
                        port_errors += 1;
                    }
                    first_error.get_or_insert_with(|| error.to_string());
                }
            }
        }
    }
    for series in &mut times {
        series.sort_unstable();
    }
    let [total, dispatch, connect, handshake, echo, post_connect] = times;
    Ok(json!({
        "scheduled":count, "ok":total.len(), "failed":count as usize-total.len(),
        "timeouts":timeouts, "port_errors":port_errors, "first_error":first_error,
        "p50_us":percentile(&total,50), "p95_us":percentile(&total,95),
        "p99_us":percentile(&total,99), "dispatch_p99_us":percentile(&dispatch,99),
        "connect_p99_us":percentile(&connect,99), "handshake_p99_us":percentile(&handshake,99),
        "echo_p99_us":percentile(&echo,99), "post_connect_p99_us":percentile(&post_connect,99)
    }))
}

// Send the ID before waiting for the target accept. Some proxies dial lazily.
async fn pair(path: Path, listener: &TcpListener, id: u32) -> Result<(TcpStream, TcpStream)> {
    let (mut client, _) = path.dial().await?;
    client.write_u32(id).await?;
    let (mut server, _) = listener.accept().await?;
    server.set_nodelay(true)?;
    ensure!(server.read_u32().await? == id, "unexpected connection");
    server.write_u32(id).await?;
    ensure!(client.read_u32().await? == id, "incorrect echo");
    Ok((client, server))
}

async fn sustained(path: Path, listener: TcpListener, run: &Run) -> Result<Value> {
    let mut sockets = Vec::new();
    for id in 0..run.connections {
        sockets.push(
            timeout(LIMIT, pair(path, &listener, id))
                .await
                .context("tunnel setup timed out")??,
        );
    }
    if run.mode == Mode::Idle {
        println!("ready");
        tokio::time::sleep(Duration::from_secs(run.seconds.into())).await;
        for (client, server) in &mut sockets {
            timeout(LIMIT, async {
                server.write_u8(1).await?;
                ensure!(client.read_u8().await? == 1, "tunnel lost");
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        return Ok(json!({"connected":sockets.len()}));
    }
    let mut readers = JoinSet::new();
    let mut writers = JoinSet::new();
    let start = Instant::now() + Duration::from_secs(run.warmup.into());
    let end = start + Duration::from_secs(run.seconds.into());
    for (client, server) in sockets {
        let (mut tx, mut rx) = if run.mode == Mode::Upload {
            (client, server)
        } else {
            (server, client)
        };
        writers.spawn(async move { while tx.write_all(BLOCK).await.is_ok() {} });
        readers.spawn(async move {
            let mut buf = vec![0; BLOCK.len()];
            let mut bytes = 0u64;
            loop {
                let n = rx.read(&mut buf).await?;
                ensure!(n > 0, "unexpected EOF");
                let now = Instant::now();
                if now >= end {
                    break;
                }
                if now >= start {
                    bytes += n as u64;
                }
            }
            ensure!(bytes > 0, "no payload delivered");
            Ok::<_, anyhow::Error>(bytes)
        });
    }
    sleep_until(start).await;
    println!("ready");
    let mut total = 0;
    while let Some(result) = timeout_at(end + LIMIT, readers.join_next())
        .await
        .context("stalled transfer")?
    {
        total += result??;
    }
    writers.shutdown().await;
    Ok(json!({"bytes":total,"mib_per_s":total as f64 / 1048576.0 / f64::from(run.seconds)}))
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<()> {
    let run = Run::parse();
    ensure!(
        !run.blocking_connect || run.mode == Mode::Short,
        "--blocking-connect is only valid for short runs"
    );
    if run.mode == Mode::Udp {
        println!("{}", udp::run(&run).await?);
        return Ok(());
    }
    ensure!(run.rate <= 10000, "TCP rate must be <= 10000");
    let listener = TcpListener::bind((LOCAL, 0)).await?;
    let path = Path {
        target: listener.local_addr()?.port(),
        via: run.transport.zip(run.port),
        blocking_connect: run.blocking_connect,
    };
    let result = if run.mode == Mode::Short {
        println!("ready");
        let server = tokio::spawn(serve_echo(listener));
        let report = short(path, &run).await?;
        if server.is_finished() {
            server.await??;
            bail!("echo service stopped");
        }
        server.abort();
        report
    } else {
        sustained(path, listener, &run).await?
    };
    println!("{result}");
    Ok(())
}

#[test]
fn nearest_rank() {
    assert_eq!(percentile(&[], 99), None);
    assert_eq!(percentile(&[2, 7], 50), Some(2));
    assert_eq!(percentile(&[2, 7], 99), Some(7));
}
