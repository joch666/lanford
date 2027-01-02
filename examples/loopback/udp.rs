//! Fixed-rate, open-loop UDP. Each client owns an independent association.
//! Schedule outside the I/O workers and receive concurrently on them.
use super::{LIMIT, LOCAL, Run, Transport, micros, percentile};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};

const BODY: usize = 512;
const HEADER: usize = 10;
const GRACE: Duration = Duration::from_millis(500);

struct Client {
    _control: Option<TcpStream>,
    socket: UdpSocket,
    header: Vec<u8>,
}

async fn client(port: Option<u16>, target: SocketAddr) -> Result<Client> {
    let socket = UdpSocket::bind((LOCAL, 0)).await?;
    let mut control = None;
    let mut header = Vec::new();
    let peer = if let Some(port) = port {
        let mut tcp = TcpStream::connect((LOCAL, port)).await?;
        tcp.set_nodelay(true)?;
        tcp.write_all(&[5, 1, 0]).await?;
        ensure!(tcp.read_u16().await? == 0x0500, "SOCKS5 negotiation failed");
        tcp.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        ensure!(
            tcp.read_u32().await? == 0x05000001,
            "expected IPv4 UDP relay"
        );
        let ip = Ipv4Addr::from(tcp.read_u32().await?);
        let relay = tcp.read_u16().await?;
        ensure!(
            (ip == LOCAL || ip.is_unspecified()) && relay != 0,
            "invalid local relay"
        );
        control = Some(tcp);
        header.extend_from_slice(&[0, 0, 0, 1, 127, 0, 0, 1]);
        header.extend_from_slice(&target.port().to_be_bytes());
        SocketAddr::from((LOCAL, relay))
    } else {
        target
    };
    socket.connect(peer).await?;
    // Establish the route before any measured traffic.
    let mut probe = header.clone();
    probe.extend_from_slice(b"ready");
    socket.send(&probe).await?;
    let mut buf = [0; 128];
    let n = socket.recv(&mut buf).await?;
    ensure!(buf[..n] == probe, "invalid warmup packet");
    Ok(Client {
        _control: control,
        socket,
        header,
    })
}

fn offset(id: u32, rate: u32) -> Duration {
    Duration::from_nanos(u64::from(id) * 1_000_000_000 / u64::from(rate))
}

#[derive(Default)]
struct Stats {
    arrivals: Vec<(u32, u32)>,
    duplicates: usize,
    invalid: usize,
}

async fn receive(
    client: Arc<Client>,
    index: u32,
    stride: u32,
    total: u32,
    start: Instant,
    deadline: Instant,
) -> Result<Stats> {
    let mut result = Stats::default();
    let mut seen = vec![false; total.div_ceil(stride) as usize];
    let mut buf = [0; HEADER + BODY + 1];
    while let Ok(read) = timeout_at(deadline, client.socket.recv(&mut buf)).await {
        let n = read?;
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if n != client.header.len() + BODY || !buf.starts_with(&client.header) {
            result.invalid += 1;
            continue;
        }
        let body = &buf[client.header.len()..n];
        let seq = u32::from_be_bytes(body[..4].try_into()?);
        if seq >= total || seq % stride != index || body[4..].iter().any(|&b| b != 0x5a) {
            result.invalid += 1;
            continue;
        }
        if std::mem::replace(&mut seen[(seq / stride) as usize], true) {
            result.duplicates += 1;
        } else {
            result
                .arrivals
                .push((seq, micros(now.saturating_duration_since(start))));
        }
    }
    Ok(result)
}

async fn echo(socket: UdpSocket) -> std::io::Result<()> {
    let mut buf = [0; BODY + 1];
    loop {
        let (n, from) = socket.recv_from(&mut buf).await?;
        socket.send_to(&buf[..n], from).await?;
    }
}

async fn send(
    run: &Run,
    clients: &[Arc<Client>],
    start: Instant,
    send_limit: Instant,
    lane: u32,
) -> Result<Vec<u32>> {
    let total = run.seconds * run.rate;
    let count = run.connections;
    let mut packet = [0x5a; HEADER + BODY];
    let mut sent_at = Vec::with_capacity((total / run.udp_senders) as usize);
    for seq in (lane..total).step_by(run.udp_senders as usize) {
        let due = start + offset(seq, run.rate);
        if let Some(delay) = due.checked_duration_since(Instant::now()) {
            std::thread::sleep(delay);
        }
        let c = &clients[(seq % count) as usize];
        let h = c.header.len();
        packet[..h].copy_from_slice(&c.header);
        packet[h..h + 4].copy_from_slice(&seq.to_be_bytes());
        let now = Instant::now();
        if now >= send_limit {
            break;
        }
        let frame = &packet[..h + BODY];
        let len = match c.socket.try_send(frame) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                let Ok(result) = timeout_at(send_limit, c.socket.send(frame)).await else {
                    break;
                };
                result?
            }
            Err(err) => return Err(err.into()),
        };
        ensure!(len == frame.len(), "partial UDP send");
        sent_at.push(micros(now.saturating_duration_since(start)));
    }
    Ok(sent_at)
}

pub(super) async fn run(run: &Run) -> Result<Value> {
    ensure!(
        !matches!(run.transport, Some(Transport::Http)),
        "UDP requires SOCKS5"
    );
    let count = run.connections;
    let total = run.seconds * run.rate;
    ensure!(
        total >= count && total <= 2_000_000,
        "schedule between one packet per association and 2 million total"
    );
    ensure!(
        count.is_multiple_of(run.udp_senders),
        "connections must be divisible by --udp-senders"
    );
    let mut targets = Vec::new();
    let mut echoes = JoinSet::new();
    // Spread replies across sockets so a single echo queue isn't the bottleneck.
    for _ in 0..count.min(32) {
        let socket = UdpSocket::bind((LOCAL, 0)).await?;
        targets.push(socket.local_addr()?);
        echoes.spawn(echo(socket));
    }
    let mut clients = Vec::new();
    let mut opening = JoinSet::new();
    for id in 0..count {
        let target = targets[id as usize % targets.len()];
        opening.spawn(timeout(LIMIT, client(run.port, target)));
        if opening.len() >= 16 || id + 1 == count {
            while let Some(result) = opening.join_next().await {
                clients.push(Arc::new(result?.context("UDP warmup timed out")??));
            }
        }
    }
    let mut receivers = JoinSet::new();
    let start = Instant::now() + Duration::from_millis(100);
    let end = start + Duration::from_secs(run.seconds.into());
    // A short scheduling overrun is recorded separately from lost replies.
    let send_limit = end + Duration::from_millis(50);
    let deadline = send_limit + GRACE;
    for (index, c) in clients.iter().enumerate() {
        receivers.spawn(receive(
            c.clone(),
            index as u32,
            count,
            total,
            start,
            deadline,
        ));
    }
    println!("ready");
    // Each socket has one sender. Interleave the scheduled sequence numbers
    // so adding a sender changes neither their rate nor their destination.
    let lanes = if run.udp_senders == 1 {
        vec![send(run, &clients, start, send_limit, 0).await?]
    } else {
        let handle = tokio::runtime::Handle::current();
        std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..run.udp_senders)
                .map(|lane| {
                    let work = send(run, &clients, start, send_limit, lane);
                    let runtime = &handle;
                    scope.spawn(move || runtime.block_on(work))
                })
                .collect();
            jobs.into_iter()
                .map(|job| job.join().expect("UDP sender panicked"))
                .collect::<Result<Vec<_>>>()
        })?
    };
    let elapsed = Instant::now().max(end).duration_since(start).as_secs_f64();
    let mut dispatch = Vec::with_capacity(total as usize);
    for (lane, times) in lanes.iter().enumerate() {
        for (i, &timestamp) in times.iter().enumerate() {
            let seq = (i * lanes.len() + lane) as u32;
            dispatch.push(timestamp.saturating_sub(micros(offset(seq, run.rate))));
        }
    }
    let sent = dispatch.len() as u32;
    let mut latency = Vec::new();
    let mut rtt = Vec::new();
    let (mut invalid, mut duplicates, mut active) = (0, 0, 0);
    while let Some(result) = receivers.join_next().await {
        let stats = result??;
        invalid += stats.invalid;
        duplicates += stats.duplicates;
        active += usize::from(!stats.arrivals.is_empty());
        for (seq, arrival) in stats.arrivals {
            let id = seq as usize;
            let timestamp = lanes[id % lanes.len()]
                .get(id / lanes.len())
                .context("received an unsent sequence number")?;
            rtt.push(arrival.saturating_sub(*timestamp));
            latency.push(arrival.saturating_sub(micros(offset(seq, run.rate))));
        }
    }
    if let Some(result) = echoes.try_join_next() {
        result??;
    }
    echoes.shutdown().await;
    dispatch.sort_unstable();
    latency.sort_unstable();
    rtt.sort_unstable();
    let ok = latency.len() as u32;
    Ok(json!({
        "senders": lanes.len(), "associations": count, "responding": active, "payload": BODY,
        "scheduled": total, "sent": sent, "ok": ok, "failed": total - ok,
        "unsent": total - sent, "lost": sent - ok,
        "duplicates": duplicates, "invalid": invalid,
        "duration_s": elapsed, "goodput_pps": f64::from(ok) / elapsed,
        "rtt_p50_us": percentile(&rtt, 50), "rtt_p99_us": percentile(&rtt, 99),
        "dispatch_p99_us": percentile(&dispatch, 99),
        "p50_us": percentile(&latency, 50), "p95_us": percentile(&latency, 95),
        "p99_us": percentile(&latency, 99)
    }))
}
