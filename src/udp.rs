//! A SOCKS5 control connection owns one relay. Each destination gets an
//! independent, connected upstream socket and one ordered, bounded queue.
use std::{
    collections::HashMap,
    future::{pending, poll_fn},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    task::{Context as TaskContext, Poll, ready},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use shadowsocks::relay::socks5::Address;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    net::{TcpStream, UdpSocket},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

use crate::{
    Target,
    buffer::Buffer,
    config::{Level, Protocol},
    connections::{Connection, Route},
    proxy::{self, Plan},
    runtime::{Runtime, Snapshot},
    socks, ss,
};

const IDLE: Duration = Duration::from_secs(60);
const OPEN: Duration = Duration::from_secs(10);
const MAX_DESTINATIONS: usize = 64;
const MAX_PACKET: usize = 65535;
const HEADROOM: usize = 262;
const MAX_V4: usize = 65507;

async fn incoming(socket: &UdpSocket) -> std::io::Result<(Buffer, usize, SocketAddr)> {
    poll_fn(|cx| {
        let mut buf = Buffer::take();
        let mut read = ReadBuf::new(&mut buf.0[..MAX_PACKET]);
        let from = ready!(socket.poll_recv_from(cx, &mut read))?;
        let n = read.filled().len();
        Poll::Ready(Ok((buf, n, from)))
    })
    .await
}

struct Reply {
    buf: Buffer,
    frame: std::ops::Range<usize>,
    payload: usize,
}

pub(crate) struct Limits {
    associations: Semaphore,
    flows: Arc<Semaphore>,
    queued: Arc<Semaphore>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            associations: Semaphore::new(512),
            flows: Arc::new(Semaphore::new(2048)),
            queued: Arc::new(Semaphore::new(32 * 1024 * 1024)),
        }
    }
}

impl Limits {
    fn packet(&self, data: &[u8]) -> Option<Packet> {
        // Charge a fixed overhead as well, even for empty datagrams.
        let budget = self
            .queued
            .clone()
            .try_acquire_many_owned((data.len() + 64) as u32)
            .ok()?;
        Some(Packet {
            body: data.to_vec(),
            _budget: budget,
        })
    }
}

struct Packet {
    body: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}

fn decode(packet: &[u8]) -> Option<(Target, &[u8])> {
    // RSV and FRAG must be zero. A fragment or malformed address is dropped
    // before it can claim a port or allocate a flow.
    if packet.get(..3)? != [0, 0, 0] {
        return None;
    }
    let mut bytes = packet.get(4..)?;
    let target = match packet[3] {
        1 => {
            let ip = Ipv4Addr::from(*bytes.first_chunk::<4>()?);
            let port = u16::from_be_bytes(*bytes[4..].first_chunk()?);
            bytes = &bytes[6..];
            Target::address(ip.into(), port)
        }
        4 => {
            let ip = Ipv6Addr::from(*bytes.first_chunk::<16>()?);
            let port = u16::from_be_bytes(*bytes[16..].first_chunk()?);
            bytes = &bytes[18..];
            Target::address(ip.into(), port)
        }
        3 => {
            let (&len, tail) = bytes.split_first()?;
            let (host, rest) = tail.split_at_checked(usize::from(len))?;
            let port = u16::from_be_bytes(*rest.first_chunk()?);
            bytes = &rest[2..];
            Target::new(std::str::from_utf8(host).ok()?, port)
        }
        _ => return None,
    }
    .ok()?;
    Some((target, bytes))
}

pub(crate) async fn associate(
    mut control: TcpStream,
    requested: SocketAddr,
    runtime: Arc<Runtime>,
) -> Result<()> {
    let peer = control.peer_addr()?.ip().to_canonical();
    if !peer.is_loopback() || (!requested.ip().is_unspecified() && requested.ip() != peer) {
        socks::reply(&mut control, 2).await?;
        return Ok(());
    }
    let Ok(_permit) = runtime.udp.associations.try_acquire() else {
        socks::reply(&mut control, 1).await?;
        return Ok(());
    };
    let local = control.local_addr()?.ip();
    let socket = match UdpSocket::bind((local, 0)).await {
        Ok(socket) => Arc::new(socket),
        Err(error) => {
            socks::reply(&mut control, 1).await?;
            return Err(error.into());
        }
    };
    let mut reply = vec![5, 0, 0];
    Address::SocketAddress(socket.local_addr()?).write_to_buf(&mut reply);
    control.write_all(&reply).await?;

    let mut port = requested.port();
    let mut channels: HashMap<Target, mpsc::Sender<Packet>> = HashMap::new();
    let mut tasks = JoinSet::new();
    loop {
        let (buf, n, from) = tokio::select! {
            biased;
            _ = control.read_u8() => break,
            Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                let key = done?;
                if channels.get(&key).is_some_and(mpsc::Sender::is_closed) {
                    channels.remove(&key);
                }
                continue;
            }
            packet = incoming(&socket) => packet?,
        };
        if from.ip().to_canonical() != peer || (port != 0 && from.port() != port) {
            continue;
        }
        let Some((target, data)) = decode(&buf.0[..n]) else {
            continue;
        };
        port = from.port();
        let Some(packet) = runtime.udp.packet(data) else {
            continue;
        };
        if let Some(tx) = channels.get(&target)
            && !tx.is_closed()
        {
            // A full queue drops the newest datagram without delaying other flows.
            let _ = tx.try_send(packet);
            continue;
        }
        if channels.len() >= MAX_DESTINATIONS {
            continue;
        }
        let Ok(permit) = runtime.udp.flows.clone().try_acquire_owned() else {
            continue;
        };
        let (tx, rx) = mpsc::channel(32);
        tx.try_send(packet).expect("new queue has capacity");
        channels.insert(target.clone(), tx);
        let runtime = runtime.clone();
        let snapshot = runtime.active.load_full();
        let client = socket.clone();
        tasks.spawn(async move {
            let _permit = permit;
            if flow(&runtime, snapshot, client, from, &target, rx)
                .await
                .is_err()
            {
                runtime.log(Level::Warning, "UDP flow failed");
            }
            target
        });
    }
    // TCP EOF cancels pending DNS, handshakes and blocked sends too.
    tasks.shutdown().await;
    Ok(())
}

enum Transport {
    Direct(UdpSocket, Address),
    Socks(UdpSocket, Address),
    Shadowsocks(Box<ss::Datagram>, Address),
}

struct Link {
    transport: Transport,
    control: Option<TcpStream>,
    route: Option<Route>,
}

async fn connected(remote: SocketAddr) -> Result<UdpSocket> {
    let bind: IpAddr = if remote.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let socket = UdpSocket::bind((bind, 0)).await?;
    socket.connect(remote).await?;
    Ok(socket)
}

async fn open(snapshot: &Snapshot, target: &Target) -> Result<Option<Link>> {
    let Some(Plan {
        destination,
        outbound,
        mut route,
    }) = proxy::resolve(snapshot, target).await?
    else {
        return Ok(None);
    };
    let mut control = None;
    let transport = if outbound == "DIRECT" {
        let remote = destination.resolve().await?;
        if let Some(info) = &mut route {
            info.destination = Some(remote.ip());
        }
        Transport::Direct(connected(remote).await?, Address::SocketAddress(remote))
    } else {
        let node = snapshot
            .config
            .nodes
            .get(outbound)
            .context("missing UDP node")?;
        if !node.udp {
            return Ok(None);
        }
        let address = ss::address(&destination);
        match &node.protocol {
            Protocol::Socks5(node) => {
                let (tcp, remote) = socks::associate(node).await?;
                control = Some(tcp);
                Transport::Socks(connected(remote).await?, address)
            }
            Protocol::Shadowsocks(server) => {
                Transport::Shadowsocks(Box::new(ss::datagram(server).await?), address)
            }
        }
    };
    Ok(Some(Link {
        transport,
        control,
        route,
    }))
}

impl Transport {
    async fn send(&self, data: &[u8]) -> Result<()> {
        match self {
            Self::Direct(socket, _) => {
                socket.send(data).await?;
            }
            Self::Socks(socket, address) => {
                let mut buf = Vec::with_capacity(3 + address.serialized_len() + data.len());
                buf.extend_from_slice(&[0; 3]);
                address.write_to_buf(&mut buf);
                buf.extend_from_slice(data);
                socket.send(&buf).await?;
            }
            Self::Shadowsocks(socket, address) => {
                ensure!(
                    data.len() + address.serialized_len() + 48 <= MAX_V4,
                    "UDP datagram too large"
                );
                socket.send(address, data).await?;
            }
        }
        Ok(())
    }

    // Keep headroom for a SOCKS address so the received payload need not move.
    fn poll_reply(&self, cx: &mut TaskContext<'_>) -> Poll<Result<Option<Reply>>> {
        let mut buf = Buffer::take();
        let source;
        let (n, address) = match self {
            Self::Direct(socket, peer) => {
                let mut read = ReadBuf::new(&mut buf.0[HEADROOM..]);
                ready!(socket.poll_recv(cx, &mut read))?;
                (read.filled().len(), peer)
            }
            Self::Socks(socket, _) => {
                let mut read = ReadBuf::new(&mut buf.0[..MAX_PACKET]);
                ready!(socket.poll_recv(cx, &mut read))?;
                let n = read.filled().len();
                let payload = decode(read.filled()).map(|(_, data)| data.len());
                return Poll::Ready(Ok(payload.map(|payload| Reply {
                    buf,
                    frame: 0..n,
                    payload,
                })));
            }
            Self::Shadowsocks(socket, _) => {
                let mut read = ReadBuf::new(&mut buf.0[HEADROOM..]);
                let (n, from, _) = ready!(socket.poll_recv(cx, &mut read))?;
                source = from;
                (n, &source)
            }
        };
        let start = HEADROOM - 3 - address.serialized_len();
        buf.0[start..start + 3].fill(0);
        address.write_to_buf(&mut &mut buf.0[start + 3..HEADROOM]);
        Poll::Ready(Ok(Some(Reply {
            buf,
            frame: start..HEADROOM + n,
            payload: n,
        })))
    }
}

async fn flow(
    runtime: &Runtime,
    snapshot: Arc<Snapshot>,
    client: Arc<UdpSocket>,
    from: SocketAddr,
    target: &Target,
    mut rx: mpsc::Receiver<Packet>,
) -> Result<()> {
    let Some(Link {
        transport,
        mut control,
        route,
    }) = timeout(OPEN, open(&snapshot, target)).await??
    else {
        return Ok(());
    };
    drop(snapshot);
    let entry = route.map(|route| {
        runtime
            .connections
            .register(route, from, target.clone(), "Socks5", "udp")
    });
    let conn = entry.as_ref().map(|entry| &*entry.conn);
    let cancelled = async {
        match conn {
            Some(conn) => conn.cancel.notified().await,
            None => pending().await,
        }
    };
    let disconnected = async {
        match &mut control {
            Some(tcp) => {
                let _ = tcp.read_u8().await;
            }
            None => pending().await,
        }
    };
    tokio::select! {
        _ = cancelled => Ok(()),
        _ = disconnected => Ok(()),
        result = forward(&transport, &client, from, &mut rx, conn, IDLE) => result,
    }
}

async fn forward(
    transport: &Transport,
    client: &UdpSocket,
    from: SocketAddr,
    rx: &mut mpsc::Receiver<Packet>,
    conn: Option<&Connection>,
    lifetime: Duration,
) -> Result<()> {
    let idle = sleep_until(Instant::now() + lifetime);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => return Ok(()),
            packet = rx.recv() => {
                let Some(packet) = packet else { return Ok(()) };
                timeout(OPEN, transport.send(&packet.body)).await??;
                if let Some(conn) = conn { conn.record_datagram(true, packet.body.len()); }
            }
            response = poll_fn(|cx| transport.poll_reply(cx)) => {
                let Some(Reply{buf,frame,payload:n}) = response? else { continue };
                let frame=&buf.0[frame];
                if frame.len() > MAX_V4 { continue; }
                timeout(OPEN, client.send_to(frame, from)).await??;
                if let Some(conn) = conn { conn.record_datagram(false, n); }
            }
        }
        idle.as_mut().reset(Instant::now() + lifetime);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_or_truncated_headers() {
        for header in [
            &b"\0\0\0\x01\x7f\0\0\x01\0\x35"[..],
            b"\0\0\0\x03\x09localhost\0\x35",
            b"\0\0\0\x04\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\0\x35",
        ] {
            for end in 0..header.len() {
                assert!(decode(&header[..end]).is_none());
            }
            assert_eq!(decode(header).unwrap().0.port, 53);
            for i in 0..4 {
                let mut invalid = header.to_vec();
                invalid[i] = 255;
                assert!(decode(&invalid).is_none());
            }
        }
        assert!(decode(b"\0\0\0\x03\x01\xff\0\x35").is_none());
        assert!(decode(b"\0\0\0\x01\x7f\0\0\x01\0\0").is_none());
    }

    #[test]
    fn queues_return_budget_on_drop() {
        let limits = Limits {
            queued: Arc::new(Semaphore::new(65)),
            ..Limits::default()
        };
        let packet = limits.packet(b"x").unwrap();
        assert!(limits.packet(b"").is_none());
        drop(packet);
        assert!(limits.packet(b"x").is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_destination_expires_with_its_sender_still_open() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = peer.local_addr().unwrap();
        let transport =
            Transport::Direct(connected(addr).await.unwrap(), Address::SocketAddress(addr));
        let (tx, mut rx) = mpsc::channel(1);
        let idle = Duration::from_millis(20);
        let start = Instant::now();
        timeout(
            Duration::from_secs(3),
            forward(&transport, &peer, addr, &mut rx, None, idle),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!tx.is_closed());
        assert!(start.elapsed() >= idle);
    }
}
