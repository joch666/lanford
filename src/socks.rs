use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Result, bail, ensure};
use shadowsocks::relay::socks5::Address;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{Target, config::SocksNode, target::Host};

pub async fn reply(stream: &mut (impl AsyncWrite + Unpin), status: u8) -> std::io::Result<()> {
    stream.write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

pub enum Request {
    Connect(Target),
    Associate(SocketAddr),
}

// The mixed-port detector already consumed the version byte.
pub async fn accept(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> Result<Request> {
    let n = stream.read_u8().await? as usize;
    let mut buf = [0; 255];
    stream.read_exact(&mut buf[..n]).await?;
    if !buf[..n].contains(&0) {
        stream.write_all(&[5, 255]).await?;
        bail!("client does not offer no-auth SOCKS5");
    }
    stream.write_all(&[5, 0]).await?;
    let mut head = [0; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[2] != 0 || !matches!(head[1], 1 | 3) {
        reply(stream, if !matches!(head[1], 1 | 3) { 7 } else { 1 }).await?;
        bail!("invalid or unsupported SOCKS request");
    }
    if head[1] == 3 {
        // UDP ASSOCIATE names the client's source. Zero asks us to learn its port.
        let ip = match head[3] {
            1 => std::net::IpAddr::V4(Ipv4Addr::from(stream.read_u32().await?)),
            4 => std::net::IpAddr::V6(Ipv6Addr::from(stream.read_u128().await?)),
            _ => {
                reply(stream, 8).await?;
                bail!("expected a UDP client address");
            }
        };
        return Ok(Request::Associate(SocketAddr::new(
            ip.to_canonical(),
            stream.read_u16().await?,
        )));
    }
    let target = match head[3] {
        1 => Target::address(
            Ipv4Addr::from(stream.read_u32().await?).into(),
            stream.read_u16().await?,
        ),
        4 => Target::address(
            Ipv6Addr::from(stream.read_u128().await?).into(),
            stream.read_u16().await?,
        ),
        3 => {
            let len = stream.read_u8().await? as usize;
            stream.read_exact(&mut buf[..len]).await?;
            let port = stream.read_u16().await?;
            std::str::from_utf8(&buf[..len])
                .map_err(Into::into)
                .and_then(|name| Target::new(name, port))
        }
        _ => {
            reply(stream, 8).await?;
            bail!("unsupported SOCKS address type");
        }
    };
    if target.is_err() {
        reply(stream, 1).await?;
    }
    target.map(Request::Connect)
}

fn push_field(frame: &mut Vec<u8>, value: &str) {
    // Lengths were bounded by the config and target parsers.
    frame.push(value.len() as u8);
    frame.extend_from_slice(value.as_bytes());
}

async fn negotiate(node: &SocksNode) -> Result<TcpStream> {
    let mut stream = crate::dial::tcp(&node.endpoint).await?;
    stream.set_nodelay(true)?;
    let method = if node.credentials.is_some() { 2 } else { 0 };
    stream.write_all(&[5, 1, method]).await?;
    let mut response = [0; 2];
    stream.read_exact(&mut response).await?;
    ensure!(response == [5, method], "SOCKS upstream rejected method");
    if let Some((user, password)) = &node.credentials {
        let mut auth = vec![1];
        push_field(&mut auth, user);
        push_field(&mut auth, password);
        stream.write_all(&auth).await?;
        stream.read_exact(&mut response).await?;
        ensure!(response == [1, 0], "SOCKS upstream rejected credentials");
    }
    Ok(stream)
}

pub async fn associate(node: &SocksNode) -> Result<(TcpStream, SocketAddr)> {
    let mut stream = negotiate(node).await?;
    stream.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut header = [0; 3];
    stream.read_exact(&mut header).await?;
    ensure!(header == [5, 0, 0], "SOCKS upstream refused UDP");
    let mut relay = match Address::read_from(&mut stream).await? {
        Address::SocketAddress(addr) => addr,
        Address::DomainNameAddress(name, port) => Target::new(&name, port)?.resolve().await?,
    };
    ensure!(relay.port() != 0, "invalid UDP relay port");
    if relay.ip().is_unspecified() {
        relay.set_ip(stream.peer_addr()?.ip());
    }
    Ok((stream, relay))
}

pub async fn connect(node: &SocksNode, target: &Target) -> Result<TcpStream> {
    let mut stream = negotiate(node).await?;
    let mut frame = vec![5, 1, 0];
    match &target.host {
        Host::Ip(std::net::IpAddr::V4(ip)) => {
            frame.push(1);
            frame.extend_from_slice(&ip.octets());
        }
        Host::Ip(std::net::IpAddr::V6(ip)) => {
            frame.push(4);
            frame.extend_from_slice(&ip.octets());
        }
        Host::Domain(host) => {
            frame.push(3);
            push_field(&mut frame, host);
        }
    }
    frame.extend_from_slice(&target.port.to_be_bytes());
    stream.write_all(&frame).await?;
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    ensure!(header[..3] == [5, 0, 0], "upstream CONNECT failed");
    let length = match header[3] {
        1 => 4,
        4 => 16,
        3 => stream.read_u8().await? as usize,
        _ => bail!("invalid upstream address type"),
    };
    ensure!(length != 0, "invalid bound address");
    // Read exactly BND.ADDR and BND.PORT, leaving any server greeting intact.
    let mut rest = [0; 257];
    stream.read_exact(&mut rest[..length + 2]).await?;
    Ok(stream)
}
