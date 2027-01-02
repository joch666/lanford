use std::sync::LazyLock;

use anyhow::{Result, bail};
use shadowsocks::{
    ProxyClientStream, ServerAddr, ServerConfig,
    config::ServerType,
    context::{Context, SharedContext},
    crypto::CipherKind,
    relay::socks5::Address,
};
use tokio::{io::AsyncWriteExt, net::TcpStream};

use crate::{Target, target::Host};

static CONTEXT: LazyLock<SharedContext> = LazyLock::new(|| Context::new_shared(ServerType::Local));

pub(crate) fn address(target: &Target) -> Address {
    match &target.host {
        Host::Ip(ip) => Address::SocketAddress((*ip, target.port).into()),
        Host::Domain(name) => Address::DomainNameAddress(name.clone(), target.port),
    }
}

pub(crate) type Datagram = shadowsocks::ProxySocket<shadowsocks::net::UdpSocket>;

pub(crate) async fn datagram(server: &ServerConfig) -> Result<Datagram> {
    Ok(shadowsocks::ProxySocket::connect(CONTEXT.clone(), server).await?)
}

pub(crate) fn server(endpoint: Target, cipher: &str, password: String) -> Result<ServerConfig> {
    let method = match cipher {
        "aes-128-gcm" => CipherKind::AES_128_GCM,
        "aes-256-gcm" => CipherKind::AES_256_GCM,
        "chacha20-ietf-poly1305" => CipherKind::CHACHA20_POLY1305,
        _ => bail!("unsupported ss cipher"),
    };
    ServerConfig::new(ServerAddr::from(address(&endpoint)), password, method)
        .map_err(|_| anyhow::anyhow!("invalid ss server configuration"))
}

pub(crate) async fn connect(
    server: &ServerConfig,
    target: &Target,
) -> Result<Box<ProxyClientStream<TcpStream>>> {
    let stream = match server.addr() {
        ServerAddr::SocketAddr(addr) => crate::dial::address(*addr).await?,
        ServerAddr::DomainName(name, port) => crate::dial::hostname(name, *port).await?,
    };
    stream.set_nodelay(true)?;
    let mut stream = Box::new(ProxyClientStream::from_stream(
        CONTEXT.clone(),
        stream,
        server,
        address(target),
    ));
    // The library sends the destination on the first write. Send it now so a
    // server-first protocol can deliver its greeting before any client data.
    let _ = stream.write(&[]).await?;
    stream.flush().await?;
    Ok(stream)
}
