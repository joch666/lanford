mod support;

use lanford::{Config, Inbound, Proxy};
use std::{net::SocketAddr, time::Duration};
use support::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(5);

async fn proxy(yaml: &str) -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let config = Config::from_yaml(&format!("mixed-port: 7890\n{yaml}")).unwrap();
    tokio::spawn(async move {
        Proxy::new(config)
            .serve(socket, Inbound::Mixed, std::future::pending())
            .await
            .unwrap();
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_associations_keep_payloads_and_endpoints_separate() {
    let server = proxy("rules: ['MATCH,DIRECT']").await;
    let mut jobs = tokio::task::JoinSet::new();
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(32));
    for id in 0..32u8 {
        let barrier = barrier.clone();
        jobs.spawn(async move {
            let (_control, relay) = associate(server, 0).await;
            let (client, dest) = (udp().await, udp().await);
            timeout(WAIT, barrier.wait()).await.unwrap();
            for (seq, size) in [512, 1, 4096, 80, 0, 1500].into_iter().enumerate() {
                let bytes = vec![id * 7 + seq as u8; size];
                round_trip(&client, relay, &dest, &bytes).await;
            }
        });
    }
    while let Some(result) = jobs.join_next().await {
        result.unwrap();
    }
}

#[tokio::test]
async fn direct_reuses_each_flow_and_pins_port_only_after_valid_packet() {
    let server = proxy("rules: ['MATCH,DIRECT']").await;
    let (mut control, relay) = associate(server, 0).await;
    let (client, other, dest) = (udp().await, udp().await, udp().await);
    let mut packet = frame(dest.local_addr().unwrap(), b"discard");
    other.send_to(&packet[..8], relay).await.unwrap();
    packet[2] = 1;
    other.send_to(&packet, relay).await.unwrap();
    let source = round_trip(&client, relay, &dest, b"first").await;
    packet[2] = 0;
    other.send_to(&packet, relay).await.unwrap();
    other.send_to(b"wrong peer", source).await.unwrap();
    // A stock macOS UDP socket rejects a 32 KiB send before it reaches the relay.
    for data in [
        &[][..],
        &[7; 8 * 1024][..],
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        &[7; 32 * 1024][..],
        b"last",
    ] {
        assert_eq!(round_trip(&client, relay, &dest, data).await, source);
    }
    if let Ok(v6) = UdpSocket::bind("[::1]:0").await {
        round_trip(&client, relay, &v6, b"v6").await;
    }
    control.shutdown().await.unwrap();
    assert_eq!(
        timeout(WAIT, control.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    client.send_to(&packet, relay).await.unwrap();
    quiet(&dest).await;
}

#[tokio::test]
async fn explicit_source_is_enforced_and_associations_are_independent() {
    let server = proxy("rules: ['MATCH,DIRECT']").await;
    let mut invalid = TcpStream::connect(server).await.unwrap();
    invalid
        .write_all(&[5, 1, 0, 5, 3, 0, 1, 192, 0, 2, 1, 0, 0])
        .await
        .unwrap();
    expect(&mut invalid, &[5, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    let (a, b, dest) = (udp().await, udp().await, udp().await);
    let (_first, ra) = associate(server, a.local_addr().unwrap().port()).await;
    let (_second, rb) = associate(server, 0).await;
    assert_ne!(ra, rb);
    b.send_to(&frame(dest.local_addr().unwrap(), b"wrong port"), ra)
        .await
        .unwrap();
    let from_a = round_trip(&a, ra, &dest, b"a").await;
    let from_b = round_trip(&b, rb, &dest, b"b").await;
    assert_ne!(from_a, from_b);
    dest.send_to(b"late", from_a).await.unwrap();
    assert_eq!(
        receive(&a, &frame(dest.local_addr().unwrap(), b"late")).await,
        ra
    );
    quiet(&b).await;
}

#[tokio::test]
async fn rejected_or_disabled_destinations_never_fall_back_to_direct() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for policy in ["REJECT", "exit"] {
        let server=proxy(&format!("proxies:\n  - {{name: exit, type: socks5, server: 127.0.0.1, port: {}}}\nrules: ['MATCH,{policy}']",upstream.local_addr().unwrap().port())).await;
        let (_control, relay) = associate(server, 0).await;
        let (client, dest) = (udp().await, udp().await);
        client
            .send_to(&frame(dest.local_addr().unwrap(), b"blocked"), relay)
            .await
            .unwrap();
        quiet(&dest).await;
    }
    assert!(
        timeout(Duration::from_millis(100), upstream.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn shadowsocks_udp_preserves_domain_and_return_address() {
    use shadowsocks::{
        ProxySocket, ServerConfig, config::ServerType, context::Context, crypto::CipherKind,
        relay::socks5::Address,
    };
    let config = ServerConfig::new(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        "test-only",
        CipherKind::AES_256_GCM,
    )
    .unwrap();
    let remote = ProxySocket::bind(Context::new_shared(ServerType::Server), &config)
        .await
        .unwrap();
    let server=proxy(&format!("proxies:
  - {{name: node, type: ss, server: 127.0.0.1, port: {}, cipher: aes-256-gcm, password: test-only, udp: true}}
rules: ['MATCH,node']",remote.local_addr().unwrap().port())).await;
    let (_control, relay) = associate(server, 0).await;
    let client = udp().await;
    let mut buf = [0; 2048];
    let source: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
    for _ in 0..2 {
        client
            .send_to(b"\x00\x00\x00\x03\x0bdns.invalid\x00\x35query", relay)
            .await
            .unwrap();
        let (n, peer, address, _) = timeout(WAIT, remote.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(address.to_string(), "dns.invalid:53");
        assert_eq!(&buf[..n], b"query");
        remote
            .send_to(peer, &Address::SocketAddress(source), b"answer")
            .await
            .unwrap();
        assert_eq!(receive(&client, &frame(source, b"answer")).await, relay);
    }
}

async fn expect(stream: &mut TcpStream, expected: &[u8]) {
    let mut buf = vec![0; expected.len()];
    timeout(WAIT, stream.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf, expected);
}

#[tokio::test]
async fn pending_authenticated_socks_flow_does_not_block_direct_and_preserves_domain() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server=proxy(&format!("proxies:
  - {{name: node, type: socks5, server: 127.0.0.1, port: {}, username: user, password: test, udp: true}}
proxy-groups:
  - {{name: exit, type: select, proxies: [node, REJECT]}}
rules: ['DOMAIN,dns.invalid,exit','MATCH,DIRECT']",upstream.local_addr().unwrap().port())).await;
    let (mut control, relay) = associate(server, 0).await;
    let (client, dest, remote) = (udp().await, udp().await, udp().await);
    let query = b"\x00\x00\x00\x03\x0bdns.invalid\x00\x35query";
    client.send_to(query, relay).await.unwrap();
    let (mut tcp, _) = timeout(WAIT, upstream.accept()).await.unwrap().unwrap();
    expect(&mut tcp, &[5, 1, 2]).await;
    round_trip(&client, relay, &dest, b"other").await;
    tcp.write_all(&[5, 2]).await.unwrap();
    expect(&mut tcp, b"\x01\x04user\x04test").await;
    tcp.write_all(&[1, 0]).await.unwrap();
    expect(&mut tcp, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    let [hi, lo] = remote.local_addr().unwrap().port().to_be_bytes();
    tcp.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, hi, lo])
        .await
        .unwrap();
    let source = receive(&remote, query).await;
    remote.send_to(b"bad", source).await.unwrap();
    let response = frame(([192, 0, 2, 1], 53).into(), b"answer");
    remote.send_to(&response, source).await.unwrap();
    assert_eq!(receive(&client, &response).await, relay);
    control.shutdown().await.unwrap();
    assert_eq!(timeout(WAIT, tcp.read(&mut [0])).await.unwrap().unwrap(), 0);
}
