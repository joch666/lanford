use std::net::SocketAddr;
use std::time::Duration;

use lanford::{Config, Inbound, Proxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn proxy(yaml: &str) -> (SocketAddr, oneshot::Sender<()>) {
    let socket = listener().await;
    let addr = socket.local_addr().unwrap();
    let config = Config::from_yaml(&format!("mixed-port: 7890\n{yaml}")).unwrap();
    let (stop, rx) = oneshot::channel();
    tokio::spawn(async move {
        Proxy::new(config)
            .serve(socket, Inbound::Mixed, async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (addr, stop)
}

async fn expect(stream: &mut TcpStream, bytes: &[u8]) {
    let mut actual = vec![0; bytes.len()];
    timeout(WAIT, stream.read_exact(&mut actual))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(actual, bytes);
}

async fn http_request(proxy: SocketAddr, target: &str, payload: &[u8]) -> TcpStream {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").into_bytes();
    request.extend_from_slice(payload);
    client.write_all(&request).await.unwrap();
    client
}

#[tokio::test]
async fn same_port_supports_http_early_data_and_fragmented_socks_with_half_close() {
    let (proxy, _stop) = proxy("rules:\n  - MATCH,DIRECT").await;
    let server = listener().await;
    let target = server.local_addr().unwrap();
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut conn, _) = server.accept().await.unwrap();
            let mut bytes = Vec::new();
            conn.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"hello");
            conn.write_all(b"world").await.unwrap();
        }
    });
    let mut client = http_request(proxy, &target.to_string(), b"hello").await;
    client.shutdown().await.unwrap();
    expect(
        &mut client,
        b"HTTP/1.1 200 Connection Established\r\n\r\nworld",
    )
    .await;

    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    expect(&mut client, &[5, 0]).await;
    for part in [
        &[5, 1, 0, 1][..],
        &[127, 0, 0, 1],
        &target.port().to_be_bytes(),
        b"hello",
    ] {
        client.write_all(part).await.unwrap();
    }
    client.shutdown().await.unwrap();
    expect(&mut client, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    expect(&mut client, b"world").await;
    timeout(WAIT, task).await.unwrap().unwrap();
}

#[tokio::test]
async fn large_bidirectional_transfer_survives_backpressure_and_half_close() {
    let (proxy, _stop) = proxy("rules:\n  - MATCH,DIRECT").await;
    let target = listener().await;
    let address = target.local_addr().unwrap();
    let payload: Vec<_> = (0..2_100_023).map(|n| (n % 251) as u8).collect();
    timeout(WAIT * 2, async {
        let mut client = http_request(proxy, &address.to_string(), b"head").await;
        let (mut server, _) = target.accept().await.unwrap();
        expect(&mut client, b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
        expect(&mut server, b"head").await;
        let (mut read, mut write) = client.split();
        let (mut incoming, mut outgoing) = server.split();
        tokio::join!(
            async {
                write.write_all(&payload).await.unwrap();
                write.shutdown().await.unwrap();
            },
            async {
                let mut reply = Vec::new();
                read.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply.strip_suffix(b"last").unwrap(), payload);
            },
            async {
                outgoing.write_all(&payload).await.unwrap();
                let mut body = Vec::new();
                incoming.read_to_end(&mut body).await.unwrap();
                assert_eq!(body, payload);
                // The download half must still work after its bulk buffer expires.
                tokio::time::sleep(Duration::from_millis(2200)).await;
                outgoing.write_all(b"last").await.unwrap();
                outgoing.shutdown().await.unwrap();
            }
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_pipelined_data_survives_handshake_read_ahead() {
    let (proxy, _stop) = proxy("rules:\n  - MATCH,DIRECT").await;
    let target = listener().await;
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let mut request = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.local_addr().unwrap().port().to_be_bytes());
    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    request.extend_from_slice(&payload);
    client.write_all(&request).await.unwrap();
    client.shutdown().await.unwrap();
    expect(&mut client, &[5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    let (mut server, _) = timeout(WAIT, target.accept()).await.unwrap().unwrap();
    expect(&mut server, &payload).await;
    assert!(timeout(WAIT, server.read_u8()).await.unwrap().is_err());
}

#[tokio::test]
async fn encrypted_outbound_delivers_destination_greeting_and_large_payload() {
    use shadowsocks::{
        ServerConfig, config::ServerType, context::Context, crypto::CipherKind,
        relay::tcprelay::ProxyServerStream,
    };
    for (method, cipher, target) in [
        (
            CipherKind::AES_128_GCM,
            "aes-128-gcm",
            "example.invalid:443",
        ),
        (CipherKind::AES_256_GCM, "aes-256-gcm", "192.0.2.1:80"),
        (
            CipherKind::CHACHA20_POLY1305,
            "chacha20-ietf-poly1305",
            "[2001:db8::1]:22",
        ),
    ] {
        let upstream = listener().await;
        let addr = upstream.local_addr().unwrap();
        let server = ServerConfig::new(addr, "test-only", method).unwrap();
        let (proxy, _stop) = proxy(&format!(
            "proxies:\n  - {{name: test, type: ss, server: 127.0.0.1, port: {}, cipher: {cipher}, password: test-only}}\nrules:\n  - MATCH,test",
            addr.port()
        )).await;
        timeout(WAIT, async {
            let mut client = http_request(proxy, target, b"").await;
            let (socket, _) = upstream.accept().await.unwrap();
            let mut encrypted = ProxyServerStream::from_stream(
                Context::new_shared(ServerType::Server),
                socket,
                method,
                server.key(),
            );
            assert_eq!(encrypted.handshake().await.unwrap().to_string(), target);
            encrypted.write_all(b"hello").await.unwrap();
            expect(
                &mut client,
                b"HTTP/1.1 200 Connection Established\r\n\r\nhello",
            )
            .await;
            let data: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
            tokio::join!(
                async {
                    client.write_all(&data).await.unwrap();
                    client.shutdown().await.unwrap();
                    expect(&mut client, &data).await;
                },
                async {
                    let mut buf = Vec::new();
                    encrypted.read_to_end(&mut buf).await.unwrap();
                    assert_eq!(buf, data);
                    encrypted.write_all(&buf).await.unwrap();
                    encrypted.shutdown().await.unwrap();
                }
            );
        })
        .await
        .unwrap();
    }
}

#[test]
fn reject_invalid_outbound_settings() {
    for fields in [
        "type: ss, cipher: none, password: sample",
        "type: ss, cipher: aes-256-gcm",
        "type: ss, password: sample",
        "type: ss, cipher: aes-256-gcm, password: '', username: name",
        "type: socks5, cipher: aes-128-gcm",
    ] {
        let yaml = format!(
            "mixed-port: 7890\nproxies:\n  - {{name: n, server: 127.0.0.1, port: 8000, {fields}}}\nrules:\n  - MATCH,n"
        );
        assert!(Config::from_yaml(&yaml).is_err());
    }
}

#[tokio::test]
async fn policy_denial_and_bad_requests_are_local() {
    let (proxy, _stop) = proxy("rules:\n  - MATCH,REJECT").await;
    let mut http = http_request(proxy, "blocked.invalid:443", b"").await;
    expect(&mut http, b"HTTP/1.1 403").await;

    let mut socks = TcpStream::connect(proxy).await.unwrap();
    socks
        .write_all(&[5, 1, 0, 5, 1, 0, 3, 3, b'a', b'.', b'b', 0, 80])
        .await
        .unwrap();
    expect(&mut socks, &[5, 0, 5, 2]).await;

    let mut invalid = TcpStream::connect(proxy).await.unwrap();
    invalid.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    expect(&mut invalid, b"HTTP/1.1 400").await;

    let mut unsupported = TcpStream::connect(proxy).await.unwrap();
    unsupported.write_all(&[5, 1, 2]).await.unwrap();
    expect(&mut unsupported, &[5, 255]).await;
}

fn via(port: u16) -> String {
    format!(
        "proxies:\n  - {{name: upstream, type: socks5, server: 127.0.0.1, port: {port}, username: test, password: demo}}\nproxy-groups:\n  - {{name: group, type: select, proxies: [upstream, DIRECT]}}\nrules:\n  - MATCH,group"
    )
}

#[tokio::test]
async fn socks_upstream_receives_domain_and_preserves_greeting() {
    let upstream = listener().await;
    let (proxy, _stop) = proxy(&via(upstream.local_addr().unwrap().port())).await;
    let task = tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        expect(&mut sock, &[5, 1, 2]).await;
        sock.write_all(&[5, 2]).await.unwrap();
        expect(&mut sock, b"\x01\x04test\x04demo").await;
        sock.write_all(&[1, 0]).await.unwrap();
        expect(&mut sock, b"\x05\x01\x00\x03\x0csite.invalid\x01\xbb").await;
        sock.write_all(b"\x05\x00\x00\x03\x03a.b\x00\x50greeting")
            .await
            .unwrap();
        expect(&mut sock, b"hey").await;
    });
    let mut client = http_request(proxy, "site.invalid:443", b"hey").await;
    expect(
        &mut client,
        b"HTTP/1.1 200 Connection Established\r\n\r\ngreeting",
    )
    .await;
    timeout(WAIT, task).await.unwrap().unwrap();
}

#[tokio::test]
async fn upstream_failure_never_connects_directly() {
    let upstream = listener().await;
    let target = listener().await;
    let (proxy, _stop) = proxy(&via(upstream.local_addr().unwrap().port())).await;
    let mut client = http_request(proxy, &target.local_addr().unwrap().to_string(), b"").await;
    let (mut sock, _) = timeout(WAIT, upstream.accept()).await.unwrap().unwrap();
    expect(&mut sock, &[5, 1, 2]).await;
    sock.write_all(&[5, 255]).await.unwrap();
    expect(&mut client, b"HTTP/1.1 502").await;
    assert!(
        timeout(Duration::from_millis(100), target.accept())
            .await
            .is_err()
    );
}
