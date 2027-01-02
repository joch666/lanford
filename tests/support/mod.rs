use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(5);

pub async fn udp() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

pub async fn associate(proxy: SocketAddr, port: u16) -> (TcpStream, SocketAddr) {
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    let [hi, lo] = port.to_be_bytes();
    tcp.write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, hi, lo])
        .await
        .unwrap();
    let mut buf = [0; 12];
    timeout(WAIT, tcp.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..10], &[5, 0, 5, 0, 0, 1, 127, 0, 0, 1]);
    let port = u16::from_be_bytes([buf[10], buf[11]]);
    assert_ne!(port, 0);
    (tcp, SocketAddr::from(([127, 0, 0, 1], port)))
}

pub fn frame(addr: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut buf = vec![0, 0, 0];
    match addr.ip() {
        std::net::IpAddr::V4(ip) => {
            buf.push(1);
            buf.extend(ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            buf.push(4);
            buf.extend(ip.octets());
        }
    }
    buf.extend(addr.port().to_be_bytes());
    buf.extend(data);
    buf
}

pub async fn receive(socket: &UdpSocket, expected: &[u8]) -> SocketAddr {
    let mut buf = vec![0; 65535];
    let (n, addr) = timeout(WAIT, socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], expected);
    addr
}

pub async fn quiet(socket: &UdpSocket) {
    assert!(
        timeout(Duration::from_millis(150), socket.recv_from(&mut [0; 128]))
            .await
            .is_err()
    );
}

pub async fn round_trip(
    client: &UdpSocket,
    relay: SocketAddr,
    dest: &UdpSocket,
    data: &[u8],
) -> SocketAddr {
    let packet = frame(dest.local_addr().unwrap(), data);
    client.send_to(&packet, relay).await.unwrap();
    let peer = receive(dest, data).await;
    dest.send_to(data, peer).await.unwrap();
    assert_eq!(receive(client, &packet).await, relay);
    peer
}
