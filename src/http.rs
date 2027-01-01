use anyhow::{Context, Result, ensure};
use tokio::io::{AsyncReadExt, BufReader};
use tokio::net::TcpStream;

use crate::Target;

const MAX_HEADER: usize = 16 * 1024;

pub async fn accept(input: BufReader<&mut TcpStream>, first: u8) -> Result<(Target, Vec<u8>)> {
    let mut bytes = Vec::with_capacity(1024);
    bytes.push(first);
    bytes.extend_from_slice(input.buffer());
    let stream = input.into_inner();
    let mut start = 0;
    let end = loop {
        if let Some(pos) = bytes[start..].windows(4).position(|w| w == b"\r\n\r\n") {
            break start + pos + 4;
        }
        start = bytes.len().saturating_sub(3);
        let left = MAX_HEADER - bytes.len();
        ensure!(left != 0, "HTTP headers too large");
        let read = (&mut *stream)
            .take(left as u64)
            .read_buf(&mut bytes)
            .await?;
        ensure!(read != 0, "incomplete CONNECT request");
    };
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    ensure!(
        req.parse(&bytes[..end])? == httparse::Status::Complete(end),
        "bad CONNECT headers"
    );
    ensure!(req.method == Some("CONNECT"), "only CONNECT is supported");
    ensure!(
        !req.headers.iter().any(|h| {
            h.name.eq_ignore_ascii_case("transfer-encoding")
                || (h.name.eq_ignore_ascii_case("content-length") && h.value != b"0")
        }),
        "unexpected CONNECT body"
    );
    let target = req.path.context("missing CONNECT authority")?.parse()?;
    Ok((target, bytes.split_off(end)))
}
