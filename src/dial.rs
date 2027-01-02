use std::{future::Future, io, net::SocketAddr, time::Duration};

use tokio::{
    net::{TcpStream, lookup_host},
    time::sleep,
};

use crate::{Target, target::Host};

const FAMILY_DELAY: Duration = Duration::from_millis(250);

pub(crate) async fn tcp(target: &Target) -> io::Result<TcpStream> {
    match &target.host {
        // Also covers addresses pinned by IP routing rules. Do not re-resolve them.
        Host::Ip(ip) => address(SocketAddr::new(*ip, target.port)).await,
        Host::Domain(name) => hostname(name, target.port).await,
    }
}

pub(crate) async fn address(addr: SocketAddr) -> io::Result<TcpStream> {
    // On Windows the long tail of loopback connect readiness can dominate
    // a short SOCKS handshake. Bound the blocking work even if the caller
    // cancels its dial. Saturated callers stay on the normal async path.
    #[cfg(windows)]
    if addr.ip().is_loopback() {
        static LOCAL: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);
        if let Ok(permit) = LOCAL.try_acquire() {
            let deadline = std::time::Instant::now() + crate::proxy::DIAL;
            let stream = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let remaining = deadline
                    .checked_duration_since(std::time::Instant::now())
                    .ok_or(io::ErrorKind::TimedOut)?;
                let socket = std::net::TcpStream::connect_timeout(&addr, remaining)?;
                socket.set_nonblocking(true)?;
                Ok::<_, io::Error>(socket)
            })
            .await??;
            return TcpStream::from_std(stream);
        }
    }
    TcpStream::connect(addr).await
}

pub(crate) async fn hostname(name: &str, port: u16) -> io::Result<TcpStream> {
    // Keep the resolver and competing connection futures out of the IP fast path.
    Box::pin(async {
        let mut addresses = lookup_host((name, port)).await?;
        let first = addresses
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "empty DNS answer"))?;
        let Some(second) = addresses.next() else {
            return address(first).await;
        };
        let (preferred, alternate): (Vec<_>, Vec<_>) = [first, second]
            .into_iter()
            .chain(addresses)
            .partition(|address| address.is_ipv4() == first.is_ipv4());
        let primary = TcpStream::connect(preferred.as_slice());
        if alternate.is_empty() {
            return primary.await;
        }
        race(primary, TcpStream::connect(alternate.as_slice())).await
    })
    .await
}

// Keep resolver order within each family. At most two sockets are in flight.
// Drop the losing attempt before the caller sends any handshake or payload.
async fn race<T>(
    preferred: impl Future<Output = io::Result<T>>,
    alternate: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::pin!(preferred, alternate);
    tokio::select! {
        biased;
        first = &mut preferred => return match first {
            Ok(stream) => Ok(stream),
            Err(_) => alternate.await,
        },
        _ = sleep(FAMILY_DELAY) => {}
    }
    tokio::select! {
        first = &mut preferred => match first {
            Ok(stream) => Ok(stream),
            Err(_) => alternate.await,
        },
        second = &mut alternate => match second {
            Ok(stream) => Ok(stream),
            Err(_) => preferred.await,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::Instant;

    #[tokio::test(start_paused = true)]
    async fn alternate_starts_only_on_delay_or_failure() {
        let start = Instant::now();
        let stream = race(async { Ok(1) }, async {
            panic!("unnecessary second connection")
        })
        .await
        .unwrap();
        assert_eq!(stream, 1);
        let stream = race(
            async { Err(io::ErrorKind::ConnectionRefused.into()) },
            async { Ok(2) },
        )
        .await
        .unwrap();
        assert_eq!(stream, 2);
        assert_eq!(start.elapsed(), Duration::ZERO);
        let stream = race(std::future::pending(), async { Ok(3) }).await.unwrap();
        assert_eq!(stream, 3);
        assert_eq!(start.elapsed(), FAMILY_DELAY);
    }

    #[tokio::test(start_paused = true)]
    async fn alternate_failure_does_not_cancel_a_viable_primary() {
        let stream = race(
            async {
                sleep(FAMILY_DELAY * 2).await;
                Ok(1)
            },
            async { Err(io::ErrorKind::ConnectionRefused.into()) },
        )
        .await
        .unwrap();
        assert_eq!(stream, 1);
    }
}
