use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use anyhow::{Result, bail, ensure};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Host {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub(crate) host: Host,
    pub(crate) port: u16,
}

impl Target {
    pub fn new(host: &str, port: u16) -> Result<Self> {
        ensure!(port != 0, "port must be nonzero");
        let host = host.strip_suffix('.').unwrap_or(host);
        let host = if let Ok(ip) = host.parse::<IpAddr>() {
            Host::Ip(ip.to_canonical())
        } else {
            ensure!(
                host.len() <= 253
                    && host.split('.').all(|label| {
                        (1..=63).contains(&label.len())
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                    }),
                "invalid host (use punycode for international names)"
            );
            ensure!(
                host.bytes().any(|c| c.is_ascii_alphabetic()),
                "ambiguous numeric host"
            );
            Host::Domain(host.to_ascii_lowercase())
        };
        Ok(Self { host, port })
    }

    pub(crate) fn address(ip: IpAddr, port: u16) -> Result<Self> {
        ensure!(port != 0, "port must be nonzero");
        Ok(Self {
            host: Host::Ip(ip.to_canonical()),
            port,
        })
    }

    pub(crate) fn domain(name: &str) -> Result<String> {
        match Self::new(name, 1)?.host {
            Host::Domain(domain) => Ok(domain),
            Host::Ip(_) => bail!("expected a domain, got an IP address"),
        }
    }
}

impl FromStr for Target {
    type Err = anyhow::Error;

    fn from_str(authority: &str) -> Result<Self> {
        if let Ok(addr) = authority.parse::<SocketAddr>() {
            return Self::address(addr.ip(), addr.port());
        }
        let Some((host, port)) = authority.rsplit_once(':') else {
            bail!("expected host:port or [IPv6]:port");
        };
        ensure!(
            !host.contains(':') && port.bytes().all(|b| b.is_ascii_digit()),
            "invalid authority"
        );
        Self::new(host, port.parse()?)
    }
}
