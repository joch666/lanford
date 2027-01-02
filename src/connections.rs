use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::SystemTime;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::{Config, Target, target::Host};

pub(crate) struct Route {
    pub revision: u64,
    pub index: usize,
    pub dns_index: Option<usize>,
    pub destination: Option<IpAddr>,
    pub rule: String,
    pub payload: String,
    pub chain: Vec<String>,
}

impl Route {
    pub fn capture(
        config: &Config,
        revision: u64,
        index: usize,
        dns_index: Option<usize>,
        destination: Option<IpAddr>,
        policy: &str,
    ) -> Self {
        let mut fields = config.rules[index].split(',').map(str::trim);
        let rule = fields.next().unwrap().to_owned();
        let payload = if rule == "MATCH" {
            String::new()
        } else {
            fields.next().unwrap().to_owned()
        };
        let mut chain = vec![policy.to_owned()];
        let mut current = policy;
        while let Some(member) = config.selected(current) {
            chain.push(member.to_owned());
            current = member;
        }
        chain.reverse();
        Self {
            revision,
            index,
            dns_index,
            destination,
            rule,
            payload,
            chain,
        }
    }
}

pub(crate) struct Connection {
    id: String,
    start: SystemTime,
    source: SocketAddr,
    target: Target,
    network: &'static str,
    inbound: &'static str,
    route: Route,
    upload: AtomicU64,
    download: AtomicU64,
    pub cancel: Notify,
}

impl Connection {
    pub fn record_datagram(&self, upload: bool, bytes: usize) {
        let counter = if upload { &self.upload } else { &self.download };
        counter.fetch_add(bytes as u64, Relaxed);
    }

    pub fn decision(&self) -> Value {
        let r = &self.route;
        json!({
            "id": self.id, "revision": r.revision, "rule_index": r.index,
            "dns_rule_index": r.dns_index, "policy":r.chain.last(), "outbound":r.chain.first(),
            "chains": r.chain, "rule": r.rule, "rulePayload":r.payload,
            "reason": if r.chain.len()>1 {"select"} else {"rule"}
        })
    }

    fn view(&self) -> Value {
        let host = match &self.target.host {
            Host::Domain(name) => name.as_str(),
            _ => "",
        };
        json!({
            "id":self.id, "start":DateTime::<Utc>::from(self.start).to_rfc3339_opts(SecondsFormat::Millis,true),
            "upload":self.upload.load(Relaxed), "download":self.download.load(Relaxed),
            "metadata":{
                "network":self.network,"type":self.inbound,"host":host,
                "sourceIP":self.source.ip(),"sourcePort":self.source.port().to_string(),
                "destinationIP":self.route.destination.map(|ip|ip.to_string()).unwrap_or_default(),
                "destinationPort":self.target.port.to_string(),
            },
            "rule":self.route.rule,"rulePayload":self.route.payload, "chains":self.route.chain,
            "revision":self.route.revision, "ruleIndex":self.route.index,
        })
    }
}

#[derive(Default)]
struct Entries {
    active: HashMap<String, Arc<Connection>>,
    retired: [u64; 2],
}

#[derive(Default)]
pub(crate) struct Registry(Mutex<Entries>);

impl Registry {
    pub fn register(
        &self,
        route: Route,
        source: SocketAddr,
        target: Target,
        inbound: &'static str,
        network: &'static str,
    ) -> Registration<'_> {
        let conn = Arc::new(Connection {
            id: Uuid::new_v4().to_string(),
            start: SystemTime::now(),
            source,
            target,
            inbound,
            network,
            route,
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            cancel: Notify::new(),
        });
        self.0
            .lock()
            .unwrap()
            .active
            .insert(conn.id.clone(), conn.clone());
        Registration {
            registry: self,
            conn,
        }
    }

    pub fn get(&self, id: &str) -> Option<Arc<Connection>> {
        self.0.lock().unwrap().active.get(id).cloned()
    }

    // Retired and active must be captured together to avoid double-counting.
    // No lock is held while serializing a snapshot or forwarding bytes.
    fn snapshot(&self) -> ([u64; 2], Vec<Arc<Connection>>) {
        let entries = self.0.lock().unwrap();
        (entries.retired, entries.active.values().cloned().collect())
    }

    pub fn totals(&self) -> [u64; 2] {
        let (mut totals, active) = self.snapshot();
        for conn in active {
            totals[0] += conn.upload.load(Relaxed);
            totals[1] += conn.download.load(Relaxed);
        }
        totals
    }

    pub fn view(&self) -> Value {
        let (mut totals, active) = self.snapshot();
        let connections: Vec<_> = active
            .iter()
            .map(|conn| {
                let view = conn.view();
                totals[0] += view["upload"].as_u64().unwrap();
                totals[1] += view["download"].as_u64().unwrap();
                view
            })
            .collect();
        json!({"uploadTotal":totals[0],"downloadTotal":totals[1],"connections":connections})
    }
}

pub(crate) struct Registration<'a> {
    registry: &'a Registry,
    pub conn: Arc<Connection>,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let mut entries = self.registry.0.lock().unwrap();
        entries.active.remove(&self.conn.id);
        entries.retired[0] += self.conn.upload.load(Relaxed);
        entries.retired[1] += self.conn.download.load(Relaxed);
    }
}

// Wrap only the established upstream stream. Neither handshake contributes traffic.
pub(crate) struct Metered<'a, S> {
    pub stream: S,
    pub conn: Option<&'a Connection>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Metered<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        if n != 0
            && let Some(conn) = self.conn
        {
            conn.download.fetch_add(n as u64, Relaxed);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Metered<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result
            && let Some(conn) = self.conn
        {
            conn.upload.fetch_add(n as u64, Relaxed);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
