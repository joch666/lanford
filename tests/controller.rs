use std::{net::SocketAddr, time::Duration};

use axum::body::{Body, to_bytes};
use futures_util::StreamExt;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use lanford::{Config, Proxy};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, oneshot},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_tungstenite::{connect_async, tungstenite::client::IntoClientRequest};

const WAIT: Duration = Duration::from_secs(6);
const AUTH: &str = "Bearer test-only-token";

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

// Each local SOCKS server sends its own greeting before echoing the tunnel.
async fn upstream(greeting: u8) -> u16 {
    let socket = listener().await;
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = socket.accept().await {
            tokio::spawn(async move {
                expect(&mut conn, &[5, 1, 0]).await;
                conn.write_all(&[5, 0]).await.unwrap();
                expect(&mut conn, b"\x05\x01\x00\x03\x0csite.invalid\x01\xbb").await;
                conn.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80, greeting])
                    .await
                    .unwrap();
                let (mut read, mut write) = conn.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    port
}

async fn expect(conn: &mut TcpStream, bytes: &[u8]) {
    let mut buf = vec![0; bytes.len()];
    timeout(WAIT, conn.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf, bytes);
}

mod support;

#[tokio::test]
async fn udp_flows_are_metered_pinned_and_cancellable_individually() {
    use support::*;
    let s = Server::start().await;
    let caps = s.get("/lanford/v1/capabilities").await;
    assert_eq!(caps.data["networks"], json!(["tcp", "udp"]));
    assert_eq!(s.get("/proxies/exit").await.data["udp"], false);
    let base = s.yaml.split_once("proxies:").unwrap().0;
    let config = |out: &str| json!({"payload":format!("{base}rules: ['MATCH,{out}']")});
    let active = s.put("/configs", config("DIRECT"), &caps.tag).await;
    assert_eq!(active.code, 204);
    assert_eq!(s.get("/proxies/DIRECT").await.data["udp"], true);
    let (control, relay) = associate(s.proxy, 0).await;
    let (client, a, b) = (udp().await, udp().await, udp().await);
    let source = round_trip(&client, relay, &a, b"hello").await;
    let all = s.get("/connections").await.data;
    assert_eq!(all["uploadTotal"], 5);
    assert_eq!(all["downloadTotal"], 5);
    let first = &all["connections"][0];
    assert_eq!(first["metadata"]["network"], "udp");
    assert_eq!(
        first["metadata"]["sourcePort"],
        client.local_addr().unwrap().port().to_string()
    );
    let id = first["id"].as_str().unwrap();
    let decision = s
        .get(&format!("/lanford/v1/connections/{id}/decision"))
        .await
        .data;
    assert_eq!(decision["revision"], 2);
    assert_eq!(decision["outbound"], "DIRECT");
    round_trip(&client, relay, &b, b"second").await;
    assert_eq!(
        s.put("/configs", config("REJECT"), &active.tag).await.code,
        204
    );
    assert_eq!(round_trip(&client, relay, &a, b"pinned").await, source);
    assert_eq!(
        s.request(&format!("DELETE /connections/{id}"), AUTH, Value::Null)
            .await
            .code,
        204
    );
    timeout(WAIT, async {
        while s.get("/connections").await.data["connections"]
            .as_array()
            .unwrap()
            .len()
            != 1
        {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    client
        .send_to(&frame(a.local_addr().unwrap(), b"blocked"), relay)
        .await
        .unwrap();
    quiet(&a).await;
    round_trip(&client, relay, &b, b"ok").await;
    drop(control);
    timeout(WAIT, async {
        loop {
            let all = s.get("/connections").await.data;
            if all["connections"] == json!([]) {
                assert_eq!(all["uploadTotal"], 19);
                assert_eq!(all["downloadTotal"], 19);
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    s.shutdown().await;
}

struct Server {
    proxy: SocketAddr,
    api: SocketAddr,
    yaml: String,
    stop: oneshot::Sender<()>,
    task: JoinHandle<anyhow::Result<()>>,
    persistent: Option<Mutex<http1::SendRequest<Body>>>,
}

struct Reply {
    code: u16,
    tag: String,
    data: Value,
}

impl Server {
    async fn start() -> Self {
        let a = upstream(b'A').await;
        let b = upstream(b'B').await;
        let proxy_socket = listener().await;
        let api_socket = listener().await;
        let proxy = proxy_socket.local_addr().unwrap();
        let api = api_socket.local_addr().unwrap();
        let yaml = format!(
            "mixed-port: {}
external-controller: {api}
secret: test-only-token
log-level: debug
proxies:
  - {{name: A, type: socks5, server: 127.0.0.1, port: {a}}}
  - {{name: B, type: socks5, server: 127.0.0.1, port: {b}}}
proxy-groups:
  - {{name: exit, type: select, proxies: [A, B]}}
  - {{name: outer, type: select, proxies: [exit, REJECT]}}
rules:
  - MATCH,outer",
            proxy.port()
        );
        let runner = Proxy::new(Config::from_yaml(&yaml).unwrap());
        let (stop, rx) = oneshot::channel();
        drop((proxy_socket, api_socket));
        let task = tokio::spawn(runner.run(async move {
            let _ = rx.await;
        }));
        // Never send a credential before verifying the listener has started.
        timeout(WAIT, async {
            while TcpStream::connect(api).await.is_err() {
                assert!(!task.is_finished(), "server startup failed");
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        Self {
            proxy,
            api,
            yaml,
            stop,
            task,
            persistent: None,
        }
    }

    async fn shutdown(self) {
        self.stop.send(()).unwrap();
        timeout(WAIT, self.task).await.unwrap().unwrap().unwrap();
    }

    async fn open_control(&self) -> http1::SendRequest<Body> {
        let socket = timeout(WAIT, TcpStream::connect(self.api))
            .await
            .expect("timed out opening control connection")
            .unwrap();
        let (sender, connection) = http1::handshake(TokioIo::new(socket)).await.unwrap();
        tokio::spawn(connection);
        sender
    }

    async fn send(&self, action: &str, auth: &str, tag: Option<&str>, body: Value) -> Reply {
        let (method, path) = action.split_once(' ').unwrap();
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("Host", self.api.to_string())
            .header("Content-Type", "application/json");
        if !auth.is_empty() {
            req = req.header("Authorization", auth);
        }
        if let Some(tag) = tag {
            req = req.header("If-Match", tag);
        }
        let body = if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        };
        let request = req.body(body).unwrap();
        timeout(WAIT, async {
            let response = match &self.persistent {
                Some(client) => client.lock().await.send_request(request).await,
                None => self.open_control().await.send_request(request).await,
            }
            .unwrap();
            let code = response.status().as_u16();
            let tag = response
                .headers()
                .get("etag")
                .map(|v| v.to_str().unwrap().to_owned())
                .unwrap_or_default();
            let bytes = to_bytes(Body::new(response.into_body()), 16 * 1024 * 1024)
                .await
                .unwrap();
            let data = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap()
            };
            Reply { code, tag, data }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {action}"))
    }

    async fn request(&self, action: &str, auth: &str, body: Value) -> Reply {
        self.send(action, auth, None, body).await
    }

    async fn get(&self, path: &str) -> Reply {
        let reply = self
            .request(&format!("GET {path}"), AUTH, Value::Null)
            .await;
        assert_eq!(reply.code, 200, "{path}");
        reply
    }

    async fn put(&self, path: &str, body: Value, tag: &str) -> Reply {
        self.send(&format!("PUT {path}"), AUTH, Some(tag), body)
            .await
    }

    async fn tunnel(&self, expected: u8) -> TcpStream {
        let mut client = TcpStream::connect(self.proxy).await.unwrap();
        client
            .write_all(b"CONNECT site.invalid:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        expect(&mut client, b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
        expect(&mut client, &[expected]).await;
        client
    }
}

#[tokio::test]
async fn listeners_drain_tcp_and_udp_sessions_together() {
    use support::*;
    let s = Server::start().await;
    let tag = s.get("/configs").await.tag;
    let rules = s.yaml.replace(
        "MATCH,outer",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n  - MATCH,outer",
    );
    assert_eq!(
        s.put("/configs", json!({"payload":rules}), &tag).await.code,
        204
    );
    let dest = udp().await;
    let mut sessions = Vec::new();
    for id in 0..8u8 {
        let stream = s.tunnel(b'A').await;
        let (control, relay) = associate(s.proxy, 0).await;
        let client = udp().await;
        round_trip(&client, relay, &dest, &[id]).await;
        sessions.push((stream, control, relay, client));
    }
    let entries = s.get("/connections").await.data;
    assert_eq!(entries["connections"].as_array().unwrap().len(), 16);
    s.stop.send(()).unwrap();
    timeout(WAIT, async {
        while TcpStream::connect(s.proxy).await.is_ok() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    // New connections are refused. Both kinds of existing sessions must
    // still be able to exchange data until their clients close.
    for (i, (mut stream, _control, relay, client)) in sessions.into_iter().enumerate() {
        let data = [i as u8; 128];
        stream.write_all(&data).await.unwrap();
        expect(&mut stream, &data).await;
        round_trip(&client, relay, &dest, &data).await;
    }
    timeout(WAIT, s.task).await.unwrap().unwrap().unwrap();
}

#[test]
fn configuration_requires_a_private_controller_and_secret() {
    for invalid in [
        "external-controller: 0.0.0.0:9090\nsecret: value",
        "external-controller: 127.0.0.1:9090",
        "external-controller: 127.0.0.1:9090\nsecret: ' '",
        "external-controller: 127.0.0.1:7890\nsecret: value",
        "secret: value",
    ] {
        assert!(
            Config::from_yaml(&format!(
                "mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n{invalid}"
            ))
            .is_err()
        );
    }
}

#[tokio::test]
async fn authenticate_validate_preview_and_guard_writes() {
    let s = Server::start().await;
    for path in [
        "GET /configs",
        "GET /traffic",
        "GET /logs",
        "GET /version?token=test-only-token",
        "PUT /configs",
    ] {
        assert_eq!(s.request(path, "", Value::Null).await.code, 401);
    }
    let caps = s.get("/lanford/v1/capabilities").await;
    assert_eq!(caps.data["revision"], 1);
    assert!(!caps.tag.is_empty());
    for path in [
        "/configs",
        "/version",
        "/rules",
        "/proxies",
        "/proxies/exit",
    ] {
        assert!(
            !s.get(path)
                .await
                .data
                .to_string()
                .contains("test-only-token")
        );
    }
    let changed = s
        .yaml
        .replace("MATCH,outer", "IP-CIDR,10.0.0.0/8,REJECT\n  - MATCH,outer");
    let validate = s
        .request(
            "POST /lanford/v1/config/validate",
            AUTH,
            json!({"payload":changed}),
        )
        .await;
    assert_eq!(validate.data["valid"], true);
    let preview = s.request("POST /lanford/v1/routes/preview", AUTH, json!({
        "payload": changed,
        "samples": [{"target":"site.invalid:443"},{"target":"site.invalid:443","ip":"10.1.2.3"}]
    })).await;
    assert_eq!(preview.tag, caps.tag);
    assert_eq!(preview.data["needs_dns"], 1);
    assert_eq!(preview.data["added_dns"], 2);
    assert_eq!(preview.data["to_direct"], 0);
    assert_eq!(
        preview.data["results"][1]["candidate"]["outbound"],
        "REJECT"
    );
    assert_eq!(s.get("/configs").await.tag, caps.tag);

    for (body, code) in [
        (json!({"path":"config.yaml"}), 400),
        (
            json!({"payload":s.yaml.replace("MATCH,outer","MATCH,missing")}),
            422,
        ),
        (
            json!({"payload":s.yaml.replace("test-only-token","another-token")}),
            409,
        ),
        (
            json!({"payload":s.yaml.replace("mixed-port","socks-port")}),
            409,
        ),
    ] {
        let response = s.put("/configs?force=true", body, &caps.tag).await;
        assert_eq!(response.code, code);
        assert!(!response.data.to_string().contains("test-only-token"));
    }
    assert_eq!(
        s.put("/proxies/exit", json!({"name":"DIRECT"}), &caps.tag)
            .await
            .code,
        422
    );
    assert_eq!(s.get("/configs").await.tag, caps.tag);
    let (a, b) = tokio::join!(
        s.put("/configs", json!({"payload":changed}), &caps.tag),
        s.put("/proxies/exit", json!({"name":"B"}), &caps.tag)
    );
    let mut status = [a.code, b.code];
    status.sort();
    assert_eq!(status, [204, 412]);
    assert_eq!(s.get("/configs").await.data["revision"], 2);
    s.shutdown().await;
}

#[tokio::test]
async fn provider_bundle_is_previewed_and_published_atomically() {
    let s = Server::start().await;
    let base = s.get("/configs").await.tag;
    let mut existing = s.tunnel(b'A').await;
    let prefix = s.yaml.split_once("proxies:").unwrap().0;
    let yaml = format!(
        "{prefix}proxy-providers:
  feed: {{type: file, path: nodes.yaml}}
proxy-groups:
  - {{name: outer, type: select, use: [feed]}}
rules:
  - MATCH,outer"
    );
    let list = "proxies:
  - {name: edge, type: ss, server: 127.0.0.1, port: 8100, cipher: aes-128-gcm, password: test-node-password}";
    let bundle = json!({"payload":yaml, "providers":{"feed":list}});
    let valid = s
        .request("POST /lanford/v1/config/validate", AUTH, bundle.clone())
        .await;
    assert_eq!(valid.data["valid"], true);
    let mut input = bundle.clone();
    input["samples"] = json!([{"target":"site.invalid:443"}]);
    let preview = s
        .request("POST /lanford/v1/routes/preview", AUTH, input)
        .await;
    assert_eq!(preview.data["results"][0]["candidate"]["outbound"], "edge");
    assert_eq!(s.get("/configs").await.tag, base);
    let published = s.put("/configs", bundle, &base).await;
    assert_eq!(published.code, 204);
    let node = s.get("/proxies/edge").await;
    assert_eq!(node.data["type"], "Shadowsocks");
    assert_eq!(node.data["udp"], false);
    assert!(
        !s.get("/proxies")
            .await
            .data
            .to_string()
            .contains("test-node-password")
    );
    for bad in [
        json!({"payload":yaml}),
        json!({"payload":yaml,"providers":{"feed":"proxies: []"}}),
        json!({"payload":yaml,"providers":{"feed":list,"extra":list}}),
        json!({"payload":yaml,"providers":{"feed":list.replace("aes-128-gcm","none")}}),
        json!({"payload":yaml,"providers":{"feed":list.replace("name: edge","name: outer")}}),
        json!({"payload":yaml.replace("name: outer","name: other"),"providers":{"feed":list}}),
    ] {
        let response = s.put("/configs", bad, &published.tag).await;
        assert_eq!(response.code, 422);
        assert!(!response.data.to_string().contains("test-node-password"));
        assert_eq!(s.get("/configs").await.tag, published.tag);
    }
    existing.write_all(b"still connected").await.unwrap();
    expect(&mut existing, b"still connected").await;
    drop(existing);
    s.shutdown().await;
}

#[tokio::test]
async fn live_switch_reload_and_close_preserve_the_other_tunnel() {
    let s = Server::start().await;
    let mut first = s.tunnel(b'A').await;
    let initial = s.get("/proxies/exit").await;
    let chosen = s
        .put("/proxies/exit", json!({"name":"B"}), &initial.tag)
        .await;
    assert_eq!(chosen.code, 204);
    let mut second = s.tunnel(b'B').await;
    let next = s.yaml.replace(
        "MATCH,outer",
        "DOMAIN,blocked.invalid,REJECT\n  - MATCH,outer",
    );
    let updated = s
        .put("/configs", json!({"payload":next}), &chosen.tag)
        .await;
    assert_eq!(updated.code, 204);
    assert_eq!(s.get("/proxies/exit").await.data["now"], "B");
    assert_eq!(
        s.put("/configs", json!({"payload":"bad"}), &updated.tag)
            .await
            .code,
        422
    );
    let mut third = s.tunnel(b'B').await;
    for conn in [&mut first, &mut second, &mut third] {
        conn.write_all(b"echo").await.unwrap();
        expect(conn, b"echo").await;
    }
    let all = s.get("/connections").await.data;
    let list = all["connections"].as_array().unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(all["uploadTotal"], 12);
    assert_eq!(all["downloadTotal"], 15);
    for conn in list {
        let id = conn["id"].as_str().unwrap();
        let route = s
            .get(&format!("/lanford/v1/connections/{id}/decision"))
            .await
            .data;
        let revision = route["revision"].as_u64().unwrap();
        assert_eq!(route["outbound"], if revision == 1 { "A" } else { "B" });
        assert_eq!(route["rule_index"], if revision == 3 { 1 } else { 0 });
        if revision == 1 {
            assert_eq!(
                s.request(&format!("DELETE /connections/{id}"), AUTH, Value::Null)
                    .await
                    .code,
                204
            );
        }
    }
    let result = timeout(WAIT, first.read_u8()).await.unwrap();
    assert!(result.is_err());
    second.write_all(b"still here").await.unwrap();
    expect(&mut second, b"still here").await;
    let all = s.get("/connections").await.data;
    assert_eq!(all["connections"].as_array().unwrap().len(), 2);
    assert_eq!(all["uploadTotal"], 22);
    drop((first, second, third));
    s.shutdown().await;
}

#[tokio::test]
async fn websocket_subscriptions_report_real_traffic_and_redacted_logs() {
    let s = Server::start().await;
    let subscribe = |path: &str| {
        let mut request = format!("ws://{}{path}", s.api)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("authorization", "Bearer test-only-token".parse().unwrap());
        connect_async(request)
    };
    let (mut traffic, _) = subscribe("/traffic").await.unwrap();
    let (mut logs, _) = subscribe("/logs?level=debug").await.unwrap();
    let mut client = s.tunnel(b'A').await;
    client.write_all(b"bytes").await.unwrap();
    expect(&mut client, b"bytes").await;
    let event = timeout(WAIT, logs.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    assert!(event.contains("tunnel opened"));
    assert!(!event.contains("site.invalid"));
    let sample = timeout(WAIT, traffic.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    let sample: Value = serde_json::from_str(&sample).unwrap();
    assert_eq!(sample["upTotal"], 5);
    assert_eq!(sample["downTotal"], 6);
    drop(client);
    s.shutdown().await;
}

#[tokio::test]
async fn replacing_group_members_drops_an_obsolete_manual_choice() {
    let s = Server::start().await;
    let initial = s.get("/configs").await;
    let selected = s
        .put("/proxies/exit", json!({"name":"B"}), &initial.tag)
        .await;
    let candidate = s.yaml.replace("[A, B]", "[DIRECT, A]");
    let preview = s
        .request(
            "POST /lanford/v1/routes/preview",
            AUTH,
            json!({
                "payload": candidate,
                "samples": [{"target":"site.invalid:443"}]
            }),
        )
        .await;
    assert_eq!(preview.data["to_direct"], 1);
    assert_eq!(s.get("/proxies/exit").await.data["now"], "B");
    let committed = s
        .put("/configs", json!({"payload":candidate}), &selected.tag)
        .await;
    assert_eq!(committed.code, 204);
    assert_eq!(s.get("/proxies/exit").await.data["now"], "DIRECT");
    s.shutdown().await;
}

fn large_config(s: &Server, outbound: &str) -> String {
    use std::fmt::Write;
    let mut rules = String::new();
    for i in 0..99_999 {
        writeln!(rules, "  - DOMAIN,d{i}.test,REJECT").unwrap();
    }
    write!(rules, "  - MATCH,{outbound}").unwrap();
    s.yaml.replace("  - MATCH,outer", &rules)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "large configuration stress test, run in release mode"]
async fn reload_100k_rules_while_forwarding() {
    use std::time::Instant;

    let s = Server::start().await;
    let mut client = s.tunnel(b'A').await;
    let payload = large_config(&s, "B");
    let tag = s.get("/configs").await.tag;
    let request = json!({"payload": payload});
    let start = Instant::now();
    let mut count = 0_u64;
    let response = {
        let reload = s.put("/configs", request, &tag);
        tokio::pin!(reload);
        loop {
            tokio::select! {
                response = &mut reload => break response,
                _ = sleep(Duration::from_millis(1)) => {
                    client.write_all(&count.to_be_bytes()).await.unwrap();
                    expect(&mut client, &count.to_be_bytes()).await;
                    count += 1;
                }
            }
        }
    };
    eprintln!(
        "100000 rules, HTTP reload {:?}, {count} successful echoes",
        start.elapsed()
    );
    assert_eq!(response.code, 204);
    assert!(count > 0);
    let other = s.tunnel(b'B').await;
    client.write_all(b"last").await.unwrap();
    expect(&mut client, b"last").await;
    drop((client, other));
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "1000 loopback tunnels, 20 hot reloads, run separately in release mode"]
async fn reload_under_1000_tunnels() {
    stress_reload(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "reconnect on every control request while 1000 tunnels are active"]
async fn reconnect_under_1000_tunnels() {
    stress_reload(false).await;
}

async fn stress_reload(reuse: bool) {
    use futures_util::stream;
    use std::time::Instant;
    use tokio::{sync::watch, task::JoinSet};

    let mut s = Server::start().await;
    // Compare a single control connection with a fresh one for every request.
    if reuse {
        s.persistent = Some(Mutex::new(s.open_control().await));
    }
    let inputs = [large_config(&s, "B"), large_config(&s, "A")];
    let mut tag = s.get("/configs").await.tag;
    let tunnels: Vec<_> = stream::iter(0..1000)
        .map(|_| s.tunnel(b'A'))
        .buffer_unordered(32)
        .collect()
        .await;
    let (stop, _) = watch::channel(false);
    let mut echoes = JoinSet::new();
    for (id, mut client) in tunnels.into_iter().enumerate() {
        let mut done = stop.subscribe();
        echoes.spawn(async move {
            let mut sequence = 0u64;
            loop {
                let bytes = ((id as u64) << 32 | sequence).to_be_bytes();
                client.write_all(&bytes).await.unwrap();
                expect(&mut client, &bytes).await;
                sequence += 1;
                tokio::select! {
                    _ = done.changed() => break,
                    _ = sleep(Duration::from_millis(50)) => (),
                }
            }
            sequence
        });
    }
    let mut times = Vec::new();
    for round in 0..20 {
        let request = json!({"payload":inputs[round%2]});
        let start = Instant::now();
        let reply = s.put("/configs", request, &tag).await;
        times.push(start.elapsed());
        assert_eq!(reply.code, 204);
        assert_ne!(reply.tag, tag);
        tag = reply.tag;
        let invalid = s.put("/configs", json!({"payload":"bad"}), &tag).await;
        assert_eq!(invalid.code, 422);
        assert_eq!(s.get("/configs").await.tag, tag);
        drop(s.tunnel(if round % 2 == 0 { b'B' } else { b'A' }).await);
    }
    stop.send_replace(true);
    let mut total = 0;
    while let Some(result) = echoes.join_next().await {
        let count = result.unwrap();
        assert!(count > 1);
        total += count;
    }
    times.sort();
    let median = (times[9] + times[10]) / 2;
    eprintln!(
        "1000 tunnels, {total} echoes, 20 reloads, min {:?}, median {median:?}, max {:?}",
        times[0], times[19]
    );
    s.shutdown().await;
}
