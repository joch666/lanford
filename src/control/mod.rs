mod streams;
mod update;

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::Serialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::time::timeout;
use uuid::Uuid;

use crate::{Config, Inbound, config::Controller, runtime::Runtime};

type App = Arc<Control>;
type Result<T> = std::result::Result<T, ApiError>;

struct Control {
    runtime: Arc<Runtime>,
    controller: Arc<Controller>,
    instance: Uuid,
    writes: Mutex<()>,
    uploads: Semaphore,
    workers: Arc<Semaphore>,
    subscriptions: Arc<Semaphore>,
    dropped: AtomicU64,
    traffic: tokio::sync::broadcast::Sender<String>,
    traffic_started: tokio::sync::Notify,
    stop: watch::Receiver<bool>,
}

impl Control {
    fn etag(&self, revision: u64) -> HeaderValue {
        HeaderValue::from_str(&format!("\"{}-{revision}\"", self.instance)).unwrap()
    }

    fn versioned(&self, revision: u64, value: impl IntoResponse) -> Response {
        let mut response = value.into_response();
        response
            .headers_mut()
            .insert(header::ETAG, self.etag(revision));
        response
    }

    // Keep the permit in the blocking task even if its HTTP caller disconnects.
    async fn work<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = self
            .workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::busy())?;
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        });
        timeout(Duration::from_secs(10), task)
            .await
            .map_err(|_| {
                ApiError(
                    StatusCode::REQUEST_TIMEOUT,
                    "timeout",
                    "operation timed out".into(),
                )
            })?
            .map_err(|_| {
                ApiError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "worker failed".into(),
                )
            })?
    }
}

struct ApiError(StatusCode, &'static str, String);

impl ApiError {
    fn missing() -> Self {
        Self(
            StatusCode::NOT_FOUND,
            "not_found",
            "resource not found".into(),
        )
    }
    fn busy() -> Self {
        Self(
            StatusCode::TOO_MANY_REQUESTS,
            "busy",
            "controller at capacity".into(),
        )
    }
    fn invalid(message: impl Into<String>) -> Self {
        Self(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            message.into(),
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"code":self.1,"message":self.2}))).into_response()
    }
}

async fn authenticate(State(app): State<App>, request: Request, next: Next) -> Response {
    let mut headers = request.headers().get_all(header::AUTHORIZATION).iter();
    let token = headers
        .next()
        .and_then(|h| h.as_bytes().strip_prefix(b"Bearer "));
    if headers.next().is_some()
        || !token.is_some_and(|v| bool::from(v.ct_eq(app.controller.secret.as_bytes())))
    {
        let mut response = ApiError(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Bearer token required".into(),
        )
        .into_response();
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return response;
    }
    // Reserve capacity before reading the request body. A queue of pending
    // reloads must not keep an unbounded number of complete YAML files alive.
    let _upload = match *request.method() {
        axum::http::Method::POST | axum::http::Method::PUT => match app.uploads.try_acquire() {
            Ok(permit) => Some(permit),
            Err(_) => return ApiError::busy().into_response(),
        },
        _ => None,
    };
    let mut response = match timeout(Duration::from_secs(30), next.run(request)).await {
        Ok(response) => response,
        Err(_) => {
            return ApiError(
                StatusCode::REQUEST_TIMEOUT,
                "timeout",
                "request timed out".into(),
            )
            .into_response();
        }
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn routes(app: App) -> Router {
    Router::new()
        .route("/version", get(version))
        .route("/configs", get(configs).put(update::reload))
        .route("/proxies", get(proxies))
        .route("/proxies/:name", get(proxy).put(update::select))
        .route("/rules", get(rules))
        .route("/connections", get(connections))
        .route("/connections/:id", delete(close))
        .route("/traffic", get(streams::traffic))
        .route("/logs", get(streams::logs))
        .route("/lanford/v1/capabilities", get(capabilities))
        .route("/lanford/v1/config/validate", post(update::validate))
        .route("/lanford/v1/routes/preview", post(update::preview))
        .route("/lanford/v1/connections/:id/decision", get(decision))
        .fallback(|| async { ApiError::missing() })
        .layer(DefaultBodyLimit::max(20 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(app.clone(), authenticate))
        .with_state(app)
}

pub(crate) async fn serve(
    listener: TcpListener,
    runtime: Arc<Runtime>,
    controller: Arc<Controller>,
    mut stop: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let app = Arc::new(Control {
        runtime,
        controller,
        instance: Uuid::new_v4(),
        writes: Mutex::new(()),
        uploads: Semaphore::new(4),
        workers: Arc::new(Semaphore::new(2)),
        subscriptions: Arc::new(Semaphore::new(32)),
        dropped: AtomicU64::new(0),
        traffic: tokio::sync::broadcast::channel(1).0,
        traffic_started: tokio::sync::Notify::new(),
        stop: stop.clone(),
    });
    let mut deadline = stop.clone();
    let server = axum::serve(listener, routes(app.clone())).with_graceful_shutdown(async move {
        let _ = stop.changed().await;
    });
    tokio::select! {
        _ = streams::sample(app) => (),
        result = server => result?,
        _ = async {
            let _ = deadline.changed().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        } => (),
    }
    Ok(())
}

async fn version() -> Json<Value> {
    Json(json!({"version":env!("CARGO_PKG_VERSION"),"meta":false,"name":"lanford"}))
}

async fn capabilities(State(app): State<App>) -> Response {
    let revision = app.runtime.active.load().number;
    let body = json!({
        "api_version": 1,
        "instance_id": app.instance.to_string(),
        "revision": revision,
        "operations": [
            "config.validate", "config.reload", "routes.preview", "proxies.select",
            "connections.decision", "connections.close", "traffic", "logs"
        ],
        "config_fields": [
            "port", "socks-port", "mixed-port", "allow-lan", "mode", "external-controller",
            "secret", "log-level", "proxies", "proxy-groups", "proxy-providers", "rules"
        ],
        "outbounds": ["direct", "reject", "socks5", "ss"],
        "networks": ["tcp", "udp"],
        "udp_inbounds": ["socks-port", "mixed-port"],
        "ss_ciphers": ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"],
        "proxy_provider_types": ["file"],
        "dropped_logs": app.dropped.load(Relaxed)
    });
    app.versioned(revision, Json(body))
}

async fn configs(State(app): State<App>) -> Response {
    let s = app.runtime.active.load();
    let mut data = json!({
        "port": 0, "mixed-port": 0, "socks-port": 0,
        "allow-lan": false, "mode": "rule",
        "log-level": s.config.log_level, "revision": s.number
    });
    for (kind, port) in &s.config.listeners {
        let field = match kind {
            Inbound::Mixed => "mixed-port",
            Inbound::Socks5 => "socks-port",
            Inbound::Http => "port",
        };
        data[field] = json!(port);
    }
    app.versioned(s.number, Json(data))
}

fn describe(cfg: &Config, name: &str) -> Option<Value> {
    let udp = cfg.udp_enabled(name);
    if let Some(group) = cfg.groups.get(name) {
        return Some(
            json!({"name":name,"type":"Selector","all":group.proxies,"now":cfg.selected(name),"udp":udp}),
        );
    }
    let kind = match name {
        "DIRECT" | "REJECT" => name,
        _ => match &cfg.nodes.get(name)?.protocol {
            crate::config::Protocol::Socks5(_) => "Socks5",
            crate::config::Protocol::Shadowsocks(_) => "Shadowsocks",
        },
    };
    Some(json!({"name":name,"type":kind,"udp":udp}))
}

async fn proxy(State(app): State<App>, Path(name): Path<String>) -> Result<Response> {
    let s = app.runtime.active.load();
    let value = describe(&s.config, &name).ok_or_else(ApiError::missing)?;
    Ok(app.versioned(s.number, Json(value)))
}

async fn proxies(State(app): State<App>) -> Result<Response> {
    let s = app.runtime.active.load_full();
    let revision = s.number;
    let response = app
        .work(move || {
            let cfg = &s.config;
            let mut map = serde_json::Map::new();
            for name in ["DIRECT", "REJECT"].into_iter().chain(
                cfg.nodes
                    .keys()
                    .chain(cfg.groups.keys())
                    .map(String::as_str),
            ) {
                map.insert(name.to_string(), describe(cfg, name).unwrap());
            }
            Ok(Json(json!({"proxies":map})).into_response())
        })
        .await?;
    Ok(app.versioned(revision, response))
}

#[derive(Serialize)]
struct Rule<'a> {
    index: usize,
    #[serde(rename = "type")]
    kind: &'a str,
    payload: &'a str,
    proxy: &'a str,
}

async fn rules(State(app): State<App>) -> Result<Response> {
    let s = app.runtime.active.load_full();
    let revision = s.number;
    let response = app
        .work(move || {
            let rules: Vec<_> = s
                .config
                .rules
                .iter()
                .enumerate()
                .map(|(index, line)| {
                    let mut parts = line.split(',').map(str::trim);
                    let kind = parts.next().unwrap();
                    let payload = if kind == "MATCH" {
                        ""
                    } else {
                        parts.next().unwrap()
                    };
                    Rule {
                        index,
                        kind,
                        payload,
                        proxy: parts.next().unwrap(),
                    }
                })
                .collect();
            #[derive(Serialize)]
            struct ResponseBody<'a> {
                rules: Vec<Rule<'a>>,
            }
            Ok(Json(ResponseBody { rules }).into_response())
        })
        .await?;
    Ok(app.versioned(revision, response))
}

async fn connections(State(app): State<App>) -> Result<Response> {
    let runtime = app.runtime.clone();
    app.work(move || Ok(Json(runtime.connections.view()).into_response()))
        .await
}

async fn decision(State(app): State<App>, Path(id): Path<String>) -> Result<Json<Value>> {
    let conn = app
        .runtime
        .connections
        .get(&id)
        .ok_or_else(ApiError::missing)?;
    Ok(Json(conn.decision()))
}

async fn close(State(app): State<App>, Path(id): Path<String>) -> Result<StatusCode> {
    let conn = app
        .runtime
        .connections
        .get(&id)
        .ok_or_else(ApiError::missing)?;
    conn.cancel.notify_one();
    Ok(StatusCode::NO_CONTENT)
}
