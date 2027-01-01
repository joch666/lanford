use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use axum::extract::{
    Query, State, WebSocketUpgrade,
    ws::{Message, WebSocket},
};
use axum::response::Response;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::broadcast;
use tokio::time::{sleep, timeout};

use super::{ApiError, App, Result};
use crate::config::Level;

// Compute one sample per second for all subscribers, none when idle.
pub(super) async fn sample(app: App) {
    let mut last = None;
    loop {
        if app.traffic.receiver_count() == 0 {
            last = None;
            app.traffic_started.notified().await;
            continue;
        } else {
            let now = Instant::now();
            let [up, down] = app.runtime.connections.totals();
            if let Some((time, u, d)) = last {
                let secs = now.duration_since(time).as_secs_f64();
                let rate = |bytes: u64| (bytes as f64 / secs).round() as u64;
                let data =
                    json!({"up":rate(up-u),"down":rate(down-d),"upTotal":up,"downTotal":down});
                let _ = app.traffic.send(data.to_string());
            }
            last = Some((now, up, down));
        }
        sleep(Duration::from_secs(1)).await;
    }
}

pub(super) async fn traffic(State(app): State<App>, ws: WebSocketUpgrade) -> Result<Response> {
    let stream = Stream::Traffic(app.traffic.subscribe());
    app.traffic_started.notify_one();
    upgrade(app, ws, stream)
}

#[derive(Deserialize)]
pub(super) struct Filter {
    level: Option<Level>,
}

pub(super) async fn logs(
    State(app): State<App>,
    Query(filter): Query<Filter>,
    ws: WebSocketUpgrade,
) -> Result<Response> {
    let stream = Stream::Logs(
        app.runtime.logs.subscribe(),
        filter.level.unwrap_or(Level::Info),
    );
    upgrade(app, ws, stream)
}

enum Stream {
    Traffic(broadcast::Receiver<String>),
    Logs(broadcast::Receiver<(Level, &'static str)>, Level),
}

fn upgrade(app: App, ws: WebSocketUpgrade, stream: Stream) -> Result<Response> {
    let permit = app
        .subscriptions
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::busy())?;
    Ok(ws
        .max_message_size(4096)
        .max_frame_size(4096)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            pump(socket, app, stream).await;
        }))
}

impl Stream {
    async fn next(&mut self) -> std::result::Result<String, broadcast::error::RecvError> {
        match self {
            Self::Traffic(rx) => rx.recv().await,
            Self::Logs(rx, min) => loop {
                let (level, message) = rx.recv().await?;
                if level >= *min {
                    return Ok(json!({"type":level,"payload":message}).to_string());
                }
            },
        }
    }
}

async fn pump(mut socket: WebSocket, app: App, mut stream: Stream) {
    let mut stop = app.stop.clone();
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            message = socket.recv() => match message {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                _ => continue,
            },
            event = stream.next() => match event {
                Ok(data) => {
                    let send = socket.send(Message::Text(data));
                    if !matches!(timeout(Duration::from_secs(3), send).await, Ok(Ok(()))) {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(count)) => {
                    if matches!(stream, Stream::Logs(..)) {
                        app.dropped.fetch_add(count, Relaxed);
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }
}
