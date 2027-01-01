use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use serde::Deserialize;
use serde_json::json;

use super::{ApiError, App, Result};
use crate::{Config, Decision, config::Level, runtime::Snapshot};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Payload {
    payload: String,
    #[serde(default)]
    providers: HashMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Choice {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Preview {
    payload: Option<String>,
    #[serde(default)]
    providers: HashMap<String, String>,
    samples: Vec<Sample>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    target: String,
    ip: Option<IpAddr>,
}

type Body<T> = std::result::Result<Json<T>, JsonRejection>;

fn invalid_json(error: JsonRejection) -> ApiError {
    let status = if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        error.status()
    } else {
        StatusCode::BAD_REQUEST
    };
    ApiError(
        status,
        "invalid_request",
        "expected a JSON body with supported fields".into(),
    )
}

fn compile(payload: &str, providers: HashMap<String, String>, current: &Config) -> Result<Config> {
    Config::from_bundle(payload, providers, Some(current)).map_err(|err| {
        // Deserializer messages can echo an invalid scalar, including a credential.
        if let Some(yaml) = err.downcast_ref::<serde_yaml_ng::Error>() {
            let location = yaml
                .location()
                .map(|loc| format!(" at line {}, column {}", loc.line(), loc.column()))
                .unwrap_or_default();
            return ApiError::invalid(format!("invalid YAML or unsupported field{location}"));
        }
        ApiError::invalid(format!("{err:#}"))
    })
}

fn check_version(app: &App, headers: &HeaderMap) -> Result<Arc<Snapshot>> {
    let s = app.runtime.active.load_full();
    let mut matches = headers.get_all(header::IF_MATCH).iter();
    if let Some(tag) = matches.next()
        && (matches.next().is_some() || (tag != "*" && tag != app.etag(s.number)))
    {
        return Err(ApiError(
            StatusCode::PRECONDITION_FAILED,
            "version_conflict",
            "configuration has changed".into(),
        ));
    }
    Ok(s)
}

fn requires_restart(active: &Config, next: &Config) -> bool {
    active.listeners != next.listeners || active.controller != next.controller
}

// Both writers hold the same mutex from version check to publication.
// Readers take a single immutable snapshot and never acquire the writer lock.
fn publish(app: &App, previous: &Snapshot, config: Config) -> Response {
    let number = previous.number + 1;
    app.runtime
        .active
        .store(Arc::new(Snapshot { number, config }));
    app.runtime.log(Level::Info, "configuration published");
    app.versioned(number, StatusCode::NO_CONTENT)
}

pub(super) async fn reload(
    State(app): State<App>,
    headers: HeaderMap,
    body: Body<Payload>,
) -> Result<Response> {
    let Json(input) = body.map_err(invalid_json)?;
    let _write = app.writes.lock().await;
    let s = check_version(&app, &headers)?;
    let base = s.clone();
    let next = app
        .work(move || {
            let mut config = compile(&input.payload, input.providers, &base.config)?;
            if requires_restart(&base.config, &config) {
                return Err(ApiError(
                    StatusCode::CONFLICT,
                    "restart_required",
                    "changing listeners or controller credentials requires restart".into(),
                ));
            }
            config.inherit_choices(&base.config);
            Ok(config)
        })
        .await?;
    Ok(publish(&app, &s, next))
}

pub(super) async fn select(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Body<Choice>,
) -> Result<Response> {
    let Json(input) = body.map_err(invalid_json)?;
    let _write = app.writes.lock().await;
    let s = check_version(&app, &headers)?;
    if !s.config.groups.contains_key(&name) {
        return Err(ApiError::missing());
    }
    let base = s.clone();
    let next = app
        .work(move || {
            let mut config = base.config.clone();
            config
                .select(&name, &input.name)
                .map_err(|_| ApiError::invalid("not a member of this group"))?;
            Ok(config)
        })
        .await?;
    Ok(publish(&app, &s, next))
}

pub(super) async fn validate(State(app): State<App>, body: Body<Payload>) -> Result<Response> {
    let Json(input) = body.map_err(invalid_json)?;
    let s = app.runtime.active.load_full();
    let revision = s.number;
    let restart = app
        .work(move || {
            let next = compile(&input.payload, input.providers, &s.config)?;
            Ok(requires_restart(&s.config, &next))
        })
        .await?;
    Ok(app.versioned(
        revision,
        Json(json!({"valid":true,"restart_required":restart,"revision":revision})),
    ))
}

pub(super) async fn preview(State(app): State<App>, body: Body<Preview>) -> Result<Response> {
    let Json(input) = body.map_err(invalid_json)?;
    if !(1..=1024).contains(&input.samples.len()) {
        return Err(ApiError::invalid("provide between 1 and 1024 samples"));
    }
    let s = app.runtime.active.load_full();
    let revision = s.number;
    let result = app
        .work(move || {
            let mut candidate = match input.payload {
                Some(payload) => Some(compile(&payload, input.providers, &s.config)?),
                None if input.providers.is_empty() => None,
                None => {
                    return Err(ApiError::invalid(
                        "providers require a configuration payload",
                    ));
                }
            };
            if let Some(next) = candidate.as_mut() {
                next.inherit_choices(&s.config);
            }
            let mut changes = 0;
            let mut needs_dns = 0;
            let mut added_dns = 0;
            let mut to_direct = 0;
            let mut unblocked = 0;
            let mut rows = Vec::with_capacity(input.samples.len());
            for (index, sample) in input.samples.iter().enumerate() {
                let target = sample
                    .target
                    .parse()
                    .map_err(|_| ApiError::invalid(format!("invalid samples[{index}].target")))?;
                let current = s.config.decide(&target, sample.ip);
                let next = candidate.as_ref().map(|c| c.decide(&target, sample.ip));
                let changed = next.as_ref().is_some_and(|n| *n != current);
                let after = next.as_ref().unwrap_or(&current);
                changes += usize::from(changed);
                needs_dns += usize::from(matches!(after, Decision::NeedsDns { .. }));
                added_dns += usize::from(!uses_dns(&current) && uses_dns(after));
                if let (
                    Decision::Matched {
                        outbound: before, ..
                    },
                    Decision::Matched { outbound, .. },
                ) = (&current, after)
                {
                    to_direct += usize::from(*before != "DIRECT" && *outbound == "DIRECT");
                    unblocked += usize::from(*before == "REJECT" && *outbound != "REJECT");
                }
                rows.push(json!({
                    "target": sample.target, "current": current, "candidate": next,
                    "decision_changed": changed
                }));
            }
            let mut report = json!({
                "revision": revision, "changed": changes, "needs_dns": needs_dns,
                "added_dns": added_dns, "to_direct": to_direct, "unblocked": unblocked,
                "restart_required": candidate.is_some_and(|next| requires_restart(&s.config,&next))
            });
            report["results"] = serde_json::Value::Array(rows);
            Ok(report)
        })
        .await?;
    Ok(app.versioned(revision, Json(result)))
}

fn uses_dns(decision: &Decision<'_>) -> bool {
    !matches!(
        decision,
        Decision::Matched {
            dns_rule_index: None,
            ..
        }
    )
}
