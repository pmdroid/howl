use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRequest, Path as RoutePath, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};

use crate::{identity::StateDirectory, interaction::LocalInteraction, remote_mcp, task_threads};

use super::{Start, launch, prepare_webhook, sources::SourceError};

pub mod ingress;
pub mod relay;

pub const DEFAULT_BIND: &str = "127.0.0.1:8471";
const CONFIG: &str = "swarm-webhooks.json";
pub const MAX_BODY: usize = 16_384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    rules: BTreeMap<String, Rule>,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Rule {
    token_sha256: String,
    channel: String,
    recipe: String,
    #[serde(default)]
    assignments: BTreeMap<String, String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    event_id: String,
    source: String,
    context: Option<String>,
}

#[derive(Clone)]
struct Receiver {
    state: Arc<PathBuf>,
    in_flight: Arc<Semaphore>,
}

fn invalid(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, text)
}

fn configuration(state: &Path) -> io::Result<Config> {
    let state = StateDirectory::open(state)?;
    let config: Config = serde_json::from_slice(&state.read_bounded(CONFIG, 65_536)?)
        .map_err(|_| invalid("invalid swarm-webhooks.json"))?;
    for (name, rule) in &config.rules {
        if super::recipe_name(name).is_err()
            || super::recipe_name(&rule.recipe).is_err()
            || task_threads::id(&rule.channel).is_err()
            || task_threads::id(&rule.token_sha256).is_err()
        {
            return Err(invalid(
                "invalid webhook rule name, recipe, channel, or token digest",
            ));
        }
    }
    Ok(config)
}

fn authenticate(state: &Path, name: &str, token: Option<&str>) -> io::Result<Option<Rule>> {
    let Some(token) = token else {
        return Ok(None);
    };
    if !(32..=8192).contains(&token.len()) || token.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Ok(None);
    }
    let digest = Sha256::digest(token.as_bytes());
    let rule = configuration(state)?.rules.remove(name);
    Ok(rule.filter(|rule| {
        task_threads::id(&rule.token_sha256)
            .is_ok_and(|stored| bool::from(stored.ct_eq(digest.as_slice())))
    }))
}

pub async fn receive(state: &Path, address: &str) -> io::Result<()> {
    let address: SocketAddr = address
        .parse()
        .map_err(|_| invalid("use a loopback address such as 127.0.0.1:8471"))?;
    if !address.ip().is_loopback() {
        return Err(invalid("the webhook listener requires a loopback address"));
    }
    LocalInteraction::new(state).require_enrolled()?;
    configuration(state)?;
    let listener = TcpListener::bind(address).await?;
    println!("Listening {}", listener.local_addr()?);
    axum::serve(listener, router(state)).await
}

fn router(state: &Path) -> Router {
    Router::new()
        .route("/webhooks/{rule}", post(accept))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(Receiver {
            state: Arc::new(state.to_path_buf()),
            in_flight: Arc::new(Semaphore::new(16)),
        })
}

async fn accept(
    State(receiver): State<Receiver>,
    RoutePath(name): RoutePath<String>,
    request: Request,
) -> Response {
    let headers = request.headers().clone();
    let token = remote_mcp::bearer_token(&headers);
    let rule = match authenticate(&receiver.state, &name, token) {
        Ok(Some(rule)) => rule,
        Ok(None) => return error(StatusCode::UNAUTHORIZED, "invalid webhook authorization"),
        Err(_) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "webhook configuration unavailable",
            );
        }
    };
    let Ok(_permit) = receiver.in_flight.try_acquire() else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "webhook receiver is busy");
    };
    let delivery = match timeout(
        Duration::from_secs(10),
        Json::<Delivery>::from_request(request, &()),
    )
    .await
    {
        Ok(Ok(Json(delivery))) => delivery,
        Ok(Err(rejection)) => return error(rejection.status(), "invalid webhook JSON"),
        Err(_) => return error(StatusCode::REQUEST_TIMEOUT, "webhook body timed out"),
    };
    submit(&receiver.state, &name, token, rule, delivery).await
}

async fn submit(
    state: &Path,
    name: &str,
    token: Option<&str>,
    rule: Rule,
    delivery: Delivery,
) -> Response {
    if delivery.event_id.is_empty()
        || delivery.event_id.len() > 128
        || delivery
            .event_id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return error(
            StatusCode::BAD_REQUEST,
            "use an event ID of up to 128 bytes",
        );
    }
    let Ok(channel) = task_threads::id(&rule.channel) else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "webhook configuration unavailable",
        );
    };
    let input = Start {
        recipe: rule.recipe.clone(),
        source: delivery.source,
        context: delivery.context,
        key: None,
        assignments: rule.assignments.clone(),
    };
    let plan = match prepare_webhook(state, channel, name, &delivery.event_id, input).await {
        Ok(plan) => plan,
        Err(failure) => return launch_error(failure),
    };
    match authenticate(state, name, token) {
        Ok(Some(current)) if current == rule => {}
        Ok(_) => {
            return error(
                StatusCode::UNAUTHORIZED,
                "webhook authorization or rule changed",
            );
        }
        Err(_) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "webhook configuration unavailable",
            );
        }
    }
    match launch(state, channel, plan).await {
        Ok(run) => reply(StatusCode::ACCEPTED, run),
        Err(failure) => launch_error(failure),
    }
}

fn launch_error(failure: io::Error) -> Response {
    let source = failure
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<SourceError>())
        .map(ToString::to_string);
    let (status, message) = match failure.kind() {
        io::ErrorKind::AlreadyExists => (
            StatusCode::CONFLICT,
            "event already belongs to a different launch",
        ),
        io::ErrorKind::InvalidInput => (StatusCode::BAD_REQUEST, "invalid webhook launch"),
        io::ErrorKind::NotFound => (
            StatusCode::NOT_FOUND,
            "webhook source or channel unavailable",
        ),
        io::ErrorKind::PermissionDenied => (
            StatusCode::FORBIDDEN,
            "webhook launch is outside the configured permissions",
        ),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            "webhook launch unavailable",
        ),
    };
    error(status, source.as_deref().unwrap_or(message))
}

fn error(status: StatusCode, message: &str) -> Response {
    reply(status, json!({"error": message}))
}

fn reply(status: StatusCode, body: Value) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn checks_rule_credentials_before_reading_a_bounded_delivery() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("state");
        let state = StateDirectory::open(&path).unwrap();
        let first = "a".repeat(64);
        let second = "b".repeat(64);
        let rule = |token: &str| {
            json!({
                "token_sha256": hex::encode(Sha256::digest(token.as_bytes())),
                "channel": "cd".repeat(32),
                "recipe": "bug-triage",
            })
        };
        state
            .write(
                CONFIG,
                &serde_json::to_vec(&json!({
                    "rules": { "first": rule(&first), "second": rule(&second) }
                }))
                .unwrap(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/webhooks/first", listener.local_addr().unwrap());
        let serving = tokio::spawn(async move { axum::serve(listener, router(&path)).await });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        for (token, body, expected) in [
            (None, "invalid JSON".into(), StatusCode::UNAUTHORIZED),
            (Some(&second), "{}".into(), StatusCode::UNAUTHORIZED),
            (Some(&first), "{".into(), StatusCode::BAD_REQUEST),
            (
                Some(&first),
                json!({"event_id": "trial-1", "source": "ci:42", "recipe": "product-triage"})
                    .to_string(),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                Some(&first),
                json!({"event_id": "trial 1", "source": "ci:42"}).to_string(),
                StatusCode::BAD_REQUEST,
            ),
            (
                Some(&first),
                json!({"event_id": "trial", "source": "ci:42", "context": "x".repeat(MAX_BODY)})
                    .to_string(),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ] {
            let mut request = client
                .post(&url)
                .header(header::CONTENT_TYPE, "application/json")
                .body(body);
            if let Some(token) = token {
                request = request.bearer_auth(token);
            }
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), expected);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
        serving.abort();
    }
}
