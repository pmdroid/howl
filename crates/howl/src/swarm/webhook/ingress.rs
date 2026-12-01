use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Path as RoutePath, Request, State},
    http::{HeaderMap, StatusCode},
    routing::post,
};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use zeroize::Zeroizing;

use crate::{identity::StateDirectory, remote_mcp};

use super::{Delivery, invalid, relay};

pub const DEFAULT_BIND: &str = "127.0.0.1:8486";
const MAX_BODY: usize = 512 * 1024;

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "lowercase")]
enum Provider {
    Linear,
    Sentry,
    Datadog,
}

impl Provider {
    fn secret_file(self) -> &'static str {
        match self {
            Self::Linear => "linear.secret",
            Self::Sentry => "sentry.secret",
            Self::Datadog => "datadog.secret",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    routes: BTreeMap<Provider, Route>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    sender: PathBuf,
    #[serde(default)]
    include_summary: bool,
}

struct Receiver {
    routes: BTreeMap<Provider, (Route, Zeroizing<String>)>,
    in_flight: Semaphore,
}

pub async fn serve(path: &Path, address: &str) -> io::Result<()> {
    let address = address
        .parse::<SocketAddr>()
        .ok()
        .filter(|address| address.ip().is_loopback())
        .ok_or_else(|| invalid("the webhook ingress requires a loopback address"))?;
    let directory = StateDirectory::open(path)?;
    let config: Config = serde_json::from_slice(&directory.read_bounded("ingress.json", 16_384)?)?;
    if config.routes.is_empty() {
        return Err(invalid("configure at least one webhook ingress route"));
    }
    let mut routes = BTreeMap::new();
    for (provider, route) in config.routes {
        let bytes = Zeroizing::new(directory.read_bounded(provider.secret_file(), 1024)?);
        let secret = std::str::from_utf8(&bytes)
            .map_err(|_| invalid("invalid webhook ingress credential"))?
            .trim();
        if secret.len() < 32 || secret.bytes().any(|byte| !byte.is_ascii_graphic()) {
            return Err(invalid("invalid webhook ingress credential"));
        }
        let sender = path.join(&route.sender);
        relay::check_sender(&sender)?;
        routes.insert(
            provider,
            (Route { sender, ..route }, Zeroizing::new(secret.to_owned())),
        );
    }
    let application = Router::new()
        .route("/howl-webhooks/{provider}", post(accept))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(Arc::new(Receiver {
            routes,
            in_flight: Semaphore::new(16),
        }));
    let listener = TcpListener::bind(address).await?;
    println!("Listening {}", listener.local_addr()?);
    axum::serve(listener, application).await
}

async fn accept(
    State(receiver): State<Arc<Receiver>>,
    RoutePath(provider): RoutePath<Provider>,
    request: Request,
) -> Result<StatusCode, StatusCode> {
    let (route, secret) = receiver
        .routes
        .get(&provider)
        .ok_or(StatusCode::NOT_FOUND)?;
    let _permit = receiver
        .in_flight
        .try_acquire()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let headers = request.headers().clone();
    if provider == Provider::Datadog
        && !remote_mcp::bearer_token(&headers)
            .is_some_and(|token| bool::from(token.as_bytes().ct_eq(secret.as_bytes())))
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let body = timeout(Duration::from_secs(5), Bytes::from_request(request, &()))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|rejection| rejection.status())?;
    let delivery = event(
        provider,
        secret.as_bytes(),
        &headers,
        &body,
        route.include_summary,
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .as_millis() as u64,
    )?;
    if let Some(delivery) = delivery {
        let bytes = Zeroizing::new(
            serde_json::to_vec(&delivery).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        );
        relay::send(&route.sender, &bytes)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    }
    Ok(StatusCode::OK)
}

fn event(
    provider: Provider,
    secret: &[u8],
    headers: &HeaderMap,
    body: &[u8],
    include_summary: bool,
    now_ms: u64,
) -> Result<Option<Delivery>, StatusCode> {
    let signature = match provider {
        Provider::Linear => Some("linear-signature"),
        Provider::Sentry => Some("sentry-hook-signature"),
        Provider::Datadog => None,
    };
    if let Some(name) = signature {
        let denied = StatusCode::UNAUTHORIZED;
        let mut values = headers.get_all(name).iter();
        let value = values.next().ok_or(denied)?;
        if values.next().is_some() {
            return Err(denied);
        }
        let mut signature = [0; 32];
        hex::decode_to_slice(value.as_bytes(), &mut signature).map_err(|_| denied)?;
        let mut mac = Hmac::<sha2_10::Sha256>::new_from_slice(secret).map_err(|_| denied)?;
        mac.update(body);
        mac.verify_slice(&signature).map_err(|_| denied)?;
    }

    let payload: Value = serde_json::from_slice(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let malformed = StatusCode::UNPROCESSABLE_ENTITY;
    let payload_digest = || hex::encode(Sha256::digest(body));
    let (event_id, source, title) = match provider {
        Provider::Linear => {
            if !payload["webhookTimestamp"]
                .as_u64()
                .is_some_and(|timestamp| timestamp.abs_diff(now_ms) <= 60_000)
            {
                return Err(StatusCode::UNAUTHORIZED);
            }
            if payload["type"].as_str() != Some("Issue") {
                return Ok(None);
            }
            let issue = &payload["data"];
            let reference = identifier(&issue["identifier"])
                .or_else(|| identifier(&issue["id"]))
                .filter(|value| value.contains('-'))
                .ok_or(malformed)?;
            (
                payload_digest(),
                format!("linear:{reference}"),
                &issue["title"],
            )
        }
        Provider::Sentry => {
            let issue = &payload["data"]["issue"];
            let alert = &payload["data"]["event"];
            if issue.is_null() && alert["issue_id"].is_null() {
                return Ok(None);
            }
            let (reference, title) = if issue.is_null() {
                (positive_number(&alert["issue_id"]), &alert["title"])
            } else {
                (positive_number(&issue["id"]), &issue["title"])
            };
            let reference = reference.ok_or(malformed)?;
            (payload_digest(), format!("sentry:{reference}"), title)
        }
        Provider::Datadog => {
            let event_id = identifier(&payload["event_id"]).ok_or(malformed)?;
            let source = match positive_number(&payload["monitor_id"]) {
                Some(monitor) => format!("datadog:monitor/{monitor}"),
                None => format!("datadog:event/{event_id}"),
            };
            (event_id, source, &payload["title"])
        }
    };
    let context = include_summary
        .then(|| {
            title
                .as_str()
                .map(str::trim)
                .filter(|text| !text.is_empty())
        })
        .flatten()
        .map(|text| text[..text.floor_char_boundary(1500)].to_owned());
    Ok(Some(Delivery {
        event_id,
        source,
        context,
    }))
}

fn identifier(value: &Value) -> Option<String> {
    let reference = match value {
        Value::String(reference) => reference.clone(),
        _ => value.as_u64()?.to_string(),
    };
    (!reference.is_empty()
        && reference.len() <= 128
        && reference
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte)))
    .then_some(reference)
}

fn positive_number(value: &Value) -> Option<String> {
    let value = identifier(value)?;
    value.parse::<u64>().ok().filter(|number| *number > 0)?;
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &[u8] = b"synthetic provider signing credential";
    const NOW: u64 = 1_800_000_000_000;

    fn signed(name: &'static str, body: &[u8]) -> HeaderMap {
        let mut mac = Hmac::<sha2_10::Sha256>::new_from_slice(SECRET).unwrap();
        mac.update(body);
        let mut headers = HeaderMap::new();
        headers.insert(
            name,
            hex::encode(mac.finalize().into_bytes()).parse().unwrap(),
        );
        headers
    }

    #[test]
    fn linear_checks_raw_body_and_the_signed_timestamp() {
        let body = json!({
            "type": "Issue", "webhookTimestamp": NOW,
            "data": { "identifier": "HOWL-42", "title": "A report" }
        });
        let raw = serde_json::to_vec(&body).unwrap();
        let mut headers = signed("linear-signature", &raw);
        let delivery = event(Provider::Linear, SECRET, &headers, &raw, false, NOW)
            .unwrap()
            .unwrap();
        assert_eq!(delivery.source, "linear:HOWL-42");
        assert!(delivery.context.is_none());
        headers.insert("linear-delivery", "changed-id".parse().unwrap());
        let replay = event(Provider::Linear, SECRET, &headers, &raw, true, NOW)
            .unwrap()
            .unwrap();
        assert_eq!(delivery.event_id, replay.event_id);
        assert_eq!(replay.context.as_deref(), Some("A report"));
        let reformatted = serde_json::to_vec_pretty(&body).unwrap();
        assert_eq!(
            event(Provider::Linear, SECRET, &headers, &reformatted, false, NOW).err(),
            Some(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            event(
                Provider::Linear,
                SECRET,
                &headers,
                &raw,
                false,
                NOW + 60_001
            )
            .err(),
            Some(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn sentry_uses_the_signed_issue_reference_and_ignores_unsigned_delivery_ids() {
        let raw =
            br#"{"action":"triggered","data":{"event":{"issue_id":"490","title":"Bad response"}}}"#;
        let mut headers = signed("sentry-hook-signature", raw);
        let original = event(Provider::Sentry, SECRET, &headers, raw, true, NOW)
            .unwrap()
            .unwrap();
        headers.insert("request-id", "different-id".parse().unwrap());
        let replay = event(Provider::Sentry, SECRET, &headers, raw, true, NOW)
            .unwrap()
            .unwrap();
        assert_eq!(original.source, "sentry:490");
        assert_eq!(original.event_id, replay.event_id);
        assert_eq!(
            event(Provider::Sentry, b"wrong secret", &headers, raw, false, NOW).err(),
            Some(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn datadog_keeps_the_event_id_when_using_a_monitor_reference() {
        let raw = br#"{"event_id":"2198","monitor_id":"42","title":"Queue latency"}"#;
        let delivery = event(
            Provider::Datadog,
            SECRET,
            &HeaderMap::new(),
            raw,
            false,
            NOW,
        )
        .unwrap()
        .unwrap();
        assert_eq!(delivery.source, "datadog:monitor/42");
        assert_eq!(delivery.event_id, "2198");
        assert!(delivery.context.is_none());
    }
}
