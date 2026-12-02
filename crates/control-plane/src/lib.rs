use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use tokio_postgres::Row;
use zeroize::Zeroizing;

mod account_dashboard;
mod account_network;
mod device_details;
mod discovery;
mod enrollment;
mod github;
mod link;
mod login;
pub mod mailbox;
mod mailbox_http;
mod network;
mod proof;
mod sessions;
mod team;
mod web_login;
mod webhook_relay;

pub use enrollment::{EnrollmentPin, TrustedDevice, pin_enrollment};
pub use github::GitHub;
pub use proof::{Id, Proof, credential_digest, signing_bytes};
pub use sessions::{Credentials, PendingSession};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Configuration,
    Invalid,
    NotFound,
    Conflict,
    Unauthorized,
    Wait,
    Upstream,
    Internal,
}

impl From<tokio_postgres::Error> for Error {
    fn from(_: tokio_postgres::Error) -> Self {
        Self::Internal
    }
}

impl From<deadpool_postgres::PoolError> for Error {
    fn from(_: deadpool_postgres::PoolError) -> Self {
        Self::Internal
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::Configuration | Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Self::Conflict => (StatusCode::CONFLICT, "conflict"),
            Self::Invalid => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Wait => (StatusCode::TOO_MANY_REQUESTS, "wait_for_poll_interval"),
            Self::Upstream => (StatusCode::BAD_GATEWAY, "github_unavailable"),
        };
        (status, Json(serde_json::json!({ "error": code }))).into_response()
    }
}

pub struct ControlPlane {
    pool: Pool,
    github: GitHub,
    audience: Id,
    state_key: Zeroizing<Id>,
    web_origin: Option<String>,
}

impl ControlPlane {
    pub fn new(pool: Pool, github: GitHub, audience: Id, state_key: Zeroizing<Id>) -> Result<Self> {
        if audience == [0; 32] || *state_key == [0; 32] {
            return Err(Error::Configuration);
        }
        Ok(Self {
            pool,
            github,
            audience,
            state_key,
            web_origin: None,
        })
    }

    pub fn with_web_origin(mut self, value: &str) -> Result<Self> {
        let url = reqwest::Url::parse(value).map_err(|_| Error::Configuration)?;
        if url.scheme() != "https"
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::Configuration);
        }
        self.web_origin = Some(url.origin().ascii_serialization());
        Ok(self)
    }

    pub fn router(self: Arc<Self>) -> Router {
        let mut app = Router::new();
        if self.web_origin.is_some() {
            app = app
                .merge(web_login::routes())
                .merge(link::routes())
                .merge(device_details::routes())
                .merge(account_network::routes())
                .merge(team::routes())
                .merge(mailbox_http::settings_routes())
                .merge(account_dashboard::routes());
        }
        app.route("/healthz", get(health))
            .merge(enrollment::routes())
            .merge(network::routes())
            .merge(discovery::routes())
            .merge(mailbox_http::routes())
            .merge(webhook_relay::routes())
            .route("/v1/login/device", post(begin_login))
            .route("/v1/network/login/device", post(begin_network_login))
            .route("/v1/login/device/{id}/poll", post(poll_login))
            .route("/v1/auth/config", get(auth_config))
            .route("/v1/auth/challenge", post(challenge))
            .route("/v1/auth/session", get(session))
            .route("/v1/auth/refresh", post(refresh))
            .route("/v1/auth/revoke", post(revoke))
            .layer(DefaultBodyLimit::max(4096))
            .layer(middleware::from_fn(no_cache))
            .with_state(self)
    }
}

pub async fn migrate(pool: &Pool) -> Result<()> {
    let mut connection = pool.get().await?;
    let tx = connection.transaction().await?;
    tx.query_one("SELECT pg_advisory_xact_lock(4983033826038031201)", &[])
        .await?;
    tx.batch_execute(include_str!("../migrations/001_auth.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/002_enrollment.sql"))
        .await?;
    mailbox::migrate_in(&tx)
        .await
        .map_err(|_| Error::Internal)?;
    tx.batch_execute(include_str!("../migrations/004_discovery.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/005_network.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/006_network_login.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/007_device_denial.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/008_web_login.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/009_account_network.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/010_device_links.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/011_device_details.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/012_network_display_name.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/013_mesh_status.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/014_mailbox_opt_in.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/015_discovery_v2.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/016_team_invites.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/017_webhook_relay.sql"))
        .await?;
    tx.batch_execute(include_str!("../migrations/018_native_login.sql"))
        .await?;
    tx.commit().await?;
    Ok(())
}

fn random() -> Result<Id> {
    let mut result = [0; 32];
    getrandom::fill(&mut result).map_err(|_| Error::Internal)?;
    Ok(result)
}

fn id(row: &Row, column: usize) -> Result<Id> {
    row.try_get::<_, &[u8]>(column)?
        .try_into()
        .map_err(|_| Error::Internal)
}

#[derive(Serialize)]
struct AuthConfig {
    audience: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    browser_link_origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_names: Option<bool>,
}

async fn auth_config(State(control): State<Arc<ControlPlane>>) -> Json<AuthConfig> {
    Json(AuthConfig {
        audience: hex::encode(control.audience),
        browser_link_origin: control.web_origin.clone(),
        device_names: control.web_origin.as_ref().map(|_| true),
    })
}

async fn health(State(control): State<Arc<ControlPlane>>) -> StatusCode {
    match control.pool.get().await {
        Ok(connection) if connection.query_one("SELECT 1", &[]).await.is_ok() => {
            StatusCode::NO_CONTENT
        }
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn no_cache(request: axum::extract::Request, next: middleware::Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    response
}

async fn begin_login(
    State(control): State<Arc<ControlPlane>>,
    Json(candidate): Json<login::Candidate>,
) -> Result<Json<login::Login>> {
    control.begin_login(candidate, false).await.map(Json)
}

async fn begin_network_login(
    State(control): State<Arc<ControlPlane>>,
    Json(candidate): Json<login::Candidate>,
) -> Result<Json<login::Login>> {
    control.begin_login(candidate, true).await.map(Json)
}

async fn poll_login(
    State(control): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(proof): Json<Proof>,
) -> Result<Json<login::LoginStatus>> {
    control
        .poll_login(proof::decode(&id)?, &proof)
        .await
        .map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    operation: String,
    login: Option<String>,
}

#[derive(Serialize)]
struct Nonce {
    nonce: String,
}

async fn challenge(
    State(control): State<Arc<ControlPlane>>,
    headers: HeaderMap,
    Json(request): Json<Challenge>,
) -> Result<Json<Nonce>> {
    let nonce = match (request.operation.as_str(), request.login) {
        ("poll", Some(login)) => control.login_challenge(&login).await?,
        (_, None) => {
            control
                .session_challenge(&request.operation, bearer(&headers)?)
                .await?
        }
        _ => return Err(Error::Invalid),
    };
    Ok(Json(Nonce {
        nonce: hex::encode(nonce),
    }))
}

async fn session(
    State(control): State<Arc<ControlPlane>>,
    headers: HeaderMap,
) -> Result<Json<PendingSession>> {
    let token = bearer(&headers)?;
    let proof = request_proof(&headers)?;
    control
        .authorize("session", token, &proof, b"")
        .await
        .map(Json)
}

async fn refresh(
    State(control): State<Arc<ControlPlane>>,
    headers: HeaderMap,
    Json(proof): Json<Proof>,
) -> Result<Json<Credentials>> {
    control.refresh(bearer(&headers)?, &proof).await.map(Json)
}

async fn revoke(
    State(control): State<Arc<ControlPlane>>,
    headers: HeaderMap,
    Json(proof): Json<Proof>,
) -> Result<StatusCode> {
    control.revoke(bearer(&headers)?, &proof).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn bearer(headers: &HeaderMap) -> Result<&str> {
    header_value(headers, "authorization")?
        .strip_prefix("Bearer ")
        .filter(|token| token.len() == 64)
        .ok_or(Error::Unauthorized)
}

fn request_proof(headers: &HeaderMap) -> Result<Proof> {
    Ok(Proof {
        nonce: header_value(headers, "howl-nonce")?.into(),
        signature: header_value(headers, "howl-signature")?.into(),
    })
}

fn header_value<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .ok_or(Error::Unauthorized)
}

#[cfg(test)]
mod tests;
