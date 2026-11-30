use std::sync::Arc;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::{Deserialize, Serialize};
use tokio_postgres::Transaction;

use crate::{ControlPlane, Error, TrustedDevice, bearer, proof, request_proof};

const CONFIGURE: &str = "webhook-relay-configure";
const FETCH: &str = "webhook-relay-fetch";
const ACK: &str = "webhook-relay-ack";
const LIMIT: usize = 20 * 1024;
const MAX_ROUTES: i64 = 16;
const MAX_DELIVERIES: i64 = 32;

pub(crate) fn routes() -> Router<Arc<ControlPlane>> {
    Router::new()
        .route("/v1/webhook-relay/configure", post(configure))
        .route(
            "/v1/webhook-relay/upload",
            post(upload).layer(DefaultBodyLimit::max(LIMIT)),
        )
        .route("/v1/webhook-relay/fetch", post(fetch))
        .route("/v1/webhook-relay/ack", post(acknowledge))
}

async fn authorize(
    plane: &ControlPlane,
    tx: &Transaction<'_>,
    operation: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> crate::Result<TrustedDevice> {
    plane
        .authorize_enrolled_in(
            tx,
            operation,
            bearer(headers)?,
            &request_proof(headers)?,
            body,
        )
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    route: String,
    upload_digest: Option<String>,
}

async fn configure(
    State(plane): State<Arc<ControlPlane>>,
    headers: HeaderMap,
    body: Bytes,
) -> crate::Result<StatusCode> {
    let request: Route = serde_json::from_slice(&body).map_err(|_| Error::Invalid)?;
    let route = proof::decode::<32>(&request.route)?;
    let mut db = plane.pool.get().await?;
    let tx = db.transaction().await?;
    let device = authorize(&plane, &tx, CONFIGURE, &headers, &body).await?;
    let account = device.account_id();
    let device = device.device_id();

    tx.query_one(
        "SELECT 1 FROM howl_control.enrolled_devices WHERE account_id = $1 AND device_id = $2 FOR UPDATE",
        &[&account.as_slice(), &device.as_slice()],
    ).await?;

    if let Some(upload_digest) = request.upload_digest {
        let digest = proof::decode::<32>(&upload_digest)?;
        let saved = tx.execute(
            "INSERT INTO howl_control.webhook_relay_routes (route, account_id, device_id, upload_digest)
             SELECT $1, $2, $3, $4
             WHERE EXISTS (SELECT 1 FROM howl_control.webhook_relay_routes
                           WHERE route = $1 AND account_id = $2 AND device_id = $3)
                OR (SELECT COUNT(*) FROM howl_control.webhook_relay_routes
                    WHERE account_id = $2 AND device_id = $3) < $5
             ON CONFLICT (route) DO UPDATE SET upload_digest = EXCLUDED.upload_digest
             WHERE webhook_relay_routes.account_id = $2 AND webhook_relay_routes.device_id = $3",
            &[&route.as_slice(), &account.as_slice(), &device.as_slice(), &digest.as_slice(), &MAX_ROUTES],
        ).await?;
        if saved != 1 {
            return Err(Error::Conflict);
        }
    } else {
        tx.execute(
            "DELETE FROM howl_control.webhook_relay_routes
             WHERE route = $1 AND account_id = $2 AND device_id = $3",
            &[&route.as_slice(), &account.as_slice(), &device.as_slice()],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn upload(
    State(plane): State<Arc<ControlPlane>>,
    headers: HeaderMap,
    body: Bytes,
) -> crate::Result<Response> {
    let token = crate::credential_digest(bearer(&headers)?).map_err(|_| Error::Unauthorized)?;
    if !(53..=LIMIT).contains(&body.len()) || !body.starts_with(b"HWR1") {
        return Err(Error::Invalid);
    }
    let mut db = plane.pool.get().await?;
    let tx = db.transaction().await?;
    let route = tx
        .query_opt(
            "SELECT r.route FROM howl_control.webhook_relay_routes r
         JOIN howl_control.enrolled_devices d USING (account_id, device_id)
         JOIN howl_control.enrollment_pins p USING (account_id, authority_head, designation_digest)
         WHERE r.upload_digest = $1 FOR UPDATE OF r",
            &[&token.as_slice()],
        )
        .await?
        .ok_or(Error::Unauthorized)?;
    let route = crate::id(&route, 0)?;
    let digest = proof::hash(&body);
    tx.execute(
        "DELETE FROM howl_control.webhook_relay_deliveries
         WHERE route = $1 AND expires_at <= clock_timestamp()",
        &[&route.as_slice()],
    )
    .await?;
    let row = tx
        .query_one(
            "SELECT COUNT(*), COALESCE(bool_or(digest = $2), false)
         FROM howl_control.webhook_relay_deliveries WHERE route = $1",
            &[&route.as_slice(), &digest.as_slice()],
        )
        .await?;
    if row.get::<_, bool>(1) {
        tx.commit().await?;
        return Ok(StatusCode::ACCEPTED.into_response());
    }
    if row.get::<_, i64>(0) >= MAX_DELIVERIES {
        return Ok(StatusCode::TOO_MANY_REQUESTS.into_response());
    }
    tx.execute(
        "INSERT INTO howl_control.webhook_relay_deliveries (route, digest, ciphertext)
         VALUES ($1, $2, $3)",
        &[&route.as_slice(), &digest.as_slice(), &&body[..]],
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::ACCEPTED.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fetch {
    after: i64,
}

#[derive(Serialize)]
struct Delivery {
    id: i64,
    route: String,
    ciphertext: String,
}

async fn fetch(
    State(plane): State<Arc<ControlPlane>>,
    headers: HeaderMap,
    body: Bytes,
) -> crate::Result<Json<Vec<Delivery>>> {
    let request: Fetch = serde_json::from_slice(&body).map_err(|_| Error::Invalid)?;
    if request.after < 0 {
        return Err(Error::Invalid);
    }
    let mut db = plane.pool.get().await?;
    let tx = db.transaction().await?;
    let device = authorize(&plane, &tx, FETCH, &headers, &body).await?;
    let rows = tx
        .query(
            "SELECT d.id, d.route, d.ciphertext FROM howl_control.webhook_relay_deliveries d
         JOIN howl_control.webhook_relay_routes r ON r.route = d.route
         WHERE r.account_id = $1 AND r.device_id = $2 AND d.id > $3
           AND d.expires_at > clock_timestamp() ORDER BY d.id LIMIT 16",
            &[
                &device.account_id().as_slice(),
                &device.device_id().as_slice(),
                &request.after,
            ],
        )
        .await?;
    let deliveries = rows
        .into_iter()
        .map(|row| Delivery {
            id: row.get(0),
            route: hex::encode(row.get::<_, &[u8]>(1)),
            ciphertext: hex::encode(row.get::<_, &[u8]>(2)),
        })
        .collect();
    tx.commit().await?;
    Ok(Json(deliveries))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    id: i64,
}

async fn acknowledge(
    State(plane): State<Arc<ControlPlane>>,
    headers: HeaderMap,
    body: Bytes,
) -> crate::Result<StatusCode> {
    let request: Ack = serde_json::from_slice(&body).map_err(|_| Error::Invalid)?;
    if request.id <= 0 {
        return Err(Error::Invalid);
    }
    let mut db = plane.pool.get().await?;
    let tx = db.transaction().await?;
    let device = authorize(&plane, &tx, ACK, &headers, &body).await?;
    tx.execute(
        "DELETE FROM howl_control.webhook_relay_deliveries d USING howl_control.webhook_relay_routes r
         WHERE d.route = r.route AND r.account_id = $1 AND r.device_id = $2 AND d.id = $3",
        &[&device.account_id().as_slice(), &device.device_id().as_slice(), &request.id],
    ).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn prune(plane: &ControlPlane) -> crate::Result<()> {
    plane
        .pool
        .get()
        .await?
        .execute(
            "DELETE FROM howl_control.webhook_relay_deliveries
         WHERE id IN (SELECT id FROM howl_control.webhook_relay_deliveries
                      WHERE expires_at <= clock_timestamp() ORDER BY expires_at LIMIT 1024)",
            &[],
        )
        .await?;
    Ok(())
}
