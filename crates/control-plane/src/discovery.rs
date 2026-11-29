use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use howl::{
    discovery::{HINT_LEN, MAX_ROUTE_SET_LEN, RouteHint, now, read_routes, route_set_times},
    discovery_client::{MESH_STATUS_OPERATION, MESH_STATUS_PATH},
    identity::{CERTIFICATE_LEN, PeerCertificate},
    transport::{MAX_REPORTED_PATHS, PeerPath, RelayUrl},
};
use serde::Deserialize;

use crate::{ControlPlane, Error, Result, bearer, enrollment, proof, request_proof};

const WRITE: &str = "discovery-write";
const READ: &str = "discovery-read";
const PUBLISH_LEN: usize = CERTIFICATE_LEN + HINT_LEN;

#[derive(Clone, Copy)]
enum Version {
    Hint,
    Set,
}

impl Version {
    fn table(self) -> &'static str {
        match self {
            Self::Hint => "route_hints",
            Self::Set => "route_sets",
        }
    }
}

pub(crate) fn routes() -> Router<Arc<ControlPlane>> {
    Router::new()
        .route(
            "/v1/discovery/hints",
            post(publish).layer(DefaultBodyLimit::max(PUBLISH_LEN)),
        )
        .route("/v1/discovery/hints/{device}", get(lookup))
        .route(
            MESH_STATUS_PATH,
            post(report_status).layer(DefaultBodyLimit::max(8192)),
        )
        .layer(Extension(Version::Hint))
        .merge(
            Router::new()
                .route(
                    "/v2/discovery/hints",
                    post(publish).layer(DefaultBodyLimit::max(CERTIFICATE_LEN + MAX_ROUTE_SET_LEN)),
                )
                .route("/v2/discovery/hints/{device}", get(lookup))
                .route(
                    "/v2/discovery/status",
                    post(report_status).layer(DefaultBodyLimit::max(16384)),
                )
                .layer(Extension(Version::Set)),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusReport {
    paths: Vec<PeerPath>,
    home_relay: Option<String>,
}

fn valid_relay(value: &str) -> bool {
    value.len() <= 255
        && value
            .parse::<RelayUrl>()
            .is_ok_and(|url| url.scheme() == "https")
}

async fn report_status(
    State(control): State<Arc<ControlPlane>>,
    Extension(version): Extension<Version>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode> {
    let StatusReport {
        paths: reports,
        home_relay,
    } = match version {
        Version::Hint => StatusReport {
            paths: serde_json::from_slice(&body).map_err(|_| Error::Invalid)?,
            home_relay: None,
        },
        Version::Set => serde_json::from_slice(&body).map_err(|_| Error::Invalid)?,
    };
    if reports.len() > MAX_REPORTED_PATHS
        || home_relay
            .as_deref()
            .is_some_and(|value| !valid_relay(value))
    {
        return Err(Error::Invalid);
    }
    let mut connection = control.pool.get().await?;
    let tx = connection.transaction().await?;
    let device = control
        .authorize_enrolled_in(
            &tx,
            MESH_STATUS_OPERATION,
            bearer(&headers)?,
            &request_proof(&headers)?,
            &body,
        )
        .await?;
    let mut paths = BTreeMap::new();
    for mut report in reports {
        let peer = proof::decode::<32>(&report.device)?;
        if peer == device.device_id()
            || report
                .relay
                .as_deref()
                .is_some_and(|value| !valid_relay(value))
        {
            return Err(Error::Invalid);
        }
        report.device = hex::encode(peer);
        paths.insert((peer, report.kind), report);
    }
    let value = serde_json::to_value(paths.into_values().collect::<Vec<_>>())
        .map_err(|_| Error::Internal)?;
    let updated = tx.execute(
        "INSERT INTO howl_control.mesh_status
         (account_id, device_id, device_sequence, authority_head, designation_digest, seen_at, paths, home_relay)
         SELECT e.account_id,e.device_id,e.sequence,e.authority_head,e.designation_digest,clock_timestamp(),$6,$7
         FROM howl_control.enrolled_devices e JOIN howl_control.enrollment_pins p ON p.account_id=e.account_id
            AND p.authority_head=e.authority_head AND p.designation_digest=e.designation_digest
         WHERE e.account_id=$1 AND e.device_id=$2 AND e.authority_head=$3 AND e.designation_digest=$4 AND e.signing_key=$5
         ON CONFLICT (account_id,device_id) DO UPDATE SET
            device_sequence=EXCLUDED.device_sequence, authority_head=EXCLUDED.authority_head,
            designation_digest=EXCLUDED.designation_digest, seen_at=EXCLUDED.seen_at, paths=EXCLUDED.paths,
            home_relay=EXCLUDED.home_relay
         WHERE mesh_status.seen_at <= EXCLUDED.seen_at",
        &[&&device.account_id()[..], &&device.device_id()[..], &&device.authority_head()[..],
          &&device.designation_digest()[..], &&device.signing_key()[..], &value, &home_relay],
    ).await?;
    tx.commit().await?;
    if updated == 1 {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(Error::Conflict)
    }
}

async fn publish(
    State(control): State<Arc<ControlPlane>>,
    Extension(version): Extension<Version>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode> {
    if matches!(version, Version::Hint) && body.len() != PUBLISH_LEN {
        return Err(Error::Invalid);
    }
    let Some((certificate, hint)) = body.split_at_checked(CERTIFICATE_LEN) else {
        return Err(Error::Invalid);
    };
    let peer = PeerCertificate::from_bytes(certificate.try_into().map_err(|_| Error::Invalid)?)
        .map_err(|_| Error::Invalid)?;
    let mut connection = control.pool.get().await?;
    let tx = connection.transaction().await?;
    let device = control
        .authorize_enrolled_in(
            &tx,
            WRITE,
            bearer(&headers)?,
            &request_proof(&headers)?,
            &body,
        )
        .await?;
    let sequence = enrollment::verify_peer_certificate(&tx, &device, &peer).await?;
    let now = now().map_err(|_| Error::Internal)?;
    let (issued, expires) = match version {
        Version::Hint => {
            let route = RouteHint::from_bytes(hint.try_into().map_err(|_| Error::Invalid)?);
            route
                .address(&peer, now)
                .map_err(|_| Error::Invalid)?
                .ok_or(Error::Invalid)?;
            (
                u64::from_be_bytes(*route.issued()),
                u64::from_be_bytes(*route.expires()),
            )
        }
        Version::Set => {
            read_routes(hint, &peer, now)
                .map_err(|_| Error::Invalid)?
                .ok_or(Error::Invalid)?;
            route_set_times(hint).ok_or(Error::Invalid)?
        }
    };
    let issued = i64::try_from(issued).map_err(|_| Error::Invalid)?;
    let expires = i64::try_from(expires).map_err(|_| Error::Invalid)?;
    let table = version.table();
    let changed = tx.execute(
        &format!("INSERT INTO howl_control.{table}
         (account_id, device_id, device_sequence, authority_head, designation_digest,
          issued_millis, expires_millis, hint)
         SELECT d.account_id, d.device_id, d.sequence, d.authority_head, d.designation_digest,
             $6, $7, $8 FROM howl_control.enrolled_devices d
         JOIN howl_control.enrollment_pins p ON p.account_id = d.account_id
            AND p.authority_head = d.authority_head AND p.designation_digest = d.designation_digest
         WHERE d.account_id = $1 AND d.device_id = $2 AND d.sequence = $3
             AND d.authority_head = $4 AND d.designation_digest = $5
             AND $7::bigint > floor(extract(epoch FROM clock_timestamp()) * 1000)
         ON CONFLICT (account_id, device_id) DO UPDATE SET device_sequence = EXCLUDED.device_sequence,
             authority_head = EXCLUDED.authority_head, designation_digest = EXCLUDED.designation_digest,
             issued_millis = EXCLUDED.issued_millis, expires_millis = EXCLUDED.expires_millis,
             hint = EXCLUDED.hint
         WHERE EXCLUDED.expires_millis > floor(extract(epoch FROM clock_timestamp()) * 1000)
             AND ({table}.device_sequence < EXCLUDED.device_sequence
              OR ({table}.device_sequence = EXCLUDED.device_sequence
                  AND ({table}.issued_millis < EXCLUDED.issued_millis
                    OR {table}.hint = EXCLUDED.hint)))"),
        &[&&device.account_id()[..], &&device.device_id()[..], &&sequence[..],
            &&device.authority_head()[..], &&device.designation_digest()[..], &issued, &expires, &hint],
    ).await?;
    tx.commit().await?;
    if changed != 1 {
        return Err(Error::Unauthorized);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn lookup(
    State(control): State<Arc<ControlPlane>>,
    Extension(version): Extension<Version>,
    Path(target): Path<String>,
    headers: HeaderMap,
) -> Result<Response> {
    let target = proof::decode::<32>(&target)?;
    let mut connection = control.pool.get().await?;
    let tx = connection.transaction().await?;
    let requester = control
        .authorize_enrolled_in(
            &tx,
            READ,
            bearer(&headers)?,
            &request_proof(&headers)?,
            &target,
        )
        .await?;
    let table = version.table();
    let row = tx.query_opt(
        &format!("SELECT h.hint FROM howl_control.{table} h
         JOIN howl_control.enrolled_devices d ON d.account_id = h.account_id AND d.device_id = h.device_id
            AND d.sequence = h.device_sequence AND d.authority_head = h.authority_head
            AND d.designation_digest = h.designation_digest
         JOIN howl_control.enrollment_pins p ON p.account_id = d.account_id
            AND p.authority_head = d.authority_head AND p.designation_digest = d.designation_digest
         JOIN howl_control.enrolled_devices r ON r.account_id = p.account_id AND r.device_id = $3
            AND r.authority_head = p.authority_head AND r.designation_digest = p.designation_digest
         WHERE h.account_id = $1 AND h.device_id = $2 AND r.signing_key = $4
            AND p.authority_head = $5 AND p.designation_digest = $6
            AND h.expires_millis > floor(extract(epoch FROM clock_timestamp()) * 1000)"),
        &[&&requester.account_id()[..], &&target[..], &&requester.device_id()[..],
          &&requester.signing_key()[..], &&requester.authority_head()[..], &&requester.designation_digest()[..]],
    ).await?;
    tx.commit().await?;
    let hint: Vec<u8> = row.ok_or(Error::Unauthorized)?.get(0);
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], hint).into_response())
}
