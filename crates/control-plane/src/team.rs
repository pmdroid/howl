use std::sync::Arc;

use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
use howl::identity::PeerCertificate;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_postgres::Transaction;
use zeroize::Zeroizing;

use crate::{ControlPlane, Error, Result, credential_digest, network, proof, random, web_login};

pub(crate) fn routes() -> Router<Arc<ControlPlane>> {
    Router::new().route("/api/team/invites", post(create))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
    github_login: String,
}

fn login(value: &str) -> Result<String> {
    let value = value.trim().trim_start_matches('@');
    if value.is_empty()
        || value.len() > 39
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(Error::Invalid);
    }
    Ok(value.to_ascii_lowercase())
}

async fn create(
    State(control): State<Arc<ControlPlane>>,
    headers: HeaderMap,
    Json(invite): Json<Invite>,
) -> Result<Json<Value>> {
    web_login::same_origin(&control, &headers)?;
    let viewer = web_login::viewer(&control, &headers).await?;
    let github_login = login(&invite.github_login)?;
    if viewer
        .login
        .as_ref()
        .is_some_and(|owner| owner.eq_ignore_ascii_case(&github_login))
    {
        return Err(Error::Invalid);
    }
    let mut conn = control.pool.get().await?;
    let tx = conn.transaction().await?;
    let network = network::hosted(&tx, viewer.github)
        .await?
        .ok_or(Error::Conflict)?;
    if network.signer.is_none() {
        return Err(Error::Conflict);
    }
    tx.execute(
        "DELETE FROM howl_control.team_invites WHERE owner_github_id=$1 AND expires_at<=now()",
        &[&viewer.github],
    )
    .await?;
    let secret = Zeroizing::new(random()?);
    if tx
        .execute(
            "INSERT INTO howl_control.team_invites(digest,owner_github_id,github_login,expires_at)
         SELECT $1,$2,$3,now()+interval '24 hours'
         WHERE (SELECT count(*) FROM howl_control.team_invites WHERE owner_github_id=$2) < 64",
            &[
                &&proof::hash(&secret[..])[..],
                &viewer.github,
                &github_login,
            ],
        )
        .await?
        != 1
    {
        return Err(Error::Wait);
    }
    tx.commit().await?;
    Ok(Json(
        json!({"code": hex::encode(&secret[..]), "github_login": github_login}),
    ))
}

pub(crate) async fn claim(
    tx: &Transaction<'_>,
    viewer: &web_login::Viewer,
    invite: &str,
) -> Result<i64> {
    let github_login = login(viewer.login.as_deref().ok_or(Error::Unauthorized)?)?;
    let digest = credential_digest(invite).map_err(|_| Error::NotFound)?;
    let row = tx
        .query_opt(
            "DELETE FROM howl_control.team_invites
         WHERE digest=$1 AND github_login=$2 AND owner_github_id<>$3 AND expires_at>now()
         RETURNING owner_github_id",
            &[&&digest[..], &github_login, &viewer.github],
        )
        .await?
        .ok_or(Error::NotFound)?;
    Ok(row.get(0))
}

pub(crate) async fn bind_device(
    tx: &Transaction<'_>,
    owner: i64,
    viewer: &web_login::Viewer,
    peer: &PeerCertificate,
    already_enrolled: bool,
) -> Result<()> {
    let github_login = login(viewer.login.as_deref().ok_or(Error::Unauthorized)?)?;
    if tx.execute(
        "INSERT INTO howl_control.team_devices (owner_github_id,device_id,fingerprint,member_github_id,github_login)
         SELECT $1,$2,$3,$4,$5 WHERE NOT $6 OR EXISTS (
            SELECT FROM howl_control.team_devices WHERE owner_github_id=$1 AND device_id=$2)
         ON CONFLICT(owner_github_id,device_id) DO UPDATE SET github_login=EXCLUDED.github_login
         WHERE team_devices.member_github_id=EXCLUDED.member_github_id AND team_devices.fingerprint=EXCLUDED.fingerprint",
        &[&owner, &&peer.device_id()[..], &&peer.fingerprint()[..], &viewer.github, &github_login, &already_enrolled],
    ).await? != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}
