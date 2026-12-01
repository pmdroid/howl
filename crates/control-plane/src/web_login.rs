use std::sync::Arc;

use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, header},
    middleware,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{ControlPlane, Error, Id, Result, account_network, credential_digest, proof, random};

const LOGIN: &str = "__Host-howl-login";
const OWNER: &str = "__Host-howl-owner";
const CALLBACK: &str = "/login/github/callback";
const NATIVE_CALLBACK: &str = "howl-workspace://signin";

pub(crate) fn routes() -> Router<Arc<ControlPlane>> {
    Router::new()
        .route("/login/github", get(start))
        .route("/login/native", get(native_start))
        .route(CALLBACK, get(callback))
        .route("/api/native/session", post(native_session))
        .route("/logout", post(logout))
        .route("/api/session", get(session))
        .layer(middleware::map_response(
            |mut response: Response| async move {
                response.headers_mut().insert(
                    header::REFERRER_POLICY,
                    HeaderValue::from_static("no-referrer"),
                );
                response
            },
        ))
}

fn origin(control: &ControlPlane) -> Result<&str> {
    control.web_origin.as_deref().ok_or(Error::Unauthorized)
}

pub(crate) fn same_origin(control: &ControlPlane, headers: &HeaderMap) -> Result<()> {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if origins.next().map(HeaderValue::as_bytes) != Some(origin(control)?.as_bytes())
        || origins.next().is_some()
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str> {
    let mut found = None;
    for header in headers.get_all(header::COOKIE) {
        for item in header.to_str().map_err(|_| Error::Unauthorized)?.split(';') {
            let Some((key, value)) = item.trim().split_once('=') else {
                continue;
            };
            if key != name {
                continue;
            }
            if found.is_some() || value.len() != 64 || !value.bytes().all(|c| c.is_ascii_hexdigit())
            {
                return Err(Error::Unauthorized);
            }
            found = Some(value);
        }
    }
    found.ok_or(Error::Unauthorized)
}

fn set_cookie(response: &mut Response, name: &str, value: &str, lifetime: u32) -> Result<()> {
    let policy = if name == LOGIN { "Lax" } else { "Strict" };
    let mut value = HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Secure; HttpOnly; SameSite={policy}; Max-Age={lifetime}"
    ))
    .map_err(|_| Error::Internal)?;
    value.set_sensitive(true);
    response.headers_mut().append(header::SET_COOKIE, value);
    Ok(())
}

async fn start(State(control): State<Arc<ControlPlane>>) -> Result<Response> {
    start_login(&control, None).await
}

#[derive(Deserialize)]
struct NativeStart {
    challenge: String,
}

async fn native_start(
    State(control): State<Arc<ControlPlane>>,
    Query(params): Query<NativeStart>,
) -> Result<Response> {
    start_login(&control, Some(proof::decode(&params.challenge)?)).await
}

async fn start_login(control: &ControlPlane, challenge: Option<Id>) -> Result<Response> {
    let redirect = format!("{}{CALLBACK}", origin(control)?);
    let state = random()?;
    let verifier = Zeroizing::new(hex::encode(random()?));
    let digest = proof::hash(verifier.as_bytes());
    let target = control.github.authorize_url(
        &redirect,
        &hex::encode(state),
        &URL_SAFE_NO_PAD.encode(digest),
    )?;
    let mut connection = control.pool.get().await?;
    let tx = connection.transaction().await?;
    tx.execute(
        "DELETE FROM howl_control.web_logins WHERE expires_at <= now()",
        &[],
    )
    .await?;
    tx.execute(
        "INSERT INTO howl_control.web_logins (state_digest,verifier_digest,expires_at,native_challenge)
         VALUES ($1,$2,now()+interval '10 minutes',$3)",
        &[&&proof::hash(&state)[..], &&digest[..], &challenge.as_ref().map(|value| value.as_slice())],
    )
    .await?;
    tx.commit().await?;
    let mut response = Redirect::to(&target).into_response();
    set_cookie(&mut response, LOGIN, &verifier, 600)?;
    Ok(response)
}

#[derive(Deserialize)]
struct Callback {
    code: Option<String>,
    state: String,
}

async fn callback(
    State(control): State<Arc<ControlPlane>>,
    headers: HeaderMap,
    Query(params): Query<Callback>,
) -> Result<Response> {
    let redirect = format!("{}{CALLBACK}", origin(&control)?);
    let state = credential_digest(&params.state).map_err(|_| Error::Unauthorized)?;
    let verifier = cookie(&headers, LOGIN)?;
    let consumed = control
        .pool
        .get()
        .await?
        .query_opt(
            "DELETE FROM howl_control.web_logins WHERE state_digest=$1 AND verifier_digest=$2
         AND expires_at > now() RETURNING native_challenge",
            &[&&state[..], &&proof::hash(verifier.as_bytes())[..]],
        )
        .await?
        .ok_or(Error::Unauthorized)?;
    let native_challenge = consumed.get::<_, Option<&[u8]>>(0);
    let Some(code) = params.code.filter(|v| !v.is_empty() && v.len() <= 256) else {
        let target = if native_challenge.is_some() {
            "howl-workspace://signin?error=cancelled"
        } else {
            "/devices"
        };
        let mut response = Redirect::to(target).into_response();
        set_cookie(&mut response, LOGIN, "", 0)?;
        return Ok(response);
    };
    let user = control.github.web_user(&code, &redirect, verifier).await?;
    let github_id = user.id;
    let mut connection = control.pool.get().await?;
    let tx = connection.transaction().await?;
    account_network::ensure(&control, &tx, github_id).await?;
    tx.execute(
        "UPDATE howl_control.networks SET github_login=$2
         WHERE github_id=$1 AND github_login IS DISTINCT FROM $2",
        &[&github_id, &user.login],
    )
    .await?;
    if let Some(challenge) = native_challenge {
        let code = Zeroizing::new(random()?);
        tx.execute(
            "DELETE FROM howl_control.native_login_grants WHERE expires_at <= now()",
            &[],
        )
        .await?;
        tx.execute(
            "INSERT INTO howl_control.native_login_grants (code_digest,challenge,github_id,github_login,expires_at)
             VALUES ($1,$2,$3,$4,now()+interval '1 minute')",
            &[&&proof::hash(&code[..])[..], &challenge, &github_id, &user.login],
        ).await?;
        tx.commit().await?;
        let mut response = Redirect::to(&format!(
            "{NATIVE_CALLBACK}?code={}",
            hex::encode(&code[..])
        ))
        .into_response();
        set_cookie(&mut response, LOGIN, "", 0)?;
        return Ok(response);
    }
    if let Ok(old) = cookie(&headers, OWNER).and_then(credential_digest) {
        tx.execute(
            "DELETE FROM howl_control.web_sessions WHERE token_digest=$1 AND NOT native",
            &[&&old[..]],
        )
        .await?;
    }
    tx.execute(
        "DELETE FROM howl_control.web_sessions WHERE expires_at <= now()",
        &[],
    )
    .await?;
    let token = Zeroizing::new(random()?);
    tx.execute(
        "INSERT INTO howl_control.web_sessions (token_digest,github_id,github_login,expires_at)
         VALUES ($1,$2,$3,now()+interval '12 hours')",
        &[&&proof::hash(&token[..])[..], &github_id, &user.login],
    )
    .await?;
    tx.commit().await?;
    let mut response = Redirect::to("/devices").into_response();
    set_cookie(&mut response, LOGIN, "", 0)?;
    set_cookie(&mut response, OWNER, &hex::encode(&token[..]), 43_200)?;
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeExchange {
    code: String,
    verifier: String,
}

#[derive(Serialize)]
struct NativeSession {
    token: String,
    github_login: Option<String>,
}

async fn native_session(
    State(control): State<Arc<ControlPlane>>,
    axum::Json(exchange): axum::Json<NativeExchange>,
) -> Result<axum::Json<NativeSession>> {
    origin(&control)?;
    let code = credential_digest(&exchange.code).map_err(|_| Error::Unauthorized)?;
    let challenge = credential_digest(&exchange.verifier).map_err(|_| Error::Unauthorized)?;
    let mut connection = control.pool.get().await?;
    let tx = connection.transaction().await?;
    let grant = tx.query_opt(
        "DELETE FROM howl_control.native_login_grants WHERE code_digest=$1 AND challenge=$2 AND expires_at>now()
         RETURNING github_id,github_login",
        &[&&code[..], &&challenge[..]],
    ).await?.ok_or(Error::Unauthorized)?;
    let github_id: i64 = grant.get(0);
    let github_login: Option<String> = grant.get(1);
    let token = Zeroizing::new(random()?);
    tx.execute(
        "DELETE FROM howl_control.web_sessions WHERE expires_at <= now()",
        &[],
    )
    .await?;
    tx.execute(
        "INSERT INTO howl_control.web_sessions (token_digest,github_id,github_login,expires_at,native)
         VALUES ($1,$2,$3,now()+interval '12 hours',true)",
        &[&&proof::hash(&token[..])[..], &github_id, &github_login],
    ).await?;
    tx.commit().await?;
    Ok(axum::Json(NativeSession {
        token: hex::encode(&token[..]),
        github_login,
    }))
}

fn session_credential(headers: &HeaderMap) -> Result<(Id, bool)> {
    let native = headers.contains_key(header::AUTHORIZATION);
    let token = if native {
        crate::bearer(headers)?
    } else {
        cookie(headers, OWNER)?
    };
    let digest = credential_digest(token).map_err(|_| Error::Unauthorized)?;
    Ok((digest, native))
}

pub(crate) async fn owner(control: &ControlPlane, headers: &HeaderMap) -> Result<i64> {
    Ok(viewer(control, headers).await?.github)
}

pub(crate) struct Viewer {
    pub(crate) github: i64,
    pub(crate) login: Option<String>,
}

pub(crate) async fn viewer(control: &ControlPlane, headers: &HeaderMap) -> Result<Viewer> {
    origin(control)?;
    let (digest, native) = session_credential(headers)?;
    let row = control.pool.get().await?.query_opt(
        "SELECT github_id, github_login FROM howl_control.web_sessions WHERE token_digest=$1 AND native=$2 AND expires_at > now()",
        &[&&digest[..], &native],
    ).await?.ok_or(Error::Unauthorized)?;
    Ok(Viewer {
        github: row.get(0),
        login: row.get(1),
    })
}

#[derive(serde::Serialize)]
struct OwnerSession {
    github_id: i64,
    github_login: Option<String>,
}

async fn session(
    State(control): State<Arc<ControlPlane>>,
    headers: HeaderMap,
) -> Result<axum::Json<OwnerSession>> {
    let viewer = viewer(&control, &headers).await?;
    Ok(axum::Json(OwnerSession {
        github_id: viewer.github,
        github_login: viewer.login,
    }))
}

async fn logout(State(control): State<Arc<ControlPlane>>, headers: HeaderMap) -> Result<Response> {
    same_origin(&control, &headers)?;
    let (digest, native) = session_credential(&headers)?;
    control
        .pool
        .get()
        .await?
        .execute(
            "DELETE FROM howl_control.web_sessions WHERE token_digest=$1 AND native=$2",
            &[&&digest[..], &native],
        )
        .await?;
    if native {
        return Ok(axum::http::StatusCode::NO_CONTENT.into_response());
    }
    let mut response = Redirect::to("/devices").into_response();
    set_cookie(&mut response, OWNER, "", 0)?;
    set_cookie(&mut response, LOGIN, "", 0)?;
    Ok(response)
}
