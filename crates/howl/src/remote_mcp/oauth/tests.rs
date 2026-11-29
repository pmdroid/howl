use std::{
    collections::HashMap,
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicBool, Ordering},
};

use axum::{
    Json, Router,
    extract::{Request, State},
    routing::post,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::*;

const RESOURCE: &str = "https://howl.example.test/mcp";
const ISSUER: &str = "https://issuer.example.test/tenant";

fn config(endpoint: &str, secret: &Path) -> Config {
    serde_json::from_value(json!({
        "provider": {
            "issuer": ISSUER,
            "introspection_endpoint": endpoint,
            "client_id": "gateway:example",
            "client_secret_file": secret
        },
        "grants": [{
            "id": "bot",
            "client_id": "grok-client",
            "subject": "test-owner",
            "channels": [hex::encode([17; 32])],
            "permissions": ["send"]
        }]
    }))
    .unwrap()
}

fn claims(exp: u64) -> Value {
    json!({
        "active": true,
        "iss": ISSUER,
        "aud": [RESOURCE],
        "client_id": "grok-client",
        "sub": "test-owner",
        "scope": "howl:send howl:read",
        "token_type": "Bearer",
        "exp": exp,
    })
}

#[test]
fn binds_tokens_to_the_issuer_resource_client_user_and_scopes() {
    let config = config(
        "https://issuer.example.test/introspect",
        Path::new("/secret"),
    );
    assert!(config.valid());
    let now = 100;
    let value = claims(now + 60);
    let verified = config
        .verify(
            RESOURCE,
            serde_json::from_value(value.clone()).unwrap(),
            now,
        )
        .unwrap();
    assert_eq!(verified.id, "bot");
    assert!(verified.permissions == [IntegrationPermission::Send]);
    assert_eq!(verified.channels, [[17; 32]]);
    for (field, wrong) in [
        ("iss", json!("https://other.example.test")),
        ("aud", json!(["https://howl.example.test/other"])),
        ("aud", Value::Null),
        ("active", json!(false)),
        ("client_id", json!("other-client")),
        ("sub", json!("other-user")),
        ("exp", json!(now)),
        ("exp", Value::Null),
        ("nbf", json!(now + 1)),
        ("token_type", json!("refresh_token")),
    ] {
        let mut candidate = value.clone();
        candidate[field] = wrong;
        assert!(
            matches!(
                config.verify(RESOURCE, serde_json::from_value(candidate).unwrap(), now),
                Err(Denial::Invalid)
            ),
            "{field}"
        );
    }
    let mut missing = value;
    missing["scope"] = json!("howl:read howl:send-with-extra");
    assert!(matches!(
        config.verify(RESOURCE, serde_json::from_value(missing).unwrap(), now),
        Err(Denial::InsufficientScope)
    ));
}

#[tokio::test]
async fn introspection_rechecks_an_open_lease_and_honors_local_revocation() {
    let temp = tempfile::tempdir().unwrap();
    let secret = temp.path().join("oauth-secret");
    std::fs::write(&secret, "test:client+secret\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    let active = Arc::new(AtomicBool::new(true));
    let expiry = unix_time().unwrap() + 60;
    let app = Router::new()
        .route(
            "/introspect",
            post(
                move |State(active): State<Arc<AtomicBool>>, request: Request| async move {
                    use base64::{Engine, engine::general_purpose::STANDARD};
                    let credentials = STANDARD
                        .decode(
                            request.headers()[header::AUTHORIZATION]
                                .to_str()
                                .unwrap()
                                .strip_prefix("Basic ")
                                .unwrap(),
                        )
                        .unwrap();
                    assert_eq!(credentials, b"gateway%3Aexample:test%3Aclient%2Bsecret");
                    let body = axum::body::to_bytes(request.into_body(), 1024)
                        .await
                        .unwrap();
                    let fields: HashMap<_, _> = form_urlencoded::parse(&body).collect();
                    assert_eq!(fields["token"], "sample+bearer&value");
                    assert_eq!(fields["token_type_hint"], "access_token");
                    let mut value = claims(expiry);
                    value["active"] = json!(active.load(Ordering::Relaxed));
                    Json(value)
                },
            ),
        )
        .with_state(Arc::clone(&active));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/introspect", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, app).await });
    let mut config = config(&endpoint, &secret);
    assert!(!config.valid());
    let verifier = Arc::new(Verifier {
        provider: config.provider.clone(),
        resource: RESOURCE.to_owned(),
        client: Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .build()
            .unwrap(),
        requests: Semaphore::new(1),
    });
    let (verified, lease) = verifier
        .authorize(&config, "sample+bearer&value")
        .await
        .unwrap();
    assert!(
        lease
            .is_current(
                &config,
                RESOURCE,
                &verified.id,
                verified.revision,
                &verified.permissions
            )
            .await
    );
    active.store(false, Ordering::Relaxed);
    *lease.checked_at.lock().await -= CHECK_INTERVAL;
    assert!(
        !lease
            .is_current(
                &config,
                RESOURCE,
                &verified.id,
                verified.revision,
                &verified.permissions
            )
            .await
    );
    active.store(true, Ordering::Relaxed);
    let (verified, lease) = verifier
        .authorize(&config, "sample+bearer&value")
        .await
        .unwrap();
    config.grants.clear();
    assert!(
        !lease
            .is_current(
                &config,
                RESOURCE,
                &verified.id,
                verified.revision,
                &verified.permissions
            )
            .await
    );
    task.abort();
}
