use super::*;
use howl::identity::LocalIdentity;

struct Link {
    path: String,
    id: Id,
    secret: String,
    nonce: String,
    peer: howl::identity::PeerCertificate,
    key: SigningKey,
}

impl Link {
    async fn create(server: &Server, identity: &LocalIdentity, key: u8) -> Self {
        let peer = identity.certificate();
        let path = format!("{}/v1/device-links", server.url);
        let reply = success(
            Client::new()
                .post(&path)
                .json(&json!({"peer":hex::encode(peer.as_bytes())}))
                .send()
                .await
                .unwrap(),
        )
        .await;
        let id = string(&reply, "id");
        let secret = string(&reply, "secret");
        assert_ne!(id, secret);
        assert_eq!(reply["url"], format!("{WEB_ORIGIN}/link#{secret}"));
        Self {
            path: format!("{path}/{id}"),
            id: proof::decode(id).unwrap(),
            secret: secret.to_owned(),
            nonce: string(&reply, "nonce").to_owned(),
            peer,
            key: SigningKey::from_bytes(&[key; 32]),
        }
    }

    async fn poll(
        &self,
        nonce: &str,
        candidate: Option<&hosted::Candidate>,
        key: &SigningKey,
    ) -> Response {
        let body = candidate
            .map(serde_json::to_vec)
            .transpose()
            .unwrap()
            .unwrap_or_default();
        let signed = signing_bytes(
            AUDIENCE,
            self.id,
            "device-link",
            proof::decode(nonce).unwrap(),
            [0; 32],
            &body,
        );
        let mut data = json!({"nonce":nonce,"signature":hex::encode(key.sign(&signed).to_bytes())});
        if let Some(candidate) = candidate {
            data["candidate"] = json!(candidate);
        }
        Client::new()
            .post(format!("{}/poll", self.path))
            .json(&data)
            .send()
            .await
            .unwrap()
    }

    async fn browser(&self, owner: &Owner, server: &Server, decision: Option<&str>) -> Response {
        let (route, body) = if let Some(decision) = decision {
            (
                "decide",
                json!({"secret":self.secret,"device":hex::encode(self.peer.device_id()),"fingerprint":hex::encode(self.peer.fingerprint()),"decision":decision}),
            )
        } else {
            ("view", json!({"secret":self.secret}))
        };
        owner
            .http
            .post(format!("{}/api/device-links/{route}", server.url))
            .header("cookie", &owner.cookie)
            .header("origin", WEB_ORIGIN)
            .json(&body)
            .send()
            .await
            .unwrap()
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL roles"]
async fn device_link_redeems_exact_owner_approval_once() {
    let (control, server, account) = account_control().await;
    let (owner, outsider) = tokio::join!(
        Owner::sign_in(&control, account),
        Owner::sign_in(&control, account + 1)
    );
    let states = tempfile::tempdir().unwrap();
    let state = states.path().join("new");
    let identity = enrollment_identity(&state, [71, 72, 73, 74]);
    let link = Link::create(&server, &identity, 72).await;
    let duplicate = Link::create(&server, &identity, 72).await;
    assert_eq!(owner.view(&server).await["pending"], json!([]));
    let waiting = success(link.poll(&link.nonce, None, &link.key).await).await;
    assert_eq!(waiting["state"], "waiting");
    assert!(waiting.get("authority").is_none());
    assert!(waiting.get("credentials").is_none());
    let claimed = success(link.browser(&owner, &server, None).await).await;
    assert_eq!(claimed["state"], "pending");
    assert!(claimed.get("nonce").is_none());
    assert!(claimed.get("id").is_none());
    assert_eq!(
        success(duplicate.browser(&owner, &server, None).await).await,
        claimed
    );
    let pending =
        json!({"id":claimed["device"],"fingerprint":claimed["fingerprint"],"name":claimed["name"]});
    assert_eq!(owner.view(&server).await["pending"], json!([pending]));
    assert_eq!(outsider.view(&server).await["pending"], json!([]));
    for action in [None, Some("approve"), Some("deny")] {
        assert_eq!(
            link.browser(&outsider, &server, action).await.status(),
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        outsider.decide(&server, "approve", &pending).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        link.poll(&link.nonce, None, &link.key).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let bound = success(link.poll(string(&waiting, "nonce"), None, &link.key).await).await;
    let records = serde_json::from_value::<Vec<String>>(bound["authority"].clone()).unwrap();
    let candidate = hosted::candidate(&state, &records, string(&bound, "designation")).unwrap();
    let foreign = hosted::candidate(
        &states.path().join("other"),
        &records,
        string(&bound, "designation"),
    )
    .unwrap();
    let nonce = string(&bound, "nonce");
    assert_eq!(
        link.poll(nonce, Some(&candidate), &SigningKey::from_bytes(&[99; 32]))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        link.poll(nonce, Some(&foreign), &link.key).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let still_waiting = success(link.poll(nonce, Some(&candidate), &link.key).await).await;
    assert_eq!(still_waiting["state"], "waiting");
    assert!(still_waiting.get("credentials").is_none());
    assert_eq!(
        owner.decide(&server, "approve", &pending).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(owner.view(&server).await["approved"], json!([]));
    assert_eq!(
        duplicate
            .browser(&owner, &server, Some("deny"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let redeemed = success(
        link.poll(string(&still_waiting, "nonce"), Some(&candidate), &link.key)
            .await,
    )
    .await;
    assert_eq!(redeemed["state"], "approved");
    assert_eq!(redeemed["credentials"]["session"]["github_id"], account);
    assert_eq!(
        redeemed["credentials"]["session"]["device_id"],
        claimed["device"]
    );
    assert_eq!(owner.view(&server).await["approved"], json!([pending]));
    assert_eq!(owner.view(&server).await["pending"], json!([]));
    assert_eq!(
        link.poll(string(&still_waiting, "nonce"), Some(&candidate), &link.key)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let current = success(
        reqwest::get(format!("{}/challenge", link.path))
            .await
            .unwrap(),
    )
    .await;
    let again = success(
        link.poll(string(&current, "nonce"), Some(&candidate), &link.key)
            .await,
    )
    .await;
    assert!(redeemed == again);
    let reject_peer = enrollment_identity(&states.path().join("reject"), [81, 82, 83, 84]);
    let reject = Link::create(&server, &reject_peer, 82).await;
    assert_eq!(
        success(reject.browser(&owner, &server, None).await).await["state"],
        "pending"
    );
    assert_eq!(
        reject.browser(&owner, &server, Some("deny")).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        success(reject.poll(&reject.nonce, None, &reject.key).await).await,
        json!({"state":"denied"})
    );
    let retry = Link::create(&server, &reject_peer, 82).await;
    assert_eq!(
        success(retry.browser(&owner, &server, None).await).await["state"],
        "denied"
    );
    assert_eq!(owner.view(&server).await["pending"], json!([]));
    assert_eq!(
        retry
            .browser(&owner, &server, Some("approve"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let native_rejected = Device::login(
        &control.pool,
        account,
        *reject.peer.device_id(),
        SigningKey::from_bytes(&[82; 32]),
    )
    .await;
    assert_eq!(native_rejected.view(&server).await["state"], "denied");
    let legacy_state = states.path().join("pending-native");
    let mixed_identity = enrollment_identity(&legacy_state, [51, 52, 53, 54]);
    let mixed = Link::create(&server, &mixed_identity, 52).await;
    let claim = success(mixed.browser(&owner, &server, None).await).await;
    let legacy = Device::login(
        &control.pool,
        account,
        *mixed.peer.device_id(),
        SigningKey::from_bytes(&[52; 32]),
    )
    .await;
    assert_eq!(
        mixed
            .browser(&owner, &server, Some("approve"))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let candidate =
        hosted::candidate(&legacy_state, &records, string(&bound, "designation")).unwrap();
    assert_eq!(
        legacy
            .post(
                &server,
                "/v1/network/devices",
                "network-register",
                &candidate
            )
            .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(legacy.view(&server).await["state"], "approved");
    let after = owner.view(&server).await;
    assert_eq!(after["pending"], json!([]));
    assert!(
        after["approved"]
            .as_array()
            .unwrap()
            .iter()
            .any(|device| device["id"] == claim["device"])
    );
    pool("HOWL_TEST_CONTROL_DATABASE_OWNER")
        .get()
        .await
        .unwrap()
        .execute(
            "UPDATE howl_control.device_links SET expires_at=now()-interval '1 minute' WHERE id=$1",
            &[&&link.id[..]],
        )
        .await
        .unwrap();
    assert_eq!(
        link.browser(&owner, &server, None).await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL roles"]
async fn team_invite_requires_the_target_github_account_and_owner_approval() {
    let (control, server, account) = account_control().await;
    let (owner, guest, outsider) = tokio::join!(
        Owner::sign_in_as(&control, account, Some("team-owner")),
        Owner::sign_in_as(&control, account + 1, Some("Teammate")),
        Owner::sign_in_as(&control, account + 2, Some("uninvited")),
    );
    let session = success(
        guest
            .http
            .get(format!("{}/api/session", server.url))
            .header("cookie", &guest.cookie)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(session["github_login"], "Teammate");
    let invite = success(
        owner
            .http
            .post(format!("{}/api/team/invites", server.url))
            .header("origin", WEB_ORIGIN)
            .header("cookie", &owner.cookie)
            .json(&json!({"github_login":"@Teammate"}))
            .send()
            .await
            .unwrap(),
    )
    .await;
    let code = string(&invite, "code");
    let states = tempfile::tempdir().unwrap();
    let state = states.path().join("teammate");
    let identity = enrollment_identity(&state, [61, 62, 63, 64]);
    let link = Link::create(&server, &identity, 62).await;
    let duplicate = Link::create(&server, &identity, 62).await;
    let join = |viewer: &Owner, link: &Link, path: &str, invite: Option<&str>| {
        viewer
            .http
            .post(format!("{}/api/device-links/view", server.url))
            .header("cookie", &viewer.cookie)
            .header("origin", WEB_ORIGIN)
            .json(&json!({"secret":link.secret,"join":path,"invite":invite}))
            .send()
    };
    for invite in [None, Some(""), Some("   ")] {
        assert_eq!(
            join(&guest, &link, "team", invite).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        join(&guest, &link, "own", Some(code))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        join(&outsider, &link, "team", Some(code))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let claimed = success(join(&guest, &link, "team", Some(code)).await.unwrap()).await;
    assert_eq!(claimed["network_owner"], "team-owner");
    assert_eq!(claimed["team"], true);
    assert_eq!(claimed["state"], "pending");
    assert_eq!(
        join(&guest, &duplicate, "team", Some(code))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        join(&guest, &link, "own", None).await.unwrap().status(),
        StatusCode::CONFLICT
    );
    let pending = owner.view(&server).await["pending"][0].clone();
    assert_eq!(pending["id"], claimed["device"]);
    assert_eq!(pending["fingerprint"], claimed["fingerprint"]);
    assert_eq!(pending["github_login"], "teammate");
    for other in [&guest, &outsider] {
        assert_eq!(other.view(&server).await["pending"], json!([]));
        assert_eq!(
            other.decide(&server, "approve", &pending).await,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        link.browser(&guest, &server, Some("approve"))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let bound = success(link.poll(&link.nonce, None, &link.key).await).await;
    let records = serde_json::from_value::<Vec<String>>(bound["authority"].clone()).unwrap();
    let candidate = hosted::candidate(&state, &records, string(&bound, "designation")).unwrap();
    let waiting = success(
        link.poll(string(&bound, "nonce"), Some(&candidate), &link.key)
            .await,
    )
    .await;
    assert_eq!(waiting["state"], "waiting");
    assert!(waiting.get("credentials").is_none());
    assert_eq!(
        owner.decide(&server, "approve", &pending).await,
        StatusCode::NO_CONTENT
    );
    let result = success(
        link.poll(string(&waiting, "nonce"), Some(&candidate), &link.key)
            .await,
    )
    .await;
    assert_eq!(result["state"], "approved");
    let credentials = &result["credentials"];
    let session = &credentials["session"];
    assert_eq!(session["github_id"], account + 1);
    let device = Device {
        key: link.key,
        session: crate::Credentials {
            access_token: string(credentials, "access_token").to_owned(),
            refresh_token: string(credentials, "refresh_token").to_owned(),
            expires_in: credentials["expires_in"].as_u64().unwrap() as u32,
            session: crate::PendingSession {
                id: string(session, "id").to_owned(),
                github_id: account + 1,
                device_id: string(session, "device_id").to_owned(),
                signing_key: string(session, "signing_key").to_owned(),
                team_owner: None,
            },
        },
    };
    let enrolled = device.view(&server).await;
    assert_eq!(enrolled["network"], claimed["network"]);
    assert_eq!(enrolled["state"], "approved");
    assert_eq!(owner.view(&server).await["approved"], json!([pending]));
    assert_eq!(guest.view(&server).await["approved"], json!([]));
    let hint = signed_hint(
        &link.peer,
        &device.key,
        howl::discovery::now().unwrap(),
        4201,
    );
    assert_eq!(
        send_hint(
            &guest.http,
            &server.url,
            &device.session,
            &device.key,
            &link.peer,
            &hint
        )
        .await,
        StatusCode::NO_CONTENT
    );
    for operation in ["network-approve", "network-register", "enrollment"] {
        assert_eq!(
            guest
                .http
                .post(format!("{}/v1/auth/challenge", server.url))
                .bearer_auth(&device.session.access_token)
                .json(&json!({"operation":operation}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let personal = success(join(&guest, &duplicate, "own", None).await.unwrap()).await;
    assert_eq!(personal["team"], false);
    assert_ne!(personal["network"], claimed["network"]);
    assert_eq!(
        join(&guest, &duplicate, "team", Some(code))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
}
