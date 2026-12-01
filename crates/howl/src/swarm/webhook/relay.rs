use std::{io, path::Path, time::Duration};

use hmac::{Hmac, Mac};
use howl_envelope::Id;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::AesGcm128, kdf::HkdfSha256,
    kem::X25519HkdfSha256,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{OsRng, SeedableRng};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    control_client::{ControlClient, Service, read_response},
    identity::StateDirectory,
    interaction::LocalInteraction,
};

use super::{Delivery, MAX_BODY, authenticate, configuration, invalid, submit};

type RelayKem = X25519HkdfSha256;
const FILE: &str = "sender.json";
const PREFIX: &[u8; 4] = b"HWR1";
const INFO: &[u8] = b"howl/webhook-relay/v1";
const LIMIT: usize = 20 * 1024;
const PAGE: usize = 16;
const RESPONSE_LIMIT: usize = PAGE * (2 * LIMIT + 256) + 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Capability {
    origin: String,
    route: String,
    recipient_key: String,
    upload_token: String,
    rule: String,
    webhook_token: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Trigger {
    rule: String,
    token: String,
    delivery: Delivery,
}

#[derive(Deserialize)]
struct Pending {
    id: i64,
    route: String,
    ciphertext: String,
}

pub async fn pair(state: &Path, rule: &str, output: &Path, token: &str) -> io::Result<()> {
    super::super::recipe_name(rule)?;
    LocalInteraction::new(state).require_enrolled()?;
    if authenticate(state, rule, Some(token))?.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the webhook rule credential was rejected",
        ));
    }
    let directory = StateDirectory::open(state)?;
    let _lock = directory.lock("webhook-relay-config.lock")?;
    let key = directory.key("webhook-relay-route-key")?;
    let relay = ControlClient::open(state).await?;
    let certificate = relay.identity().certificate();
    let route = hex::encode(route_id(&key, rule));
    let recipient_key = hex::encode(certificate.encryption_public());
    let target = StateDirectory::open(output)?;
    let capability = match load_capability(&target) {
        Ok(file) => {
            if file.origin != relay.origin().as_str()
                || file.route != route
                || file.recipient_key != recipient_key
                || file.rule != rule
                || file.webhook_token != token
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "the sender directory contains a different capability",
                ));
            }
            file
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut upload = Zeroizing::new([0; 32]);
            getrandom::fill(&mut *upload).map_err(io::Error::other)?;
            let file = Capability {
                origin: relay.origin().to_string(),
                route: route.clone(),
                recipient_key,
                upload_token: hex::encode(upload.as_slice()),
                rule: rule.into(),
                webhook_token: token.into(),
            };
            let bytes = Zeroizing::new(serde_json::to_vec(&file)?);
            if !target.write(FILE, &bytes)? {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            file
        }
        Err(error) => return Err(error),
    };
    let upload = Zeroizing::new(decode(&capability.upload_token)?);
    signed(
        &relay,
        "configure",
        json!({
            "route": route,
            "upload_digest": hex::encode(Sha256::digest(upload.as_slice()))
        }),
        0,
    )
    .await?;
    Ok(())
}

pub async fn revoke(state: &Path, rule: &str) -> io::Result<()> {
    super::super::recipe_name(rule)?;
    let directory = StateDirectory::open(state)?;
    let _lock = directory.lock("webhook-relay-config.lock")?;
    let key = directory.key("webhook-relay-route-key")?;
    let relay = ControlClient::open(state).await?;
    signed(
        &relay,
        "configure",
        json!({
            "route": hex::encode(route_id(&key, rule)),
            "upload_digest": null
        }),
        0,
    )
    .await?;
    Ok(())
}

pub(super) fn check_sender(directory: &Path) -> io::Result<()> {
    load_capability(&StateDirectory::open(directory)?).map(|_| ())
}

pub async fn send(directory: &Path, input: &[u8]) -> io::Result<()> {
    if input.len() > MAX_BODY {
        return Err(invalid("webhook event exceeds the size limit"));
    }
    let delivery: Delivery =
        serde_json::from_slice(input).map_err(|_| invalid("invalid webhook event"))?;
    let capability = load_capability(&StateDirectory::open(directory)?)?;
    let bytes = Zeroizing::new(serde_json::to_vec(&Trigger {
        rule: capability.rule,
        token: capability.webhook_token,
        delivery,
    })?);
    let packet = encrypt(
        &decode(&capability.recipient_key)?,
        &decode(&capability.route)?,
        &bytes,
    )?;
    let (origin, http) = Service::connection(&capability.origin)?;
    let url = origin
        .join("/v1/webhook-relay/upload")
        .map_err(io::Error::other)?;
    let upload_token = Zeroizing::new(capability.upload_token);
    let response = http
        .post(url)
        .bearer_auth(&*upload_token)
        .header("Content-Type", "application/octet-stream")
        .body(packet)
        .send()
        .await
        .map_err(|_| io::Error::other("webhook relay upload failed"))?;
    match response.status() {
        StatusCode::ACCEPTED => Ok(()),
        StatusCode::UNAUTHORIZED => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the relay rejected the upload credential",
        )),
        StatusCode::TOO_MANY_REQUESTS => Err(io::Error::other("the webhook relay queue is full")),
        _ => Err(io::Error::other(
            "the webhook relay did not accept the delivery",
        )),
    }
}

pub async fn run(state: &Path) -> io::Result<()> {
    LocalInteraction::new(state).require_enrolled()?;
    configuration(state)?;
    let directory = StateDirectory::open(state)?;
    let _lock = directory.lock("webhook-relay-run.lock")?;
    let key = directory.key("webhook-relay-route-key")?;
    let mut ticks = tokio::time::interval(Duration::from_secs(5));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut interrupted = false;
    println!("Polling encrypted webhook relay.");
    loop {
        ticks.tick().await;
        match poll(state, &key).await {
            Ok(()) => interrupted = false,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Err(error),
            Err(_) if !interrupted => {
                eprintln!("Webhook relay polling is temporarily unavailable.");
                interrupted = true;
            }
            Err(_) => {}
        }
    }
}

async fn poll(state: &Path, route_key: &Id) -> io::Result<()> {
    let relay = ControlClient::open(state).await?;
    let mut after = 0;
    for _ in 0..32 {
        let body = signed(&relay, "fetch", json!({"after": after}), RESPONSE_LIMIT).await?;
        let pending: Vec<Pending> = serde_json::from_slice(&body)?;
        if pending.len() > PAGE {
            return Err(invalid("invalid webhook relay page"));
        }
        for record in &pending {
            if record.id <= after {
                return Err(invalid("invalid webhook relay cursor"));
            }
            after = record.id;
            if accept(state, &relay, route_key, record).await {
                signed(&relay, "ack", json!({"id": record.id}), 0).await?;
            }
        }
        if pending.len() < PAGE {
            break;
        }
    }
    Ok(())
}

async fn accept(state: &Path, relay: &ControlClient, route_key: &Id, record: &Pending) -> bool {
    let trigger = || -> io::Result<Trigger> {
        let packet = hex::decode(&record.ciphertext).map_err(io::Error::other)?;
        let route = decode(&record.route)?;
        let secret = Zeroizing::new(relay.identity().encryption_key().to_bytes());
        let plaintext = decrypt(&secret, &route, &packet)?;
        let trigger: Trigger = serde_json::from_slice(&plaintext)?;
        if route_id(route_key, &trigger.rule) != route {
            return Err(invalid("webhook relay rule does not match the route"));
        }
        Ok(trigger)
    };
    let Ok(trigger) = trigger() else {
        return true;
    };
    let token = Zeroizing::new(trigger.token);
    let rule = match authenticate(state, &trigger.rule, Some(&token)) {
        Ok(Some(rule)) => rule,
        Ok(None) => return true,
        Err(_) => return false,
    };
    let result = submit(state, &trigger.rule, Some(&token), rule, trigger.delivery).await;
    result.status().is_success()
        || (result.status().is_client_error() && result.status() != StatusCode::TOO_MANY_REQUESTS)
}

async fn signed(
    relay: &ControlClient,
    action: &str,
    body: Value,
    limit: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let body = serde_json::to_vec(&body)?;
    let response = relay
        .post_json(
            &format!("/v1/webhook-relay/{action}"),
            &format!("webhook-relay-{action}"),
            &body,
        )
        .await?;
    read_response(response, limit).await
}

fn load_capability(directory: &StateDirectory) -> io::Result<Capability> {
    let bytes = Zeroizing::new(directory.read_bounded(FILE, 32_768)?);
    serde_json::from_slice(&bytes).map_err(|_| invalid("invalid webhook relay sender file"))
}

fn route_id(key: &Id, rule: &str) -> Id {
    let mut mac = Hmac::<sha2_10::Sha256>::new_from_slice(key).expect("fixed route key length");
    mac.update(INFO);
    mac.update(rule.as_bytes());
    mac.finalize().into_bytes().into()
}

fn decode(input: &str) -> io::Result<Id> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(input, &mut bytes).map_err(|_| invalid("invalid webhook relay key"))?;
    Ok(bytes)
}

fn encrypt(recipient: &Id, route: &Id, plaintext: &[u8]) -> io::Result<Vec<u8>> {
    if plaintext.is_empty() || plaintext.len() + 52 > LIMIT {
        return Err(invalid("webhook relay delivery exceeds the size limit"));
    }
    let public = <RelayKem as Kem>::PublicKey::from_bytes(recipient)
        .map_err(|_| invalid("invalid webhook relay recipient"))?;
    let mut rng = ChaCha20Rng::try_from_rng(&mut OsRng).map_err(io::Error::other)?;
    let (encapsulation, mut sender) = hpke::setup_sender::<AesGcm128, HkdfSha256, RelayKem, _>(
        &OpModeS::Base,
        &public,
        INFO,
        &mut rng,
    )
    .map_err(|_| invalid("could not encrypt webhook delivery"))?;
    let ciphertext = sender
        .seal(plaintext, route)
        .map_err(|_| invalid("could not encrypt webhook delivery"))?;
    Ok([
        PREFIX.as_slice(),
        encapsulation.to_bytes().as_slice(),
        &ciphertext,
    ]
    .concat())
}

fn decrypt(secret: &Id, route: &Id, packet: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let malformed = || invalid("invalid encrypted webhook delivery");
    if !(53..=LIMIT).contains(&packet.len()) || !packet.starts_with(PREFIX) {
        return Err(malformed());
    }
    let private = <RelayKem as Kem>::PrivateKey::from_bytes(secret).map_err(|_| malformed())?;
    let encapsulation =
        <RelayKem as Kem>::EncappedKey::from_bytes(&packet[4..36]).map_err(|_| malformed())?;
    let mut receiver = hpke::setup_receiver::<AesGcm128, HkdfSha256, RelayKem>(
        &OpModeR::Base,
        &private,
        &encapsulation,
        INFO,
    )
    .map_err(|_| malformed())?;
    receiver
        .open(&packet[36..], route)
        .map(Zeroizing::new)
        .map_err(|_| malformed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_binds_ciphertext_to_the_recipient_and_route() {
        let private = <RelayKem as Kem>::PrivateKey::from_bytes(&[3; 32]).unwrap();
        let public = RelayKem::sk_to_pk(&private).to_bytes().into();
        let route = route_id(&[4; 32], "build-failed");
        let other = route_id(&[4; 32], "other-rule");
        let report = b"private report and webhook credential";
        let packet = encrypt(&public, &route, report).unwrap();
        assert!(!packet.windows(report.len()).any(|part| part == report));
        assert_eq!(
            decrypt(&[3; 32], &route, &packet).unwrap().as_slice(),
            report
        );
        assert!(decrypt(&[5; 32], &route, &packet).is_err());
        assert!(decrypt(&[3; 32], &other, &packet).is_err());
        let mut tampered = packet;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(decrypt(&[3; 32], &route, &tampered).is_err());
    }
}
