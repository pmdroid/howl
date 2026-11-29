use std::{
    collections::HashSet,
    io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use form_urlencoded::{Serializer, byte_serialize};
use reqwest::{Client, Url, header, redirect};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    io::AsyncReadExt,
    sync::{Mutex, Semaphore},
};
use zeroize::Zeroizing;

use super::{
    IntegrationPermission, configuration_error, hex32, resource_url, unix_time,
    valid_integration_id,
};

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_RESPONSE: usize = 16_384;
const MAX_SECRET: u64 = 8192;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub(super) provider: Provider,
    grants: Vec<Grant>,
}

#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Provider {
    pub(super) issuer: String,
    introspection_endpoint: String,
    client_id: String,
    client_secret_file: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    id: String,
    client_id: String,
    subject: String,
    channels: Vec<String>,
    permissions: Vec<IntegrationPermission>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    active: bool,
    iss: Option<String>,
    aud: Option<Audience>,
    sub: Option<String>,
    client_id: Option<String>,
    scope: Option<String>,
    token_type: Option<String>,
    exp: Option<u64>,
    nbf: Option<u64>,
}

#[derive(Debug)]
pub(super) enum Denial {
    Invalid,
    InsufficientScope,
    Unavailable,
}

pub(super) struct Verified {
    pub(super) id: String,
    pub(super) channels: Vec<[u8; 32]>,
    pub(super) permissions: Vec<IntegrationPermission>,
    pub(super) revision: [u8; 32],
    expires_at: u64,
}

pub(super) struct Verifier {
    provider: Provider,
    resource: String,
    client: Client,
    requests: Semaphore,
}

pub(super) struct Lease {
    verifier: Arc<Verifier>,
    token: Zeroizing<String>,
    expires_at: u64,
    checked_at: Mutex<Instant>,
}

pub(super) fn https_url(value: &str) -> bool {
    Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

fn valid_claim(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

impl Config {
    pub(super) fn valid(&self) -> bool {
        let mut ids = HashSet::new();
        let mut clients = HashSet::new();
        https_url(&self.provider.issuer)
            && https_url(&self.provider.introspection_endpoint)
            && valid_claim(&self.provider.client_id)
            && self.provider.client_secret_file.is_absolute()
            && self.grants.iter().all(|grant| {
                valid_integration_id(&grant.id)
                    && ids.insert(&grant.id)
                    && valid_claim(&grant.client_id)
                    && valid_claim(&grant.subject)
                    && clients.insert((&grant.client_id, &grant.subject))
                    && !grant.channels.is_empty()
                    && grant
                        .channels
                        .iter()
                        .all(|channel| hex32(channel).is_some())
                    && !grant.permissions.is_empty()
            })
    }

    fn grant(&self, id: &str) -> Option<&Grant> {
        self.grants.iter().find(|grant| grant.id == id)
    }

    fn verify(&self, resource: &str, claims: Claims, now: u64) -> Result<Verified, Denial> {
        let audience_matches = match claims.aud {
            Some(Audience::Single(value)) => value == resource,
            Some(Audience::Multiple(values)) => values.iter().any(|value| value == resource),
            None => false,
        };
        let expires_at = claims
            .exp
            .filter(|expires| *expires > now)
            .ok_or(Denial::Invalid)?;
        if !claims.active
            || claims.iss.as_deref() != Some(self.provider.issuer.as_str())
            || !audience_matches
            || claims
                .token_type
                .is_some_and(|kind| !kind.eq_ignore_ascii_case("bearer"))
            || claims.nbf.is_some_and(|not_before| not_before > now)
        {
            return Err(Denial::Invalid);
        }
        let grant = self
            .grants
            .iter()
            .find(|grant| {
                claims.client_id.as_deref() == Some(grant.client_id.as_str())
                    && claims.sub.as_deref() == Some(grant.subject.as_str())
            })
            .ok_or(Denial::Invalid)?;
        let scope = claims.scope.as_deref().unwrap_or_default();
        let permissions: Vec<_> = grant
            .permissions
            .iter()
            .copied()
            .filter(|permission| {
                scope
                    .split_ascii_whitespace()
                    .any(|value| value == permission.scope())
            })
            .collect();
        if permissions.is_empty() {
            return Err(Denial::InsufficientScope);
        }
        Ok(Verified {
            id: grant.id.clone(),
            channels: grant
                .channels
                .iter()
                .filter_map(|value| hex32(value))
                .collect(),
            revision: grant.revision(&permissions),
            permissions,
            expires_at,
        })
    }
}

impl Grant {
    fn revision(&self, permissions: &[IntegrationPermission]) -> [u8; 32] {
        Sha256::digest(serde_json::to_vec(&(self, permissions)).expect("serializable OAuth grant"))
            .into()
    }
}

impl Verifier {
    pub(super) fn new(provider: Provider, resource: String) -> io::Result<Self> {
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(redirect::Policy::none())
            .timeout(TIMEOUT)
            .build()
            .map_err(|_| configuration_error("could not initialize MCP OAuth client"))?;
        Ok(Self {
            provider,
            resource,
            client,
            requests: Semaphore::new(32),
        })
    }

    pub(super) fn matches_resource(&self, resource: &str) -> bool {
        resource_url(resource).is_ok_and(|url| self.resource == url.as_str())
    }

    async fn inspect(&self, config: &Config, token: &str) -> Result<Verified, Denial> {
        if self.provider != config.provider {
            return Err(Denial::Unavailable);
        }
        if config.grants.is_empty() {
            return Err(Denial::Invalid);
        }
        let _slot = self
            .requests
            .try_acquire()
            .map_err(|_| Denial::Unavailable)?;
        let secret = read_secret(&self.provider.client_secret_file).await?;
        let encoded_id: String = byte_serialize(self.provider.client_id.as_bytes()).collect();
        let encoded_secret = Zeroizing::new(byte_serialize(secret.as_bytes()).collect::<String>());
        let body = Serializer::new(String::new())
            .append_pair("token", token)
            .append_pair("token_type_hint", "access_token")
            .finish();
        let response = self
            .client
            .post(&self.provider.introspection_endpoint)
            .basic_auth(encoded_id, Some(encoded_secret.as_str()))
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|_| Denial::Unavailable)?;
        let bytes = crate::control_client::read_response(response, MAX_RESPONSE)
            .await
            .map_err(|_| Denial::Unavailable)?;
        let claims = serde_json::from_slice(&bytes).map_err(|_| Denial::Unavailable)?;
        config.verify(
            &self.resource,
            claims,
            unix_time().ok_or(Denial::Unavailable)?,
        )
    }

    pub(super) async fn authorize(
        self: &Arc<Self>,
        config: &Config,
        token: &str,
    ) -> Result<(Verified, Arc<Lease>), Denial> {
        let verified = self.inspect(config, token).await?;
        let lease = Lease {
            verifier: Arc::clone(self),
            token: Zeroizing::new(token.to_owned()),
            expires_at: verified.expires_at,
            checked_at: Mutex::new(Instant::now()),
        };
        Ok((verified, Arc::new(lease)))
    }
}

impl Lease {
    pub(super) async fn is_current(
        &self,
        config: &Config,
        resource: &str,
        id: &str,
        revision: [u8; 32],
        permissions: &[IntegrationPermission],
    ) -> bool {
        if !self.verifier.matches_resource(resource)
            || self.verifier.provider != config.provider
            || !unix_time().is_some_and(|now| now < self.expires_at)
            || !config
                .grant(id)
                .is_some_and(|grant| grant.revision(permissions) == revision)
        {
            return false;
        }
        let mut checked_at = self.checked_at.lock().await;
        if checked_at.elapsed() < CHECK_INTERVAL {
            return true;
        }
        if !self
            .verifier
            .inspect(config, &self.token)
            .await
            .is_ok_and(|verified| {
                verified.revision == revision && verified.expires_at == self.expires_at
            })
        {
            return false;
        }
        *checked_at = Instant::now();
        true
    }
}

async fn read_secret(path: &Path) -> Result<Zeroizing<String>, Denial> {
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| Denial::Unavailable)?;
    let meta = file.metadata().await.map_err(|_| Denial::Unavailable)?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        return Err(Denial::Unavailable);
    }
    let mut secret = Zeroizing::new(String::new());
    file.take(MAX_SECRET + 1)
        .read_to_string(&mut secret)
        .await
        .map_err(|_| Denial::Unavailable)?;
    if secret.len() as u64 > MAX_SECRET {
        return Err(Denial::Unavailable);
    }
    let length = secret.trim_end_matches(['\r', '\n']).len();
    secret.truncate(length);
    if secret.is_empty() || secret.chars().any(char::is_control) {
        return Err(Denial::Unavailable);
    }
    Ok(secret)
}

#[cfg(test)]
mod tests;
