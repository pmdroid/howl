use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

use agent_client_protocol::v1::schema::{HttpHeader, McpServer, McpServerHttp, McpServerStdio};
use howl_envelope::Id;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    enrollment::ChannelPermission,
    identity::{LocalIdentity, StateDirectory},
    interaction::LocalInteraction,
    node, task_threads,
};

pub(crate) const PREFIX: &str = ":howl-catalog/v1 ";
const HOST: &str = "agent-catalog-host.json";
const MAX_CATALOG: u64 = 24 * 1024;
const MAX_SKILL: u64 = 8 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    entries: Vec<Entry>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    kind: Kind,
    agents: Option<BTreeSet<String>>,
    channels: Option<BTreeSet<String>>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Mcp,
    Skill,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Host {
    channel: String,
    publisher: String,
    approvals: BTreeMap<String, Approval>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    digest: String,
    binding: Binding,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Binding {
    Http {
        url: String,
        bearer_file: Option<String>,
    },
    Stdio {
        command: PathBuf,
        #[serde(default)]
        args: Vec<String>,
    },
    Skill {
        file: PathBuf,
    },
}

#[derive(Default)]
pub(crate) struct Access {
    pub(crate) fingerprint: Option<Id>,
    pub(crate) servers: Vec<McpServer>,
    pub(crate) skills: String,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 60
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        && value != "howl_repository"
}

impl Catalog {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() as u64 > MAX_CATALOG {
            return Err(invalid("catalog exceeds the size limit"));
        }
        let mut catalog: Self = serde_json::from_slice(bytes)?;
        let mut names = BTreeSet::new();
        for entry in &catalog.entries {
            if !name(&entry.name) || !names.insert(entry.name.clone()) {
                return Err(invalid("use unique catalog entry names"));
            }
            for scope in [&entry.agents, &entry.channels].into_iter().flatten() {
                for id in scope {
                    task_threads::id(id)?;
                    if id != &id.to_ascii_lowercase() {
                        return Err(invalid("use lowercase hexadecimal IDs in catalog scopes"));
                    }
                }
            }
        }
        if catalog.entries.len() > 32 {
            return Err(invalid("use at most 32 catalog entries"));
        }
        catalog
            .entries
            .sort_by(|left, right| left.name.cmp(&right.name));
        Ok(catalog)
    }
}

impl Entry {
    fn digest(&self) -> io::Result<String> {
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(self)?)))
    }

    fn applies(&self, agent: &str, channel: &str) -> bool {
        self.agents
            .as_ref()
            .is_none_or(|scope| scope.contains(agent))
            && self
                .channels
                .as_ref()
                .is_none_or(|scope| scope.contains(channel))
    }
}

pub async fn publish(state: &Path, channel: Id, bytes: &[u8]) -> io::Result<String> {
    let catalog = Catalog::parse(bytes)?;
    let interaction = LocalInteraction::new(state);
    interaction.require_enrolled()?;
    interaction.authorize(channel, ChannelPermission::Send)?;
    node::send_channel(
        state,
        channel,
        &format!("{PREFIX}{}", serde_json::to_string(&catalog)?),
    )
    .await
}

pub fn show(state: &Path, channel: Id, publisher: Id) -> io::Result<Value> {
    let catalog = received(state, channel, publisher)?;
    let entries: Vec<_> = catalog
        .map(|catalog| catalog.entries)
        .unwrap_or_default()
        .into_iter()
        .map(|entry| Ok(json!({"digest": entry.digest()?, "entry": entry})))
        .collect::<io::Result<_>>()?;
    Ok(json!({"entries": entries}))
}

pub fn approve(
    state: &Path,
    channel: Id,
    publisher: Id,
    entry: &str,
    expected_digest: Id,
    bytes: &[u8],
) -> io::Result<()> {
    if bytes.len() as u64 > MAX_CATALOG {
        return Err(invalid("host binding exceeds the size limit"));
    }
    let catalog = received(state, channel, publisher)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "catalog has not arrived"))?;
    let entry = catalog
        .entries
        .iter()
        .find(|item| item.name == entry)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "catalog entry not found"))?;
    let digest = entry.digest()?;
    if digest != hex::encode(expected_digest) {
        return Err(invalid(
            "the catalog entry changed; inspect it again before approving",
        ));
    }
    let binding: Binding = serde_json::from_slice(bytes)?;
    if !matches!(
        (&entry.kind, &binding),
        (Kind::Mcp, Binding::Http { .. } | Binding::Stdio { .. })
            | (Kind::Skill, Binding::Skill { .. })
    ) {
        return Err(invalid("the host binding does not match the catalog entry"));
    }
    let directory = StateDirectory::open(state)?;
    let _lock = directory.lock("agent-catalog-host.lock")?;
    let channel = hex::encode(channel);
    let publisher = hex::encode(publisher);
    let mut host = read_host(&directory)?.unwrap_or_else(|| Host {
        channel: channel.clone(),
        publisher: publisher.clone(),
        approvals: BTreeMap::new(),
    });
    if host.approvals.is_empty() {
        host.channel = channel.clone();
        host.publisher = publisher.clone();
    }
    if host.channel != channel || host.publisher != publisher {
        return Err(invalid("this host has approvals for a different catalog"));
    }
    host.approvals
        .insert(entry.name.clone(), Approval { digest, binding });
    save_host(&directory, &host)
}

pub fn unapprove(state: &Path, entry: &str) -> io::Result<()> {
    let directory = StateDirectory::open(state)?;
    let _lock = directory.lock("agent-catalog-host.lock")?;
    if let Some(mut host) = read_host(&directory)? {
        host.approvals.remove(entry);
        save_host(&directory, &host)?;
    }
    Ok(())
}

fn save_host(directory: &StateDirectory, host: &Host) -> io::Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(host)?);
    if bytes.len() as u64 > MAX_CATALOG {
        return Err(invalid("agent catalog approvals exceed the size limit"));
    }
    directory.replace(HOST, &bytes)
}

fn read_host(directory: &StateDirectory) -> io::Result<Option<Host>> {
    match directory.read_bounded(HOST, MAX_CATALOG) {
        Ok(bytes) => {
            let bytes = Zeroizing::new(bytes);
            Ok(Some(serde_json::from_slice(&bytes)?))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn received(state: &Path, channel: Id, publisher: Id) -> io::Result<Option<Catalog>> {
    let interaction = LocalInteraction::new(state);
    let roster = interaction.authorize(channel, ChannelPermission::Receive)?;
    if !roster.allows(&publisher, ChannelPermission::Send) {
        return Ok(None);
    }
    let identity = LocalIdentity::load_or_create(state)?;
    let directory = StateDirectory::open(state)?;
    let store = node::open_delivery(state, &directory, &identity.certificate())?;
    store
        .agent_catalog(channel, roster.epoch(), publisher)
        .map_err(io::Error::other)?
        .map(|encoded| Catalog::parse(encoded.as_bytes()))
        .transpose()
}

pub(crate) fn resolve(state: &Path, agent: Id, channel: Id) -> io::Result<Access> {
    let directory = StateDirectory::open(state)?;
    let Some(host) = read_host(&directory)? else {
        return Ok(Access::default());
    };
    if host.approvals.is_empty() {
        return Ok(Access::default());
    }
    let catalog_channel = task_threads::id(&host.channel)?;
    let publisher = task_threads::id(&host.publisher)?;
    let catalog = received(state, catalog_channel, publisher)?;
    let mut access = Access::default();
    let mut scope = Sha256::new().chain_update(b"howl/agent-catalog/v1\0");
    let agent = hex::encode(agent);
    let channel = hex::encode(channel);
    for entry in catalog.into_iter().flat_map(|catalog| catalog.entries) {
        let Some(approval) = host.approvals.get(&entry.name) else {
            continue;
        };
        if !entry.applies(&agent, &channel) || entry.digest()? != approval.digest {
            continue;
        }
        match (&entry.kind, &approval.binding) {
            (Kind::Mcp, Binding::Http { url, bearer_file }) => {
                let url = reqwest::Url::parse(url).map_err(|_| invalid("invalid MCP URL"))?;
                let loopback = url.host_str().is_some_and(|host| {
                    host == "localhost"
                        || host
                            .trim_matches(['[', ']'])
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|ip| ip.is_loopback())
                });
                if !(url.scheme() == "https" || url.scheme() == "http" && loopback)
                    || url.host().is_none()
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.query().is_some()
                    || url.fragment().is_some()
                {
                    return Err(invalid(
                        "use an HTTPS or loopback HTTP MCP URL without credentials",
                    ));
                }
                let mut server = McpServerHttp::new(entry.name, url.to_string());
                if let Some(file) = bearer_file {
                    if !name(file) {
                        return Err(invalid(
                            "use a private bearer filename in the agent state directory",
                        ));
                    }
                    let raw = Zeroizing::new(directory.read_bounded(file, 8192)?);
                    let token = std::str::from_utf8(&raw)
                        .map_err(|_| invalid("invalid MCP bearer token"))?
                        .trim();
                    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
                        return Err(invalid("invalid MCP bearer token"));
                    }
                    scope.update(Sha256::digest(token));
                    server = server.headers(vec![HttpHeader::new(
                        "Authorization",
                        format!("Bearer {token}"),
                    )]);
                }
                access.servers.push(McpServer::Http(server));
            }
            (Kind::Mcp, Binding::Stdio { command, args }) if command.is_absolute() => {
                access.servers.push(McpServer::Stdio(
                    McpServerStdio::new(entry.name, command).args(args.clone()),
                ));
            }
            (Kind::Skill, Binding::Skill { file })
                if file.is_absolute()
                    && file.file_name().is_some_and(|name| name == "SKILL.md") =>
            {
                let mut text = String::new();
                File::open(file)?
                    .take(MAX_SKILL + 1)
                    .read_to_string(&mut text)?;
                if text.len() as u64 > MAX_SKILL
                    || access.skills.len() + text.len() > MAX_CATALOG as usize
                {
                    return Err(invalid("approved skill instructions exceed the size limit"));
                }
                access
                    .skills
                    .push_str(&format!("\n\nApproved skill {}\n{}", entry.name, text));
                scope.update(Sha256::digest(text));
            }
            _ => {
                return Err(invalid(
                    "the host binding does not match the approved catalog entry",
                ));
            }
        }
        scope.update(Sha256::digest(serde_json::to_vec(approval)?));
    }
    if !access.servers.is_empty() || !access.skills.is_empty() {
        access.fingerprint = Some(scope.finalize().into());
    }
    Ok(access)
}
