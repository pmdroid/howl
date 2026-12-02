use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use howl_envelope::{AgentRole, Id};
use serde::Deserialize;
use serde_json::{Value, json};

use super::Web;
use crate::{
    channel::{Channel, MAX_MANIFEST_LEN, member},
    delivery::ChannelName,
    enrollment::ChannelPermission,
    identity::{LocalIdentity, PeerCertificate, PeerTrust, StateDirectory},
    interaction::{LocalInteraction, Wake},
    network_client, node,
    observer::Snapshot,
    peer_names, task_threads, workflow,
};

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Command {
    Overview,
    ChatOverview,
    MeshStatus,
    CatalogShow {
        channel: String,
        publisher: String,
    },
    CatalogPublish {
        channel: String,
        catalog: Value,
    },
    ChatCreate {
        source: String,
        nonce: String,
        name: String,
        peers: Vec<String>,
    },
    ChatEvents {
        channel: String,
        peer: Option<String>,
        after: u64,
    },
    ThreadPlans {
        channel: String,
        peer: Option<String>,
        root: String,
        revision: Option<String>,
    },
    ChatRead {
        channel: String,
        through: u64,
    },
    ChatRename {
        channel: String,
        name: String,
    },
    ChatSetResponder {
        channel: String,
        responder: Option<String>,
    },
    ChatSend {
        channel: String,
        peer: Option<String>,
        text: String,
    },
    ChatReply {
        channel: String,
        peer: Option<String>,
        cursor: u64,
        parent: String,
        text: String,
    },
    OpenTasks,
    ChannelTasks {
        channel: String,
    },
    TaskThread {
        channel: String,
        task: String,
    },
    CreateTask {
        channel: String,
        text: String,
        #[serde(default)]
        needs: Vec<String>,
        pickup: Option<String>,
        #[serde(default)]
        labels: Vec<String>,
    },
    CreateTaskPlan {
        channel: String,
        plan: task_threads::Plan,
    },
    RetryTask {
        channel: String,
        task: String,
    },
    ManageTask {
        channel: String,
        command: task_threads::Command,
    },
    DeviceRequests,
    ApproveDevice {
        device: String,
        fingerprint: String,
    },
    DenyDevice {
        device: String,
        fingerprint: String,
    },
    Create {
        peers: Vec<String>,
    },
    Join {
        manifest: String,
    },
    Pair {
        certificate: String,
        fingerprint: String,
    },
    Conversation {
        channel: String,
    },
    Search {
        channel: String,
        query: String,
    },
    Delivery {
        channel: String,
        message: String,
    },
    Pause {
        channel: String,
        root: String,
    },
    Send {
        channel: String,
        peer: String,
        route: String,
        text: String,
    },
    Wake {
        channel: String,
        peer: String,
        route: String,
        text: String,
        target: Option<String>,
        lifetime: u16,
    },
    Grant {
        channel: String,
        peer: String,
        #[serde(default)]
        role: Role,
        generation: u64,
    },
    Repository {
        repository: PathBuf,
        commit: String,
        paths: Vec<PathBuf>,
    },
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Role {
    Architect,
    #[default]
    Reviewer,
}

impl From<Role> for AgentRole {
    fn from(role: Role) -> Self {
        match role {
            Role::Architect => Self::Architect,
            Role::Reviewer => Self::Reviewer,
        }
    }
}

pub(super) async fn command(State(web): State<Arc<Web>>, Json(input): Json<Command>) -> Response {
    if web.approvals_only && !input.is_device_action() {
        return StatusCode::FORBIDDEN.into_response();
    }
    match execute(web, input).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => error_response(error),
    }
}

pub(super) fn error_response(error: io::Error) -> Response {
    let status = match error.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => StatusCode::BAD_REQUEST,
        io::ErrorKind::PermissionDenied => StatusCode::FORBIDDEN,
        io::ErrorKind::AlreadyExists => StatusCode::CONFLICT,
        io::ErrorKind::NotFound => StatusCode::NOT_FOUND,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": error.to_string() }))).into_response()
}

async fn execute(web: Arc<Web>, input: Command) -> io::Result<Value> {
    let state = &web.directory;
    let interaction = LocalInteraction::new(state);
    let receipt = match input {
        Command::MeshStatus => return Ok(json!({ "running": node::mesh_running(state).await? })),
        Command::CatalogPublish { channel, catalog } => {
            let receipt =
                crate::agent_catalog::publish(state, id(&channel)?, &serde_json::to_vec(&catalog)?)
                    .await?;
            return Ok(json!({ "receipt": receipt }));
        }
        Command::ChatSend {
            channel,
            peer,
            text,
        } => {
            let channel = id(&channel)?;
            match peer {
                Some(peer) => interaction.send(channel, id(&peer)?, "-", &text).await?,
                None => interaction.post(channel, &text).await?,
            }
        }
        Command::ChatReply {
            channel,
            peer,
            cursor,
            parent,
            text,
        } => {
            if text.trim().is_empty() {
                return Err(invalid("Enter a thread reply."));
            }
            interaction
                .reply(
                    id(&channel)?,
                    peer.as_deref().map(id).transpose()?,
                    cursor,
                    id(&parent)?,
                    &text,
                )
                .await?
        }
        Command::ChatRename { channel, name } => {
            let channel = id(&channel)?;
            interaction.require_enrolled()?;
            interaction.authorize(channel, ChannelPermission::Send)?;
            let name = ChannelName::validate(&name)?;
            node::rename_channel(state, channel, name).await?;
            return Ok(json!({"name": name}));
        }
        Command::ChatSetResponder { channel, responder } => {
            let channel = id(&channel)?;
            interaction.require_enrolled()?;
            let roster = interaction.authorize(channel, ChannelPermission::Send)?;
            let device = responder.as_deref().map(id).transpose()?;
            let local = interaction.device()?.id;
            if device.is_some_and(|device| device == local || !node::can_respond(&roster, &device))
            {
                return Err(invalid("Choose a responder with access to this channel."));
            }
            node::set_channel_responder(state, channel, device).await?;
            return Ok(json!({"responder": responder}));
        }
        Command::OpenTasks => {
            let mut channels = Vec::new();
            for channel in interaction.channels()? {
                let list =
                    task_threads::execute(state, channel.id, task_threads::Command::ListOpen)
                        .await?;
                channels.push(json!({"channel": hex::encode(channel.id), "tasks": list["tasks"]}));
            }
            return Ok(json!({"channels": channels}));
        }
        Command::ChannelTasks { channel } => {
            return task_threads::execute(state, id(&channel)?, task_threads::Command::List).await;
        }
        Command::TaskThread { channel, task } => {
            return task_threads::execute(
                state,
                id(&channel)?,
                task_threads::Command::Read { task },
            )
            .await;
        }
        Command::CreateTask {
            channel,
            text,
            needs,
            pickup,
            labels,
        } => {
            return task_threads::execute(
                state,
                id(&channel)?,
                task_threads::Command::Create {
                    text,
                    needs,
                    pickup,
                    labels,
                },
            )
            .await;
        }
        Command::RetryTask { channel, task } => {
            return task_threads::execute(
                state,
                id(&channel)?,
                task_threads::Command::Retry { task },
            )
            .await;
        }
        Command::CreateTaskPlan { channel, plan } => {
            return task_threads::execute(
                state,
                id(&channel)?,
                task_threads::Command::CreatePlan { plan },
            )
            .await;
        }
        Command::ManageTask { channel, command } if command.owner_only() => {
            return task_threads::execute(state, id(&channel)?, command).await;
        }
        Command::DeviceRequests => {
            return serde_json::to_value(network_client::device_requests(state).await?)
                .map_err(io::Error::other);
        }
        Command::ApproveDevice {
            device,
            fingerprint,
        } => {
            network_client::approve_request(state, id(&device)?, Some(id(&fingerprint)?)).await?;
            return Ok(json!({ "device": device, "fingerprint": fingerprint }));
        }
        Command::DenyDevice {
            device,
            fingerprint,
        } => {
            network_client::deny_request(state, id(&device)?, id(&fingerprint)?).await?;
            return Ok(json!({ "device": device, "fingerprint": fingerprint }));
        }
        Command::Send {
            channel,
            peer,
            route,
            text,
        } => {
            interaction
                .send(id(&channel)?, id(&peer)?, &route, &text)
                .await?
        }
        Command::Wake {
            channel,
            peer,
            route,
            text,
            target,
            lifetime,
        } => {
            let peer = id(&peer)?;
            let target = target
                .as_deref()
                .map(id)
                .transpose()?
                .unwrap_or_else(|| AgentRole::default().agent_id(&peer));
            interaction
                .wake(Wake {
                    channel: id(&channel)?,
                    peer,
                    route: &route,
                    target,
                    lifetime,
                    text: &text,
                })
                .await?
        }
        Command::Grant {
            channel,
            peer,
            role,
            generation,
        } => {
            let target = workflow::agent_id(state, role.into())?;
            node::grant_wake(state, id(&channel)?, id(&peer)?, target, generation).await?;
            return Ok(json!({ "target": hex::encode(target) }));
        }
        input => {
            return tokio::task::spawn_blocking(move || execute_local(&web.directory, input))
                .await
                .map_err(io::Error::other)?;
        }
    };
    serde_json::to_value(receipt).map_err(io::Error::other)
}

fn execute_local(state: &Path, input: Command) -> io::Result<Value> {
    let identity = LocalIdentity::load_or_create(state)?;
    let interaction = LocalInteraction::new(state);
    match input {
        Command::Overview => overview(state, &identity),
        Command::ChatOverview => chat_overview(state, &identity, &interaction),
        Command::CatalogShow { channel, publisher } => {
            crate::agent_catalog::show(state, id(&channel)?, id(&publisher)?)
        }
        Command::ChatCreate {
            source,
            nonce,
            name,
            peers,
        } => {
            interaction.require_enrolled()?;
            let mut request = [0; 16];
            hex::decode_to_slice(nonce, &mut request)
                .map_err(|_| invalid("invalid channel creation request"))?;
            let peers = peers
                .iter()
                .map(|peer| id(peer))
                .collect::<io::Result<Vec<_>>>()?;
            let name = ChannelName::validate(&name)?;
            let channel =
                node::create_member_channel(state, &identity, id(&source)?, name, request, &peers)?;
            Ok(json!({ "id": hex::encode(channel.id()), "name": name }))
        }
        Command::ChatRead { channel, through } => {
            let channel = id(&channel)?;
            interaction.require_enrolled()?;
            interaction.authorize(channel, ChannelPermission::Receive)?;
            node::open_delivery(
                state,
                &StateDirectory::open(state)?,
                &identity.certificate(),
            )?
            .read_channel(channel, through)
            .map_err(io::Error::other)?;
            Ok(json!({}))
        }
        Command::ChatEvents {
            channel,
            peer,
            after,
        } => {
            let peer = peer.as_deref().map(id).transpose()?;
            let mut page = interaction.chat_event_page(id(&channel)?, peer, after, 96)?;
            page.events.retain_mut(|event| {
                let message = &mut event.message;
                if message.role == Some("cancel")
                    || (message.role.is_none() && message.text.starts_with(task_threads::PREFIX))
                {
                    return false;
                }
                if matches!(message.role, Some("task" | "task_update")) {
                    let Some((_, body)) = message.text.split_once('\n') else {
                        return false;
                    };
                    message.text = body.to_owned();
                } else if message.role.is_none() {
                    let body = crate::interaction::chat_without_skills(&message.text);
                    message.text = body.strip_prefix(":ask ").unwrap_or(body).to_owned();
                } else if message.role == Some("agent")
                    && let Some((update, _)) = crate::thread_plans::attachment(&message.text)
                {
                    message.text = update.to_owned();
                }
                true
            });
            let responders: Vec<_> = page.channel_reply_activity.into_iter().map(|(message, device)| {
                json!({"message": hex::encode(message), "device": hex::encode(device)})
            }).collect();
            Ok(
                json!({"events": page.events, "cursor": page.cursor, "more": page.more,
                "gap": page.gap, "reply_activity_until": page.reply_activity_until, "channel_reply_activity": responders}),
            )
        }
        Command::ThreadPlans {
            channel,
            peer,
            root,
            revision,
        } => Ok(json!(interaction.thread_plans(
            id(&channel)?,
            peer.as_deref().map(id).transpose()?,
            id(&root)?,
            revision.as_deref().map(id).transpose()?,
        )?)),
        Command::Create { peers } => {
            let peers = peers
                .iter()
                .map(|peer| id(peer))
                .collect::<io::Result<Vec<_>>>()?;
            Ok(channel_view(&Channel::create(state, &identity, &peers)?))
        }
        Command::Join { manifest } => {
            if manifest.len() > MAX_MANIFEST_LEN * 2 {
                return Err(invalid("Channel manifest is too large"));
            }
            let manifest =
                hex::decode(manifest.trim()).map_err(|_| invalid("Invalid channel manifest"))?;
            Ok(channel_view(&Channel::join(state, &identity, &manifest)?))
        }
        Command::Pair {
            certificate,
            fingerprint,
        } => {
            let mut bytes = [0; crate::identity::CERTIFICATE_LEN];
            hex::decode_to_slice(certificate.trim(), &mut bytes)
                .map_err(|_| invalid("Invalid peer certificate"))?;
            let peer = PeerCertificate::from_bytes(bytes)?;
            PeerTrust::open(state)?.pin(&peer, &id(&fingerprint)?)?;
            Ok(device_view(&peer))
        }
        Command::Pause { channel, root } => {
            interaction.cancel(id(&channel)?, id(&root)?)?;
            Ok(json!({ "paused": true }))
        }
        Command::Repository {
            repository,
            commit,
            paths,
        } => {
            if !repository.is_absolute() {
                return Err(invalid("Enter an absolute repository path"));
            }
            let snapshot = Snapshot::from_commit(&repository, &commit, &paths)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            Ok(
                json!({ "commit": snapshot.commit(), "selection": hex::encode(snapshot.selection()) }),
            )
        }
        Command::Conversation { channel } => {
            let channel = id(&channel)?;
            let messages = interaction.history(channel, 100)?;
            let work = interaction.history_status(channel)?;
            Ok(json!({ "messages": messages, "work": work }))
        }
        Command::Search { channel, query } => {
            let channel = id(&channel)?;
            let query = query.trim();
            if query.is_empty() || query.len() > 256 || query.contains('\0') {
                return Err(invalid("Enter a search phrase up to 256 bytes"));
            }
            let (delivery, _) = node::history_delivery(state, &identity, channel)?;
            let phrase = format!("\"{}\"", query.replace('"', "\"\""));
            let messages = delivery
                .search_chat(channel, &phrase, 100)
                .map_err(io::Error::other)?;
            Ok(json!({ "matches": messages }))
        }
        Command::Delivery { channel, message } => {
            let items = interaction
                .delivery_status(id(&channel)?, id(&message)?)?
                .into_iter()
                .map(|item| {
                    json!({
                        "device": hex::encode(item.recipient.device),
                        "attempts": item.attempts,
                        "acknowledged": item.acknowledged,
                    })
                })
                .collect::<Vec<_>>();
            Ok(json!({ "recipients": items }))
        }
        Command::Send { .. }
        | Command::Wake { .. }
        | Command::Grant { .. }
        | Command::ChatSend { .. }
        | Command::ChatReply { .. }
        | Command::ChatRename { .. }
        | Command::ChatSetResponder { .. }
        | Command::OpenTasks
        | Command::ChannelTasks { .. }
        | Command::TaskThread { .. }
        | Command::CreateTask { .. }
        | Command::CreateTaskPlan { .. }
        | Command::RetryTask { .. }
        | Command::ManageTask { .. }
        | Command::DeviceRequests
        | Command::ApproveDevice { .. }
        | Command::DenyDevice { .. }
        | Command::MeshStatus
        | Command::CatalogPublish { .. } => Err(io::Error::other("Invalid local command")),
    }
}

fn chat_overview(
    state: &Path,
    identity: &LocalIdentity,
    interaction: &LocalInteraction<'_>,
) -> io::Result<Value> {
    let device = interaction.device()?;
    let encoded = hex::encode(device.id);
    if !device.enrolled {
        return Ok(
            json!({"device": encoded, "enrolled": false, "channels": [], "invite_source": null}),
        );
    }
    let names = peer_names::load(state);
    let directory = StateDirectory::open(state)?;
    let control_origin = crate::control_client::ControlClient::stored_origin(&directory);
    let home_channel = directory.read_bounded("hosted-network", 32).ok();
    let delivery = node::open_delivery(state, &directory, &identity.certificate())?;
    let mut invite_source: Option<(usize, bool, Value)> = None;
    let channels = interaction
        .channels()?
        .into_iter()
        .map(|channel| {
            let id = hex::encode(channel.id);
            let roster = Channel::load(state, identity, &channel.id)?;
            let parent = member::details(&roster);
            let initial = parent.map(|(_, _, name)| name);
            let name = delivery
                .channel_name(channel.id)
                .map_err(io::Error::other)?
                .map(|change| change.name)
                .unwrap_or_else(|| {
                    if let Some(name) = initial {
                        name.to_owned()
                    } else if home_channel.as_deref() == Some(channel.id.as_slice()) {
                        "general".to_owned()
                    } else {
                        format!("channel-{}", &id[..8])
                    }
                });
            let unread = delivery
                .channel_unread(channel.id)
                .map_err(io::Error::other)?;
            let responder = delivery.channel_responder(channel.id).map_err(io::Error::other)?
                .filter(|setting| setting.device != [0; 32]);
            let peers: Vec<_> = channel
                .peers
                .into_iter()
                .map(|peer| {
                    let id = hex::encode(peer);
                    json!({"id": id, "name": names.get(&id), "can_respond": node::can_respond(&roster, &peer)})
                })
                .collect();
            if roster.allows(&device.id, ChannelPermission::Send) {
                let eligible: Vec<_> = roster
                    .members()
                    .iter()
                    .filter(|candidate| {
                        candidate.device_id() != &device.id
                            && roster.allows(candidate.device_id(), ChannelPermission::Receive)
                    })
                    .map(|candidate| {
                        let id = hex::encode(candidate.device_id());
                        json!({"id": id, "name": names.get(&id)})
                    })
                    .collect();
                let priority = (eligible.len(), initial.is_none());
                if invite_source
                    .as_ref()
                    .is_none_or(|(count, authority, _)| priority > (*count, *authority))
                {
                    invite_source =
                        Some((priority.0, priority.1, json!({"id": id, "peers": eligible})));
                }
            }
            Ok(json!({"id": id, "name": name, "peers": peers, "unread": unread, "source": parent.map(|(id, _, _)| hex::encode(id)),
                "responder": responder.as_ref().map(|setting| hex::encode(setting.device)),
                "responder_unavailable": responder.as_ref().is_some_and(|setting| !node::can_respond(&roster, &setting.device)),
                "can_set_responder": roster.allows(&device.id, ChannelPermission::Send)}))
        })
        .collect::<io::Result<Vec<_>>>()?;
    Ok(
        json!({"device": encoded, "enrolled": true, "channels": channels, "invite_source": invite_source.map(|(_, _, source)| source), "control_origin": control_origin}),
    )
}

fn overview(state: &Path, identity: &LocalIdentity) -> io::Result<Value> {
    let local = identity.certificate();
    let trust = PeerTrust::open(state)?;
    let mut channels = Vec::new();
    let mut peers = Vec::new();
    for entry in fs::read_dir(state)? {
        let entry = entry?;
        let filename = entry.file_name();
        let Some(name) = filename.to_str() else {
            continue;
        };
        if let Some(channel) = name
            .strip_prefix("channel-")
            .and_then(|value| id(value).ok())
        {
            channels.push(channel_view(&Channel::load_manual(
                state, identity, &channel,
            )?));
        } else if let Some(channel) = name
            .strip_prefix("roster-")
            .and_then(|name| name.strip_suffix("-0000"))
            .and_then(|name| id(name).ok())
        {
            let view = match Channel::load(state, identity, &channel) {
                Ok(channel) => channel_view(&channel),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidData
                    ) =>
                {
                    json!({ "id": hex::encode(channel), "manifest": "", "members": [] })
                }
                Err(error) => return Err(error),
            };
            channels.push(view);
        } else if let Ok(device) = id(name) {
            peers.push(device_view(&trust.pinned(&device)?));
        }
    }
    channels.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    peers.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let agent = AgentRole::default().agent_id(local.device_id());
    Ok(json!({
        "local": device_view(&local),
        "channels": channels,
        "peers": peers,
        "agents": [{ "id": hex::encode(agent) }],
    }))
}

fn channel_view(channel: &Channel) -> Value {
    let members = channel
        .members()
        .iter()
        .map(|member| hex::encode(member.device_id()))
        .collect::<Vec<_>>();
    json!({ "id": hex::encode(channel.id()), "manifest": hex::encode(channel.manifest()), "members": members })
}

fn device_view(certificate: &PeerCertificate) -> Value {
    json!({
        "id": hex::encode(certificate.device_id()),
        "certificate": hex::encode(certificate.as_bytes()),
        "fingerprint": hex::encode(certificate.fingerprint()),
    })
}

pub(super) fn id(text: &str) -> io::Result<Id> {
    let mut id = [0; 32];
    hex::decode_to_slice(text.trim(), &mut id).map_err(|_| invalid("Invalid hexadecimal ID"))?;
    Ok(id)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
