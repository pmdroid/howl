use std::{fs, io, path::Path};

use howl_envelope::{AgentRole, Body, Id};
use rmcp::schemars::{self, JsonSchema};
use serde::Serialize;

use crate::{
    attachments::{self, Attachment},
    channel::{Channel, member},
    delivery::{ChannelEvent, ChannelMessage, DeliveryStore, Device},
    enrollment::{ChannelPermission, profile::Profile},
    identity::LocalIdentity,
    node, workflow,
};

pub(crate) const SKILL_ATTACHMENTS: &str = "\n\n---\n\nAttached skill instructions\n\n";
pub(crate) const SKILL_HEADING: &str = "### $";
pub(crate) const CHAT_REPLY: &str = ":howl-reply/v1 ";
pub(crate) const PEER_REQUEST: &str = ":howl-peer-request/v1\n";

pub(crate) fn peer_request(text: &str) -> Option<&str> {
    text.strip_prefix(PEER_REQUEST)
        .filter(|message| !message.trim().is_empty())
}

pub(crate) fn chat_reply(text: &str) -> Option<(&str, &str)> {
    let (parent, message) = text.strip_prefix(CHAT_REPLY)?.split_once('\n')?;
    (parent.len() == 64
        && parent
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && !message.trim().is_empty())
    .then_some((parent, message))
}

pub(crate) fn chat_without_skills(text: &str) -> &str {
    let Some((message, appendix)) = text.split_once(SKILL_ATTACHMENTS) else {
        return text;
    };
    let name = appendix
        .lines()
        .next()
        .and_then(|line| line.strip_prefix(SKILL_HEADING));
    if message
        .split_whitespace()
        .filter_map(|token| token.strip_prefix('$'))
        .any(|token| Some(token) == name)
    {
        message
    } else {
        text
    }
}

pub struct LocalInteraction<'a> {
    state: &'a Path,
}

pub struct ChannelSummary {
    pub id: Id,
    pub peers: Vec<Id>,
}

pub struct LocalDevice {
    pub id: Id,
    pub certificate: String,
    pub fingerprint: String,
    pub enrolled: bool,
}

#[derive(Serialize, JsonSchema)]
pub struct AgentAddress {
    pub id: String,
    pub device: String,
    pub availability: &'static str,
}

#[derive(Serialize, JsonSchema)]
pub struct Message {
    pub message: String,
    pub sender: String,
    pub time: u64,
    pub text: String,
    pub role: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integration: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub responder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) attachment: Option<Attachment>,
}

impl From<ChannelMessage> for Message {
    fn from(item: ChannelMessage) -> Self {
        let mut message = Self {
            message: hex::encode(item.message),
            sender: hex::encode(item.sender.device),
            time: item.received_at,
            text: String::new(),
            role: None,
            integration: item.integration.map(hex::encode),
            agent: None,
            target: None,
            in_reply_to: None,
            context_digest: None,
            responder: item.responder.map(hex::encode),
            attachment: None,
        };
        message.text = match item.body {
            Body::Chat(text) => {
                if let Some((parent, message_text)) = chat_reply(&text) {
                    message.in_reply_to = Some(parent.to_owned());
                    message.attachment = Attachment::parse(message_text);
                    message.attachment.as_ref().map_or_else(
                        || message_text.to_owned(),
                        |file| format!("Attached {}", file.name),
                    )
                } else {
                    peer_request(&text).map(str::to_owned).unwrap_or(text)
                }
            }
            Body::AgentReply(reply) => {
                message.role = Some("agent");
                message.agent = Some(hex::encode(reply.agent));
                message.in_reply_to = Some(hex::encode(reply.in_reply_to));
                message.context_digest = Some(hex::encode(reply.context_digest));
                reply.text
            }
            Body::Wake { session, text } => {
                message.role = Some("wake");
                message.target = Some(hex::encode(session));
                match crate::project::wake(&text) {
                    Some((_, prompt)) => prompt.to_owned(),
                    None => text,
                }
            }
            Body::CancelWake { wake } => {
                message.role = Some("cancel");
                message.in_reply_to = Some(hex::encode(wake));
                String::new()
            }
            Body::ReplyActivity { .. } => String::new(),
        };
        message
    }
}

#[derive(Serialize, JsonSchema)]
pub struct Event {
    pub cursor: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    #[serde(flatten)]
    pub message: Message,
}

#[derive(Serialize, JsonSchema)]
pub(crate) struct EventPage {
    pub events: Vec<Event>,
    pub cursor: u64,
    pub gap: bool,
    pub more: bool,
    #[serde(skip)]
    pub reply_activity_until: Option<u64>,
    #[serde(skip)]
    pub channel_reply_activity: Vec<(Id, Id)>,
}

impl From<ChannelEvent> for Event {
    fn from(event: ChannelEvent) -> Self {
        let mut message = Message::from(event.message);
        if event.recipient.is_none() && message.integration.is_none() && message.role.is_none() {
            match crate::task_threads::Event::decode(&message.text) {
                Some(crate::task_threads::Event::Open { text, .. }) => {
                    message.role = Some("task");
                    message.text = format!("Task {}\n{text}", message.message);
                }
                Some(crate::task_threads::Event::Plan { plan }) => {
                    if let Ok(root) = crate::task_threads::id(&message.message) {
                        message.role = Some("task");
                        message.in_reply_to = plan.ids(root).next().map(hex::encode);
                        message.text = format!(
                            "Task plan · {}\n{}",
                            plan.tasks.len(),
                            plan.tasks
                                .iter()
                                .map(|step| format!(
                                    "{}: {}",
                                    step.key,
                                    step.text
                                        .lines()
                                        .next()
                                        .unwrap_or_default()
                                        .chars()
                                        .take(90)
                                        .collect::<String>()
                                ))
                                .collect::<Vec<_>>()
                                .join("\n")
                        );
                    }
                }
                Some(crate::task_threads::Event::Applied {
                    task, action, text, ..
                }) => {
                    message.role = Some("task_update");
                    use crate::task_threads::Action;
                    let label = match action {
                        Action::Claim => "claimed",
                        Action::Renew => "lease renewed",
                        Action::Progress => "progress",
                        Action::Complete => "completed",
                        Action::Fail => "failed",
                        Action::Retry => "retried",
                        Action::Hold => "held",
                        Action::Resume => "resumed",
                        Action::Reassign => "reassigned",
                        Action::Cancel => "cancelled",
                    };
                    let header = format!("Task {} · {label}", &task[..10]);
                    message.in_reply_to = Some(task);
                    message.text = match text {
                        Some(text) => format!("{header}\n{text}"),
                        None => header,
                    };
                }
                _ => {}
            }
        }
        Self {
            cursor: event.cursor,
            recipient: event
                .recipient
                .map(|recipient| hex::encode(recipient.device)),
            message,
        }
    }
}

#[derive(Serialize, JsonSchema)]
pub struct Receipt {
    pub message: String,
}

pub struct Wake<'a> {
    pub channel: Id,
    pub peer: Id,
    pub route: &'a str,
    pub target: Id,
    pub lifetime: u16,
    pub text: &'a str,
}

impl<'a> LocalInteraction<'a> {
    pub fn new(state: &'a Path) -> Self {
        Self { state }
    }

    pub fn require_enrolled(&self) -> io::Result<()> {
        let identity = self.identity()?;
        let local = identity.certificate();
        let profile = Profile::load(self.state, &local)?
            .ok_or_else(|| denied("the local device must be enrolled"))?;
        profile.member(*local.device_id(), 0)?;
        Ok(())
    }

    pub fn device(&self) -> io::Result<LocalDevice> {
        let identity = self.identity()?;
        let local = identity.certificate();
        let enrolled = match Profile::load(self.state, &local)? {
            Some(profile) => match profile.member(*local.device_id(), 0) {
                Ok(_) => true,
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => false,
                Err(error) => return Err(error),
            },
            None => false,
        };
        Ok(LocalDevice {
            id: *local.device_id(),
            certificate: hex::encode(local.as_bytes()),
            fingerprint: hex::encode(local.fingerprint()),
            enrolled,
        })
    }

    pub fn channels(&self) -> io::Result<Vec<ChannelSummary>> {
        self.require_enrolled()?;
        let local = *self.identity()?.certificate().device_id();
        let mut channels = Vec::new();
        for entry in fs::read_dir(self.state)? {
            let name = entry?.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(id) = member::file_id(name).or_else(|| {
                let encoded = name.strip_prefix("roster-")?.strip_suffix("-0000")?;
                hex::decode(encoded).ok()?.try_into().ok()
            }) else {
                continue;
            };
            let roster = match self.authorize(id, ChannelPermission::Receive) {
                Ok(roster) => roster,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::PermissionDenied
                            | io::ErrorKind::InvalidData
                            | io::ErrorKind::NotFound
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            channels.push(ChannelSummary {
                id,
                peers: roster
                    .members()
                    .iter()
                    .map(|member| *member.device_id())
                    .filter(|peer| *peer != local)
                    .collect(),
            });
        }
        channels.sort_unstable_by_key(|channel| channel.id);
        Ok(channels)
    }

    pub fn authorize(&self, channel: Id, permission: ChannelPermission) -> io::Result<Channel> {
        let identity = self.identity()?;
        let channel = Channel::load(self.state, &identity, &channel)?;
        if !channel.allows(identity.certificate().device_id(), permission) {
            return Err(denied("local device lacks the signed channel permission"));
        }
        Ok(channel)
    }

    pub fn agents(&self, channel: Id) -> io::Result<Vec<AgentAddress>> {
        let channel = self.authorize(channel, ChannelPermission::Receive)?;
        let local = self.identity()?.certificate();
        Ok(channel
            .members()
            .iter()
            .filter(|peer| peer.device_id() != local.device_id())
            .map(|peer| AgentAddress {
                id: hex::encode(AgentRole::default().agent_id(peer.device_id())),
                device: hex::encode(peer.device_id()),
                availability: "unknown",
            })
            .collect())
    }

    pub(crate) fn history_messages(
        &self,
        channel: Id,
        limit: usize,
    ) -> io::Result<Vec<ChannelMessage>> {
        self.history_delivery(channel)?
            .0
            .channel_history(channel, limit)
            .map_err(io::Error::other)
    }

    pub fn history(&self, channel: Id, limit: usize) -> io::Result<Vec<Message>> {
        Ok(self
            .history_messages(channel, limit)?
            .into_iter()
            .rev()
            .map(Message::from)
            .collect())
    }

    pub fn events(&self, channel: Id, after: u64, limit: usize) -> io::Result<Vec<Event>> {
        self.authorize(channel, ChannelPermission::Receive)?;
        Ok(self
            .history_delivery(channel)?
            .0
            .channel_events(channel, after, limit)
            .map_err(io::Error::other)?
            .into_iter()
            .map(Event::from)
            .collect())
    }

    pub fn direct_events(
        &self,
        channel: Id,
        peer: Id,
        after: u64,
        limit: usize,
    ) -> io::Result<Vec<Event>> {
        let (delivery, local, peer) = self.direct_delivery(channel, peer)?;
        Ok(delivery
            .direct_events(channel, local, peer, after, limit)
            .map_err(io::Error::other)?
            .into_iter()
            .map(Event::from)
            .collect())
    }

    pub(crate) fn event_page(
        &self,
        channel: Id,
        peer: Option<Id>,
        after: u64,
        limit: usize,
    ) -> io::Result<EventPage> {
        self.scoped_event_page(channel, peer, after, limit, false)
    }

    pub(crate) fn chat_event_page(
        &self,
        channel: Id,
        peer: Option<Id>,
        after: u64,
        limit: usize,
    ) -> io::Result<EventPage> {
        self.scoped_event_page(channel, peer, after, limit, peer.is_none())
    }

    pub(crate) fn thread_plans(
        &self,
        channel: Id,
        peer: Option<Id>,
        root: Id,
        revision: Option<Id>,
    ) -> io::Result<crate::thread_plans::History> {
        self.require_enrolled()?;
        let (delivery, direct) = self.chat_delivery(channel, peer)?;
        delivery
            .thread_plans(channel, direct, root, revision)
            .map_err(io::Error::other)
    }

    fn scoped_event_page(
        &self,
        channel: Id,
        peer: Option<Id>,
        after: u64,
        limit: usize,
        public_only: bool,
    ) -> io::Result<EventPage> {
        self.require_enrolled()?;
        let (delivery, direct) = self.chat_delivery(channel, peer)?;
        let page = delivery
            .event_page(channel, direct, after, limit, public_only)
            .map_err(io::Error::other)?;
        let now = node::unix_time()?;
        let reply_activity_until = if let Some((_, peer)) = direct {
            delivery
                .reply_activity_until(channel, peer, now)
                .map_err(io::Error::other)?
        } else {
            None
        };
        Ok(EventPage {
            events: page.events.into_iter().map(Event::from).collect(),
            cursor: page.cursor,
            gap: page.gap,
            more: page.more,
            reply_activity_until,
            channel_reply_activity: if public_only {
                delivery
                    .channel_reply_activity(channel, now)
                    .map_err(io::Error::other)?
            } else {
                Vec::new()
            },
        })
    }

    pub fn status(&self, channel: Id) -> io::Result<serde_json::Value> {
        self.authorize(channel, ChannelPermission::Receive)?;
        self.history_status(channel)
    }

    pub(crate) fn history_status(&self, channel: Id) -> io::Result<serde_json::Value> {
        let status = self
            .history_delivery(channel)?
            .0
            .workflow_status(channel, node::unix_time()?)
            .map_err(io::Error::other)?;
        serde_json::to_value(status).map_err(io::Error::other)
    }

    pub(crate) fn delivery_status(
        &self,
        channel: Id,
        message: Id,
    ) -> io::Result<Vec<crate::delivery::DeliveryStatus>> {
        let (delivery, stream) = self.history_delivery(channel)?;
        delivery
            .delivery_status(stream, message)
            .map_err(io::Error::other)
    }

    pub async fn send(
        &self,
        channel: Id,
        peer: Id,
        route: &str,
        text: &str,
    ) -> io::Result<Receipt> {
        receipt(node::send(self.state, channel, peer, route, text).await?)
    }

    pub async fn post(&self, channel: Id, text: &str) -> io::Result<Receipt> {
        receipt(node::send_channel(self.state, channel, text).await?)
    }

    pub(crate) async fn reply(
        &self,
        channel: Id,
        peer: Option<Id>,
        cursor: u64,
        parent: Id,
        text: &str,
    ) -> io::Result<Receipt> {
        self.chat_message(channel, peer, cursor, parent)?;
        let parent = hex::encode(parent);
        let message = format!("{CHAT_REPLY}{parent}\n{text}");
        match peer {
            Some(peer) => self.send(channel, peer, "-", &message).await,
            None => self.post(channel, &message).await,
        }
    }

    pub(crate) async fn attach(
        &self,
        channel: Id,
        peer: Option<Id>,
        cursor: u64,
        parent: Id,
        name: String,
        bytes: &[u8],
    ) -> io::Result<Receipt> {
        self.chat_message(channel, peer, cursor, parent)?;
        let file = Attachment::new(name, bytes)?;
        for (index, part) in bytes.chunks(attachments::CHUNK_SIZE).enumerate() {
            let text = attachments::encode_chunk(&file.file, index, part);
            match peer {
                Some(peer) => self.send(channel, peer, "-", &text).await?,
                None => self.post(channel, &text).await?,
            };
        }
        self.reply(channel, peer, cursor, parent, &file.message()?)
            .await
    }

    pub(crate) fn attachment(
        &self,
        channel: Id,
        peer: Option<Id>,
        cursor: u64,
        message: Id,
    ) -> io::Result<Option<Vec<u8>>> {
        let event = self.chat_message(channel, peer, cursor, message)?;
        let file = event.attachment.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "This message has no attachment.")
        })?;
        let (store, _) = self.chat_delivery(channel, peer)?;
        store
            .read_attachment(cursor, &file)
            .map_err(io::Error::other)
    }

    fn chat_message(
        &self,
        channel: Id,
        peer: Option<Id>,
        cursor: u64,
        message: Id,
    ) -> io::Result<Message> {
        let page = self.chat_event_page(channel, peer, cursor.saturating_sub(1), 1)?;
        page.events
            .into_iter()
            .next()
            .filter(|event| event.cursor == cursor && event.message.message == hex::encode(message))
            .map(|event| event.message)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "The thread is unavailable in this conversation.",
                )
            })
    }

    pub async fn wake(&self, wake: Wake<'_>) -> io::Result<Receipt> {
        receipt(
            node::send_wake(
                self.state,
                wake.channel,
                wake.peer,
                wake.route,
                wake.target,
                wake.lifetime,
                wake.text,
            )
            .await?,
        )
    }

    pub fn cancel(&self, channel: Id, root: Id) -> io::Result<()> {
        workflow::pause(self.state, channel, root)
    }

    pub async fn cancel_remote(
        &self,
        channel: Id,
        peer: Id,
        route: &str,
        wake: Id,
    ) -> io::Result<Receipt> {
        receipt(node::request_peer_cancel(self.state, channel, peer, route, wake).await?)
    }

    fn identity(&self) -> io::Result<LocalIdentity> {
        LocalIdentity::load_or_create(self.state)
    }

    fn chat_delivery(
        &self,
        channel: Id,
        peer: Option<Id>,
    ) -> io::Result<(DeliveryStore, Option<(Device, Device)>)> {
        if let Some(peer) = peer {
            let (delivery, local, peer) = self.direct_delivery(channel, peer)?;
            Ok((delivery, Some((local, peer))))
        } else {
            self.authorize(channel, ChannelPermission::Receive)?;
            Ok((self.history_delivery(channel)?.0, None))
        }
    }

    fn direct_delivery(
        &self,
        channel: Id,
        peer: Id,
    ) -> io::Result<(DeliveryStore, Device, Device)> {
        let roster = self.authorize(channel, ChannelPermission::Receive)?;
        let peer = roster
            .members()
            .iter()
            .find(|candidate| candidate.device_id() == &peer)
            .ok_or_else(|| denied("peer is outside the signed channel"))?;
        let (delivery, stream) = self.history_delivery(channel)?;
        let peer = node::device_for(self.state, peer)?;
        if peer == stream.sender {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "direct peer must be a different device",
            ));
        }
        Ok((delivery, stream.sender, peer))
    }

    fn history_delivery(
        &self,
        channel: Id,
    ) -> io::Result<(DeliveryStore, crate::delivery::Stream)> {
        node::history_delivery(self.state, &self.identity()?, channel)
    }
}

fn receipt(value: String) -> io::Result<Receipt> {
    let message = value
        .strip_prefix("queued ")
        .ok_or_else(|| io::Error::other("invalid mesh receipt"))?;
    let mut id = [0; 32];
    hex::decode_to_slice(message, &mut id).map_err(io::Error::other)?;
    Ok(Receipt {
        message: message.to_owned(),
    })
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
