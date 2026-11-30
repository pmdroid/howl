use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    io::{self, IsTerminal},
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

use crossterm::{
    event::{
        DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
        Event as Input, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton,
        MouseEvent, MouseEventKind,
    },
    execute,
};
use futures_util::StreamExt;
use howl_envelope::{AgentRole, Id};
use ratatui::{
    DefaultTerminal, Frame,
    layout::{Alignment, Constraint, Layout, Position, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, BorderType, List, ListItem, ListState, Paragraph, Wrap},
};
use serde::Deserialize;
use tokio::{
    process::{Child, Command},
    signal::unix::{SignalKind, signal},
    sync::mpsc,
    time::{MissedTickBehavior, interval, timeout},
};

use crate::{
    delivery::DeliveryStatus,
    interaction::{
        ChannelSummary, Event, EventPage, LocalDevice, LocalInteraction, Message, Wake,
        chat_without_skills,
    },
    node, peer_names,
    project::{self, Project},
};

mod local;
mod skills;
use skills::Skills;

const MAX_EVENTS: usize = 160;
const MAX_VIEWS: usize = 32;
const REFRESH: Duration = Duration::from_millis(350);
const CATALOG_REFRESH: Duration = Duration::from_secs(2);
const WAKE_LIFETIME: u16 = 120;
const BACKGROUND: Color = Color::Rgb(18, 20, 29);
const SURFACE: Color = Color::Rgb(24, 27, 39);
const INK: Color = Color::Rgb(236, 239, 249);
const MUTED: Color = Color::Rgb(163, 174, 197);
const BORDER: Color = Color::Rgb(68, 76, 101);
const SELECTED: Color = Color::Rgb(47, 53, 76);
const ACCENT: Color = Color::Rgb(193, 178, 255);
const READY: Color = Color::Rgb(153, 222, 181);

type Conversation = (Id, Option<Id>);
type Delivery = (Id, Id);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Channels,
    Peers,
    Messages,
    Device,
    Compose,
}

impl Focus {
    const PANES: [Self; 5] = [
        Self::Channels,
        Self::Peers,
        Self::Messages,
        Self::Device,
        Self::Compose,
    ];

    fn step(self, backwards: bool) -> Self {
        let panes = Self::PANES;
        let index = panes.iter().position(|pane| *pane == self).unwrap();
        panes[(index + if backwards { panes.len() - 1 } else { 1 }) % panes.len()]
    }
}

#[derive(Default)]
struct ConversationView {
    cursor: u64,
    events: VecDeque<Event>,
    selected: usize,
    gap: bool,
    more: bool,
    workflows: Vec<WorkflowView>,
    reply_activity_until: Option<u64>,
}

impl ConversationView {
    fn append(&mut self, page: EventPage) {
        let following = self.selected.saturating_add(1) >= self.events.len();
        self.gap |= page.gap;
        self.more = page.more;
        self.reply_activity_until = page.reply_activity_until;
        for event in page.events {
            if event.cursor <= self.cursor {
                continue;
            }
            self.cursor = event.cursor;
            if event.message.role == Some("task_update") && !event.message.text.contains('\n') {
                continue;
            }
            self.events.push_back(event);
            if self.events.len() > MAX_EVENTS {
                self.events.pop_front();
                self.selected = self.selected.saturating_sub(1);
            }
        }
        self.cursor = self.cursor.max(page.cursor);
        if following {
            self.selected = self.events.len().saturating_sub(1);
        }
    }
}

#[derive(Deserialize)]
struct WorkflowView {
    target: String,
    state: String,
    root: Option<String>,
    paused: bool,
}

struct Catalog {
    device: io::Result<LocalDevice>,
    channels: io::Result<Vec<ChannelSummary>>,
    peer_labels: BTreeMap<String, String>,
    skills: Skills,
}

struct ViewUpdate {
    key: Conversation,
    page: io::Result<EventPage>,
    workflows: Option<Vec<WorkflowView>>,
    project: Option<(Option<Project>, Skills)>,
}

struct Update {
    catalog: Option<Catalog>,
    view: Option<ViewUpdate>,
    delivery: Option<(Delivery, Vec<DeliveryStatus>)>,
}

struct RefreshRequest {
    catalog: bool,
    conversation: Option<(Conversation, u64)>,
    delivery: Option<Delivery>,
}

impl RefreshRequest {
    fn load(self, state: &Path) -> Update {
        let local = LocalInteraction::new(state);
        let catalog = self.catalog.then(|| Catalog {
            device: local.device(),
            channels: local.channels(),
            peer_labels: peer_names::load(state),
            skills: Skills::personal(),
        });
        let view = self.conversation.map(|(key @ (channel, peer), cursor)| {
            let page = local.event_page(channel, peer, cursor, 32);
            let workflows = self
                .catalog
                .then(|| {
                    local
                        .status(channel)
                        .ok()
                        .and_then(|status| serde_json::from_value(status).ok())
                })
                .flatten();
            ViewUpdate {
                key,
                page,
                workflows,
                project: self.catalog.then(|| skills::for_channel(state, channel)),
            }
        });
        let delivery = self.delivery.and_then(|key @ (channel, message)| {
            local
                .delivery_status(channel, message)
                .ok()
                .map(|items| (key, items))
        });
        Update {
            catalog,
            view,
            delivery,
        }
    }
}

struct App {
    focus: Focus,
    device: Option<LocalDevice>,
    channels: Vec<ChannelSummary>,
    channel: Option<Id>,
    peer: Option<Id>,
    views: HashMap<Conversation, ConversationView>,
    routes: HashMap<Id, String>,
    peer_labels: BTreeMap<String, String>,
    projects: HashMap<Id, Project>,
    personal_skills: Skills,
    project_skills: HashMap<Id, Skills>,
    draft: String,
    notice: String,
    device_output: String,
    catalog_at: Option<Instant>,
    pending: bool,
    confirm: Option<Action>,
    detail: bool,
    scroll: u16,
    mesh: Option<Child>,
    mesh_available: bool,
    last_delivery: Option<Delivery>,
    delivery: Vec<DeliveryStatus>,
}

impl App {
    fn new() -> Self {
        Self {
            focus: Focus::Compose,
            device: None,
            channels: Vec::new(),
            channel: None,
            peer: None,
            views: HashMap::new(),
            routes: HashMap::new(),
            peer_labels: BTreeMap::new(),
            projects: HashMap::new(),
            personal_skills: Skills::default(),
            project_skills: HashMap::new(),
            draft: String::new(),
            notice: String::new(),
            device_output: String::new(),
            catalog_at: None,
            pending: false,
            confirm: None,
            detail: false,
            scroll: 0,
            mesh: None,
            mesh_available: false,
            last_delivery: None,
            delivery: Vec::new(),
        }
    }

    fn conversation(&self) -> Option<Conversation> {
        self.channel.map(|channel| (channel, self.peer))
    }

    fn peers(&self) -> &[Id] {
        self.channels
            .iter()
            .find(|channel| Some(channel.id) == self.channel)
            .map_or(&[], |channel| channel.peers.as_slice())
    }

    fn named_peer(&self, id: &str) -> Option<String> {
        self.peer_labels
            .get(id)
            .map(|label| visible(label).chars().take(32).collect::<String>())
            .filter(|label| !label.trim().is_empty())
    }

    fn peer_label(&self, peer: &Id) -> String {
        let id = hex::encode(peer);
        self.named_peer(&id)
            .unwrap_or_else(|| short(&id).to_owned())
    }

    fn chat_sender(&self, message: &Message) -> String {
        if message.integration.is_some() {
            return "Integration".into();
        }
        if self
            .device
            .as_ref()
            .is_some_and(|device| id(&message.sender).is_ok_and(|sender| sender == device.id))
        {
            return "You".into();
        }
        self.named_peer(&message.sender).unwrap_or_else(|| {
            if message.role == Some("agent") {
                "Agent"
            } else {
                "Peer"
            }
            .into()
        })
    }

    fn destination_label(&self, (channel, peer): Conversation) -> String {
        peer.map_or_else(
            || format!("#{}", short(&hex::encode(channel))),
            |peer| format!("@{}", self.peer_label(&peer)),
        )
    }

    fn refresh(&mut self) -> RefreshRequest {
        let catalog = self
            .catalog_at
            .is_none_or(|last| last.elapsed() >= CATALOG_REFRESH);
        if catalog {
            self.catalog_at = Some(Instant::now());
        }
        let conversation = self
            .conversation()
            .map(|key| (key, self.views.get(&key).map_or(0, |view| view.cursor)));
        RefreshRequest {
            catalog,
            conversation,
            delivery: self.last_delivery,
        }
    }

    fn update(&mut self, update: Update) {
        if let Some(Catalog {
            device,
            channels,
            peer_labels,
            skills,
        }) = update.catalog
        {
            let previous = self.conversation();
            self.device = device.ok();
            self.peer_labels = peer_labels;
            self.personal_skills = skills;
            match channels {
                Ok(channels) => {
                    self.channels = channels;
                    self.views.retain(|(channel, peer), _| {
                        self.channels.iter().any(|entry| {
                            entry.id == *channel
                                && peer.is_none_or(|peer| entry.peers.contains(&peer))
                        })
                    });
                    self.project_skills.retain(|channel, _| {
                        self.channels.iter().any(|entry| entry.id == *channel)
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    self.channels.clear();
                    self.views.clear();
                    self.project_skills.clear();
                    if matches!(self.focus, Focus::Channels | Focus::Compose) {
                        self.focus = Focus::Device;
                    }
                }
                Err(error) => self.notice = error.to_string(),
            }
            if !self
                .channels
                .iter()
                .any(|entry| Some(entry.id) == self.channel)
            {
                self.channel = self.channels.first().map(|entry| entry.id);
                self.peer = None;
            } else if self.peer.is_some_and(|peer| !self.peers().contains(&peer)) {
                self.peer = None;
            }
            if previous.is_some() && previous != self.conversation() {
                self.confirm = None;
                if !self.draft.is_empty() {
                    self.draft.clear();
                    self.notice = "The previous destination is unavailable. Draft cleared.".into();
                }
            }
        }
        if let Some(ViewUpdate {
            key,
            page,
            workflows,
            project,
        }) = update.view
            && self.channels.iter().any(|channel| {
                channel.id == key.0 && key.1.is_none_or(|peer| channel.peers.contains(&peer))
            })
        {
            if let Some((project, skills)) = project {
                self.project_skills.insert(key.0, skills);
                if let Some(project) = project {
                    self.projects.insert(key.0, project);
                } else {
                    self.projects.remove(&key.0);
                }
            }
            match page {
                Ok(page) => {
                    if self.views.len() >= MAX_VIEWS
                        && !self.views.contains_key(&key)
                        && let Some(old) = self.views.keys().next().copied()
                    {
                        self.views.remove(&old);
                    }
                    let view = self.views.entry(key).or_default();
                    view.append(page);
                    if let Some(workflows) = workflows {
                        view.workflows = workflows;
                    }
                }
                Err(error) => {
                    if matches!(
                        error.kind(),
                        io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                    ) {
                        self.views.remove(&key);
                    }
                    if self.conversation() == Some(key) {
                        self.notice = error.to_string();
                    }
                }
            }
        }
        if let Some((key, items)) = update.delivery
            && self.last_delivery == Some(key)
        {
            self.delivery = items;
        }
    }

    fn move_selection(&mut self, backwards: bool) {
        let offset = if backwards { -1 } else { 1 };
        match self.focus {
            Focus::Channels => {
                let selected = self
                    .channels
                    .iter()
                    .position(|entry| Some(entry.id) == self.channel)
                    .unwrap_or(0);
                self.select(
                    Focus::Channels,
                    shift(selected, self.channels.len(), offset),
                );
            }
            Focus::Peers => {
                let peers = self.peers();
                let selected = peers.iter().position(|peer| Some(*peer) == self.peer);
                let first = if backwards {
                    peers.len().saturating_sub(1)
                } else {
                    0
                };
                self.select(
                    Focus::Peers,
                    selected.map_or(first, |index| shift(index, peers.len(), offset)),
                );
            }
            Focus::Messages if !self.detail => {
                if let Some(view) = self.conversation().and_then(|key| self.views.get_mut(&key)) {
                    view.selected = shift(view.selected, view.events.len(), offset);
                }
            }
            Focus::Device | Focus::Messages => {
                self.scroll = self.scroll.saturating_add_signed(offset as i16);
            }
            Focus::Compose => {}
        }
    }

    fn select(&mut self, pane: Focus, index: usize) {
        if self.pending {
            return;
        }
        match pane {
            Focus::Channels => {
                if let Some(entry) = self.channels.get(index) {
                    self.channel = Some(entry.id);
                    self.peer = None;
                }
            }
            Focus::Peers => {
                self.peer = self.peers().get(index).copied();
            }
            _ => return,
        }
        self.detail = false;
        self.catalog_at = None;
    }

    fn open_conversation(&mut self, (channel, peer): Conversation) {
        if !self.pending {
            self.channel = Some(channel);
            self.peer = peer;
            self.catalog_at = None;
            self.set_focus(Focus::Compose);
        }
    }

    fn set_focus(&mut self, focus: Focus) {
        self.focus = focus;
        self.detail = false;
        self.scroll = 0;
    }

    fn insert(&mut self, value: &str) {
        if self.focus != Focus::Compose || self.pending {
            return;
        }
        for ch in value
            .chars()
            .filter(|ch| matches!(ch, '\n' | '\t') || !ch.is_control())
        {
            if self.draft.len() + ch.len_utf8() > node::CHAT_LIMIT {
                break;
            }
            self.draft.push(ch);
        }
    }
}

enum Action {
    CreateTask {
        channel: Id,
        text: String,
    },
    Post {
        channel: Id,
        text: String,
    },
    Direct {
        channel: Id,
        peer: Id,
        route: String,
        text: String,
    },
    Wake {
        channel: Id,
        peer: Id,
        route: String,
        target: Id,
        text: String,
    },
    Cancel {
        channel: Id,
        root: Id,
    },
    CancelWake {
        channel: Id,
        peer: Id,
        route: String,
        wake: Id,
    },
    SelectProject(Id, Option<PathBuf>),
    Enroll(Vec<String>),
    Connect(Vec<String>),
    Disconnect,
}

enum Outcome {
    Sent(Delivery),
    Notice(&'static str),
    Project(Id, Option<Project>),
    Device(String),
    Connected(Child),
}

impl App {
    fn recipient_shortcuts(&self) -> Vec<(String, Id, Option<Id>)> {
        let channels = self.channels.iter().map(|channel| {
            (
                format!("#{}", short(&hex::encode(channel.id))),
                channel.id,
                None,
            )
        });
        let peers = self.channel.into_iter().flat_map(|channel| {
            self.peers().iter().map(move |peer| {
                let name = self.peer_label(peer).to_ascii_lowercase().replace(' ', "-");
                (format!("@{name}"), channel, Some(*peer))
            })
        });
        channels.chain(peers).collect()
    }

    fn suggestions(&self) -> Vec<(String, Conversation)> {
        let input = self.draft.trim_start();
        if !input.starts_with(['@', '#']) || input.contains(char::is_whitespace) {
            return Vec::new();
        }
        self.recipient_shortcuts()
            .into_iter()
            .filter(|(name, _, _)| {
                name.starts_with(input) && !matches!(name.as_str(), "@reviewer" | "@architect")
            })
            .map(|(name, channel, peer)| (name, (channel, peer)))
            .collect()
    }

    fn skill_suggestions(&self) -> Vec<&str> {
        let Some(prefix) = skills::prefix(&self.draft) else {
            return Vec::new();
        };
        let channel = self
            .draft
            .split_whitespace()
            .next()
            .and_then(|prefix| self.recipient(prefix).ok().flatten())
            .map(|(channel, _)| channel)
            .or(self.channel);
        self.personal_skills
            .names()
            .chain(
                channel
                    .and_then(|channel| self.project_skills.get(&channel))
                    .into_iter()
                    .flat_map(Skills::names),
            )
            .filter(|name| name.starts_with(prefix))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn complete_skill(&mut self, index: usize) -> bool {
        if self.pending || self.focus != Focus::Compose {
            return false;
        }
        let Some(name) = self
            .skill_suggestions()
            .get(index)
            .map(|name| name.to_string())
        else {
            return false;
        };
        let start = self.draft.len() - skills::prefix(&self.draft).unwrap_or_default().len();
        if start + name.len() < node::CHAT_LIMIT {
            self.draft.truncate(start);
            self.draft.push_str(&name);
            self.draft.push(' ');
        }
        true
    }

    fn recipient(&self, prefix: &str) -> io::Result<Option<Conversation>> {
        if matches!(prefix, "@reviewer" | "@architect") || !prefix.starts_with(['@', '#']) {
            return Ok(None);
        }
        let shortcuts = self.recipient_shortcuts();
        let mut matches = shortcuts
            .into_iter()
            .filter(|(name, _, _)| name == prefix)
            .map(|(_, channel, peer)| (channel, peer));
        let Some(first) = matches.next() else {
            return Ok(None);
        };
        let Some(second) = matches.next() else {
            return Ok(Some(first));
        };
        [first, second]
            .into_iter()
            .chain(matches)
            .find(|&destination| Some(destination) == self.conversation())
            .map(Some)
            .ok_or_else(|| invalid("Choose the destination from the conversation list."))
    }

    fn complete(&mut self) -> bool {
        if self.pending || self.focus != Focus::Compose {
            return false;
        }
        if self.complete_skill(0) {
            return true;
        }
        if let Some((name, _)) = self.suggestions().first() {
            match self.recipient(name) {
                Ok(Some(destination)) => self.complete_recipient(destination),
                Ok(None) => {}
                Err(error) => self.notice = error.to_string(),
            }
            return true;
        }
        let Some(value) = self.draft.strip_prefix(":repo ") else {
            return false;
        };
        let Ok(path) = repo_path(value) else {
            return false;
        };
        let (directory, prefix) = if value.is_empty() || value.ends_with('/') {
            (path.as_path(), "")
        } else {
            (
                path.parent().unwrap_or(Path::new(".")),
                path.file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or(""),
            )
        };
        let mut matches = std::fs::read_dir(directory)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| {
                entry.file_type().is_ok_and(|kind| kind.is_dir())
                    && entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with(prefix))
            })
            .map(|entry| entry.path())
            .take(128)
            .collect::<Vec<_>>();
        matches.sort();
        if matches.len() == 1 {
            self.draft = format!(":repo {}/", matches[0].display());
        } else if !matches.is_empty() {
            self.notice = matches
                .iter()
                .take(5)
                .filter_map(|path| path.file_name())
                .map(|name| name.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" · ");
        }
        true
    }

    fn complete_recipient(&mut self, destination: Conversation) {
        if !self.pending {
            self.open_conversation(destination);
            self.draft.clear();
            self.notice.clear();
        }
    }

    fn choose_repo(&mut self) {
        if self.draft.is_empty() {
            self.set_focus(Focus::Compose);
            self.draft = ":repo ".into();
            self.notice = "Enter a Git repository path. Tab completes folders.".into();
        }
    }

    fn submit(&mut self) -> io::Result<Option<Action>> {
        let input = self.draft.trim();
        if input.is_empty() || self.pending {
            return Ok(None);
        }
        if input == ":repo" {
            return Err(invalid("Enter :repo followed by a Git repository path."));
        }
        if let Some(path) = input.strip_prefix(":repo ") {
            let channel = self
                .channel
                .ok_or_else(|| invalid("Select a signed channel first."))?;
            return Ok(Some(Action::SelectProject(
                channel,
                (path.trim() != "off")
                    .then(|| repo_path(path.trim()))
                    .transpose()?,
            )));
        }
        if let Some(task) = input.strip_prefix(":task ") {
            if let Some((channel, None)) = self.conversation() {
                return Ok(Some(Action::CreateTask {
                    channel,
                    text: task.trim().to_owned(),
                }));
            }
            return self.task(task, AgentRole::default()).map(Some);
        }
        if input == ":task" {
            return Err(invalid("Enter :task followed by a task description."));
        }
        if input == ":ask" {
            return Err(invalid("Enter :ask @name followed by your message."));
        }
        if let Some(body) = input.strip_prefix(":ask ") {
            let Some((channel, None)) = self.conversation() else {
                return Err(invalid(
                    "Open a channel before asking an agent to reply there.",
                ));
            };
            let (mention, text) = body
                .trim_start()
                .split_once(char::is_whitespace)
                .ok_or_else(|| invalid("Enter :ask @name followed by your message."))?;
            let mention = mention.to_ascii_lowercase();
            if !matches!(self.recipient(&mention)?, Some((_, Some(_)))) || text.trim().is_empty() {
                return Err(invalid(
                    "Enter :ask followed by a channel agent’s @name and your message.",
                ));
            }
            return Ok(Some(Action::Post {
                channel,
                text: format!(":ask {mention} {}", text.trim_start()),
            }));
        }
        if let Some(command) = input.strip_prefix(':') {
            return self.command(command.to_owned().as_str());
        }
        let (mut channel, mut peer) = self
            .conversation()
            .ok_or_else(|| invalid("Select a signed channel first."))?;
        let (prefix, body) = input.split_once(char::is_whitespace).unwrap_or((input, ""));
        let mut text = input;
        if let Some(destination) = self.recipient(prefix)? {
            (channel, peer, text) = (destination.0, destination.1, body.trim_start());
            if text.is_empty() {
                self.complete_recipient(destination);
                return Ok(None);
            }
        } else if let Some((role, task)) = legacy_mention(text) {
            return self.task(task, role).map(Some);
        }
        let text = if text == input {
            self.draft.as_str()
        } else {
            text
        };
        let text = text
            .strip_prefix("@@")
            .map_or_else(|| text.to_owned(), |text| format!("@{text}"));
        self.open_conversation((channel, peer));
        Ok(Some(match peer {
            Some(peer) => Action::Direct {
                channel,
                peer,
                route: self.route(peer),
                text,
            },
            None => Action::Post { channel, text },
        }))
    }

    fn route(&self, peer: Id) -> String {
        self.routes
            .get(&peer)
            .cloned()
            .unwrap_or_else(|| "-".into())
    }

    fn task(&self, task: &str, role: AgentRole) -> io::Result<Action> {
        let Some((channel, Some(peer))) = self.conversation() else {
            return Err(invalid(
                "Select a direct conversation before sending a task.",
            ));
        };
        if task.is_empty() {
            return Err(invalid("Enter a task for the agent."));
        }
        let text = self
            .projects
            .get(&channel)
            .map_or_else(|| task.to_owned(), |project| project.instruction(task));
        if text.len() > node::WAKE_LIMIT {
            return Err(invalid("Enter a shorter task."));
        }
        Ok(Action::Wake {
            channel,
            peer,
            route: self.route(peer),
            target: role.agent_id(&peer),
            text,
        })
    }

    fn command(&mut self, command: &str) -> io::Result<Option<Action>> {
        let args = command.split_whitespace().collect::<Vec<_>>();
        match args.as_slice() {
            ["device"] => self.set_focus(Focus::Device),
            ["refresh"] => self.catalog_at = None,
            ["route", value] => {
                let peer = self
                    .peer
                    .ok_or_else(|| invalid("Select a direct peer before setting its route."))?;
                node::parse_route(value.as_bytes())?;
                self.routes.insert(peer, (*value).to_owned());
                self.notice = "Peer route saved for this terminal session".into();
            }
            ["connect", listen, relay @ ..] if relay.len() <= 1 => {
                if self.mesh.is_some() {
                    return Err(invalid("A local mesh process is already available."));
                }
                if *listen != "-" {
                    listen
                        .parse::<std::net::SocketAddr>()
                        .map_err(io::Error::other)?;
                }
                return Ok(Some(Action::Connect(
                    std::iter::once(*listen)
                        .chain(relay.iter().copied())
                        .map(str::to_owned)
                        .collect(),
                )));
            }
            ["disconnect"] => return Ok(Some(Action::Disconnect)),
            ["cancel", args @ ..] if args.len() <= 1 => {
                let channel = self
                    .channel
                    .ok_or_else(|| invalid("Select a signed channel first."))?;
                let root = args
                    .first()
                    .copied()
                    .or_else(|| {
                        self.conversation()
                            .and_then(|key| self.views.get(&key))
                            .and_then(|view| {
                                view.workflows.iter().find_map(|work| {
                                    (!work.paused).then_some(work.root.as_deref()).flatten()
                                })
                            })
                    })
                    .ok_or_else(|| invalid("No local signed workflow root is available."))?;
                self.confirm = Some(Action::Cancel {
                    channel,
                    root: id(root)?,
                });
            }
            ["cancel-wake", args @ ..] if args.len() <= 1 => {
                self.confirm = Some(self.remote_cancel(args.first().copied())?);
            }
            ["enroll", args @ ..] => return Ok(Some(Action::Enroll(enrollment_args(args)?))),
            _ => return Err(invalid("Open Device for available commands.")),
        }
        self.draft.clear();
        Ok(None)
    }

    fn remote_cancel(&self, message: Option<&str>) -> io::Result<Action> {
        let unavailable = || invalid("Select an outgoing wake in the direct conversation first.");
        let (channel, Some(peer)) = self.conversation().ok_or_else(unavailable)? else {
            return Err(unavailable());
        };
        let view = self
            .views
            .get(&(channel, Some(peer)))
            .ok_or_else(unavailable)?;
        let event = match message {
            Some(message) => {
                let expected = hex::encode(id(message)?);
                view.events
                    .iter()
                    .find(|event| event.message.message == expected)
            }
            None => view.events.get(view.selected),
        }
        .ok_or_else(unavailable)?;
        let sender = self
            .device
            .as_ref()
            .map(|device| hex::encode(device.id))
            .ok_or_else(unavailable)?;
        if event.message.role != Some("wake")
            || event.message.integration.is_some()
            || event.message.sender != sender
            || event.recipient.as_deref() != Some(hex::encode(peer).as_str())
        {
            return Err(unavailable());
        }
        Ok(Action::CancelWake {
            channel,
            peer,
            route: self.route(peer),
            wake: id(&event.message.message)?,
        })
    }

    fn completed(&mut self, result: io::Result<Outcome>) {
        self.pending = false;
        match result {
            Ok(outcome) => {
                self.draft.clear();
                self.catalog_at = None;
                match outcome {
                    Outcome::Sent(key) => {
                        self.last_delivery = Some(key);
                        self.delivery.clear();
                        self.notice = format!("Queued {}", short(&hex::encode(key.1)));
                    }
                    Outcome::Notice(notice) => self.notice = notice.into(),
                    Outcome::Project(channel, project) => {
                        self.project_skills.remove(&channel);
                        if let Some(project) = project {
                            self.notice = format!(
                                "Selected {} at {}",
                                project.root.display(),
                                short(&project.commit)
                            );
                            self.projects.insert(channel, project);
                        } else {
                            self.projects.remove(&channel);
                            self.notice = "Editable repository cleared".into();
                        }
                    }
                    Outcome::Device(output) => {
                        self.device_output = output;
                        self.set_focus(Focus::Device);
                    }
                    Outcome::Connected(child) => {
                        self.mesh = Some(child);
                        self.notice = "Starting client-only mesh".into();
                    }
                }
            }
            Err(error) => self.notice = error.to_string(),
        }
    }
}

impl Action {
    async fn execute(mut self, state: PathBuf) -> io::Result<Outcome> {
        let message = match &mut self {
            Self::Post { channel, text } | Self::Direct { channel, text, .. } => {
                Some((*channel, text, node::CHAT_LIMIT))
            }
            Self::Wake { channel, text, .. } => Some((*channel, text, node::WAKE_LIMIT)),
            _ => None,
        };
        if let Some((channel, text, limit)) = message
            && text.contains('$')
        {
            let directory = state.clone();
            let input = std::mem::take(text);
            *text = tokio::task::spawn_blocking(move || {
                skills::attach(&directory, channel, input, limit)
            })
            .await
            .map_err(io::Error::other)??;
        }
        let local = LocalInteraction::new(&state);
        let (channel, receipt) = match self {
            Self::CreateTask { channel, text } => {
                let answer = crate::task_threads::execute(
                    &state,
                    channel,
                    crate::task_threads::Command::Create {
                        text,
                        needs: Vec::new(),
                        pickup: None,
                        labels: Vec::new(),
                    },
                )
                .await?;
                let task = answer["task"]
                    .as_str()
                    .ok_or_else(|| invalid("invalid task receipt"))?;
                return Ok(Outcome::Sent((channel, id(task)?)));
            }
            Self::Post { channel, text } => (channel, local.post(channel, &text).await?),
            Self::Direct {
                channel,
                peer,
                route,
                text,
            } => (channel, local.send(channel, peer, &route, &text).await?),
            Self::Wake {
                channel,
                peer,
                route,
                target,
                text,
            } => (
                channel,
                local
                    .wake(Wake {
                        channel,
                        peer,
                        route: &route,
                        target,
                        lifetime: if project::wake(&text).is_some() {
                            300
                        } else {
                            WAKE_LIFETIME
                        },
                        text: &text,
                    })
                    .await?,
            ),
            Self::Cancel { channel, root } => {
                local.cancel(channel, root)?;
                return Ok(Outcome::Notice("Signed pause recorded"));
            }
            Self::CancelWake {
                channel,
                peer,
                route,
                wake,
            } => (
                channel,
                local.cancel_remote(channel, peer, &route, wake).await?,
            ),
            Self::SelectProject(channel, root) => {
                let project = tokio::task::spawn_blocking(move || match root {
                    Some(path) => Project::select(&state, channel, &path).map(Some),
                    None => Project::clear(&state, channel).map(|()| None),
                })
                .await
                .map_err(io::Error::other)??;
                return Ok(Outcome::Project(channel, project));
            }
            Self::Enroll(args) => {
                let (command, opts) = args
                    .split_first()
                    .ok_or_else(|| invalid("Missing enrollment action."))?;
                let output = Command::new(std::env::current_exe()?)
                    .args(["enrollment", command])
                    .arg(state)
                    .args(opts)
                    .stdin(Stdio::null())
                    .kill_on_drop(true)
                    .output()
                    .await?;
                if !output.status.success() {
                    return Err(io::Error::other(
                        String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                    ));
                }
                return Ok(Outcome::Device(
                    String::from_utf8_lossy(&output.stdout)
                        .chars()
                        .take(4096)
                        .collect(),
                ));
            }
            Self::Connect(args) => {
                local.require_enrolled()?;
                let child = Command::new(std::env::current_exe()?)
                    .args(["mesh", "run", "--client-only"])
                    .arg(state)
                    .args(args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()?;
                return Ok(Outcome::Connected(child));
            }
            Self::Disconnect => {
                node::stop(&state).await?;
                return Ok(Outcome::Notice("Mesh stopped"));
            }
        };
        Ok(Outcome::Sent((channel, id(&receipt.message)?)))
    }
}

fn repo_path(path: &str) -> io::Result<PathBuf> {
    if path.is_empty() {
        return std::env::current_dir();
    }
    if let Some(path) = path.strip_prefix("~/") {
        let home =
            std::env::var_os("HOME").ok_or_else(|| invalid("Home directory is unavailable."))?;
        return Ok(PathBuf::from(home).join(path));
    }
    Ok(PathBuf::from(path))
}

fn enrollment_args(args: &[&str]) -> io::Result<Vec<String>> {
    match args {
        ["identity" | "peer", _]
        | ["authority"]
        | ["respond", _, _, _, _, _]
        | ["accept", _, _, _, _] => Ok(args.iter().map(|arg| (*arg).to_owned()).collect()),
        _ => Err(invalid("Choose an enrollment action shown in Device (4).")),
    }
}

fn legacy_mention(input: &str) -> Option<(AgentRole, &str)> {
    let (prefix, text) = input.split_once(char::is_whitespace).unwrap_or((input, ""));
    let role = match prefix {
        "@architect" => AgentRole::Architect,
        "@reviewer" => AgentRole::Reviewer,
        _ => return None,
    };
    Some((role, text.trim()))
}

fn shift(selected: usize, count: usize, offset: isize) -> usize {
    selected
        .saturating_add_signed(offset)
        .min(count.saturating_sub(1))
}

fn id(text: &str) -> io::Result<Id> {
    let mut id = [0; 32];
    hex::decode_to_slice(text, &mut id)
        .map_err(|_| invalid("Enter the complete 64-character identifier."))?;
    Ok(id)
}

fn invalid(text: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, text)
}

fn display_char(ch: char) -> char {
    match ch {
        '\r' | '\n' | '\t' => ' ',
        '\u{061c}'
        | '\u{200e}'
        | '\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2066}'..='\u{2069}' => '�',
        ch if ch.is_control() => '�',
        ch => ch,
    }
}

fn visible(text: &str) -> String {
    text.chars().map(display_char).collect()
}

fn short(text: &str) -> &str {
    text.get(..10).unwrap_or(text)
}

struct TerminalCleanup;

impl Drop for TerminalCleanup {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), DisableBracketedPaste, DisableMouseCapture);
        let _ = ratatui::try_restore();
    }
}

pub async fn run_local(state: Option<&Path>) -> io::Result<()> {
    let default;
    let state = match state {
        Some(state) => state,
        None => {
            let root = std::env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state"))
                })
                .ok_or_else(|| invalid("Set HOME or XDG_STATE_HOME for local chat."))?;
            let root = root.join("howl");
            std::fs::create_dir_all(&root)?;
            default = root.join("local-chat");
            &default
        }
    };
    local::run(state).await
}

pub async fn run(state: &Path) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(invalid(
            "Howl’s terminal client requires interactive input and output.",
        ));
    }
    let cleanup = TerminalCleanup;
    let mut terminal = ratatui::try_init()?;
    execute!(io::stdout(), EnableBracketedPaste, EnableMouseCapture)?;
    let mut app = App::new();
    let result = drive(state, &mut terminal, &mut app).await;
    drop(terminal);
    drop(cleanup);
    if let Some(child) = &mut app.mesh
        && child.try_wait().is_ok_and(|status| status.is_none())
    {
        let _ = timeout(Duration::from_secs(2), node::stop(state)).await;
        let _ = timeout(Duration::from_secs(2), child.wait()).await;
    }
    result
}

async fn drive(state: &Path, terminal: &mut DefaultTerminal, app: &mut App) -> io::Result<()> {
    let mut inputs = EventStream::new();
    let mut tick = interval(REFRESH);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let (refresh_tx, mut refresh_rx) = mpsc::channel(1);
    let (action_tx, mut action_rx) = mpsc::channel(1);
    let mut refreshing = false;
    loop {
        let mut hits = HitMap::default();
        terminal.draw(|frame| hits = draw(frame, app))?;
        tokio::select! {
            _ = terminate.recv() => break,
            _ = hangup.recv() => break,
            _ = interrupt.recv() => break,
            _ = tick.tick() => {
                app.mesh_available = state.join("mesh.sock").symlink_metadata().is_ok_and(|metadata| metadata.file_type().is_socket());
                if let Some(child) = &mut app.mesh && let Some(status) = child.try_wait()? {
                    app.mesh = None;
                    if !status.success() {
                        app.notice = format!("Client mesh exited with {status}");
                    }
                }
                if !refreshing {
                    refreshing = true;
                    let request = app.refresh();
                    let state = state.to_owned();
                    let updates = refresh_tx.clone();
                    tokio::task::spawn_blocking(move || {
                        let _ = updates.blocking_send(request.load(&state));
                    });
                }
            },
            Some(update) = refresh_rx.recv() => {
                refreshing = false;
                app.update(update);
            },
            Some(result) = action_rx.recv() => app.completed(result),
            input = inputs.next() => {
                let outcome = match input {
                    None => break,
                    Some(Err(error)) => return Err(error),
                    Some(Ok(Input::Paste(text))) => {
                        app.insert(&text);
                        InputOutcome::Nothing
                    }
                    Some(Ok(Input::Key(event))) if event.kind != KeyEventKind::Release => key(app, event),
                    Some(Ok(Input::Mouse(event))) => mouse(app, &hits, event),
                    Some(Ok(_)) => InputOutcome::Nothing,
                };
                match outcome {
                    InputOutcome::Exit => break,
                    InputOutcome::Nothing => {}
                    InputOutcome::Action(action) => {
                        app.pending = true;
                        let state = state.to_owned();
                        let actions = action_tx.clone();
                        tokio::spawn(async move { let _ = actions.send(action.execute(state).await).await; });
                    }
                }
            },
        }
    }
    Ok(())
}

enum InputOutcome {
    Exit,
    Nothing,
    Action(Action),
}

fn key(app: &mut App, event: KeyEvent) -> InputOutcome {
    if event.modifiers.contains(KeyModifiers::CONTROL)
        && matches!(event.code, KeyCode::Char('c' | 'q'))
    {
        return InputOutcome::Exit;
    }
    if let Some(action) = app.confirm.take() {
        if event.code == KeyCode::Char('y') && !app.pending {
            return InputOutcome::Action(action);
        }
        return InputOutcome::Nothing;
    }
    match event.code {
        KeyCode::Tab if app.complete() => {}
        KeyCode::Tab => app.set_focus(app.focus.step(false)),
        KeyCode::BackTab => app.set_focus(app.focus.step(true)),
        KeyCode::Char(ch @ '1'..='5')
            if app.focus != Focus::Compose && event.modifiers.is_empty() =>
        {
            app.set_focus(Focus::PANES[ch as usize - '1' as usize]);
        }
        KeyCode::Esc if app.focus == Focus::Compose => app.set_focus(Focus::Messages),
        KeyCode::Up => app.move_selection(true),
        KeyCode::Down => app.move_selection(false),
        KeyCode::Enter if app.focus == Focus::Messages => {
            app.detail = !app.detail;
            app.scroll = 0;
        }
        KeyCode::Enter if matches!(app.focus, Focus::Channels | Focus::Peers) => {
            app.set_focus(Focus::Compose);
        }
        KeyCode::Enter if app.focus == Focus::Compose && event.kind == KeyEventKind::Press => {
            return submit(app);
        }
        KeyCode::Backspace if app.focus == Focus::Compose && !app.pending => {
            app.draft.pop();
        }
        KeyCode::Esc if app.focus == Focus::Messages => app.detail = false,
        KeyCode::Char('r') if app.focus != Focus::Compose => app.catalog_at = None,
        KeyCode::Char('q') if app.focus != Focus::Compose => return InputOutcome::Exit,
        KeyCode::Char('i') if app.focus != Focus::Compose => app.set_focus(Focus::Compose),
        KeyCode::Char(':') if app.focus != Focus::Compose => {
            app.set_focus(Focus::Compose);
            if app.draft.is_empty() {
                app.insert(":");
            }
        }
        KeyCode::Char(ch)
            if !event
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
        {
            let mut buffer = [0; 4];
            app.insert(ch.encode_utf8(&mut buffer));
        }
        _ => {}
    }
    InputOutcome::Nothing
}

fn submit(app: &mut App) -> InputOutcome {
    match app.submit() {
        Ok(Some(action)) => InputOutcome::Action(action),
        Ok(None) => InputOutcome::Nothing,
        Err(error) => {
            app.notice = error.to_string();
            InputOutcome::Nothing
        }
    }
}

#[derive(Clone, Copy)]
enum Hit {
    Pane(Focus),
    Row(Focus, usize),
    Tab(Focus),
    Recipient(Conversation),
    Skill(usize),
    Send,
    Repo,
    Confirm,
    Dismiss,
    Refresh,
    Quit,
}

#[derive(Default)]
struct HitMap(Vec<(Rect, Hit)>);

fn mouse(app: &mut App, hits: &HitMap, event: MouseEvent) -> InputOutcome {
    let position = Position::new(event.column, event.row);
    match event.kind {
        MouseEventKind::Down(MouseButton::Left) => {
            let hit = hits
                .0
                .iter()
                .rev()
                .find(|(area, _)| area.contains(position));
            if app.confirm.is_some() {
                return match hit {
                    Some((_, Hit::Confirm)) if !app.pending => app
                        .confirm
                        .take()
                        .map_or(InputOutcome::Nothing, InputOutcome::Action),
                    Some((_, Hit::Dismiss)) => {
                        app.confirm = None;
                        InputOutcome::Nothing
                    }
                    _ => InputOutcome::Nothing,
                };
            }
            match hit.map(|(_, hit)| *hit) {
                Some(Hit::Pane(focus)) if app.focus != focus => app.set_focus(focus),
                Some(Hit::Tab(focus)) => app.set_focus(focus),
                Some(Hit::Row(Focus::Messages, index)) => {
                    app.set_focus(Focus::Messages);
                    if let Some(view) = app.conversation().and_then(|key| app.views.get_mut(&key))
                        && index < view.events.len()
                    {
                        view.selected = index;
                        app.detail = true;
                    }
                }
                Some(Hit::Row(focus, index)) => {
                    app.select(focus, index);
                    app.set_focus(Focus::Compose);
                }
                Some(Hit::Recipient(destination)) => app.complete_recipient(destination),
                Some(Hit::Skill(index)) => {
                    app.complete_skill(index);
                }
                Some(Hit::Send) => {
                    app.set_focus(Focus::Compose);
                    return submit(app);
                }
                Some(Hit::Repo) => app.choose_repo(),
                Some(Hit::Refresh) => app.catalog_at = None,
                Some(Hit::Quit) => return InputOutcome::Exit,
                _ => {}
            }
        }
        MouseEventKind::ScrollUp | MouseEventKind::ScrollDown if app.confirm.is_none() => {
            if let Some(focus) = hits.0.iter().find_map(|(area, hit)| match hit {
                Hit::Pane(focus) if area.contains(position) => Some(*focus),
                _ => None,
            }) {
                if app.focus != focus {
                    app.set_focus(focus);
                }
                app.move_selection(event.kind == MouseEventKind::ScrollUp);
            }
        }
        _ => {}
    }
    InputOutcome::Nothing
}

fn draw(frame: &mut Frame<'_>, app: &App) -> HitMap {
    let mut hits = HitMap::default();
    frame.render_widget(
        Block::default().style(Style::new().bg(BACKGROUND).fg(INK)),
        frame.area(),
    );
    let status = status_text(app);
    let suggestions = app.suggestions();
    let skills = app.skill_suggestions();
    let show_suggestions =
        app.focus == Focus::Compose && (!suggestions.is_empty() || !skills.is_empty());
    let [header, body, status_area, recipient_row, compose, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(u16::from(!status.is_empty())),
        Constraint::Length(u16::from(show_suggestions)),
        Constraint::Length(3),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    let mesh = if app.mesh_available {
        "Mesh ready"
    } else {
        "Mesh offline"
    };
    let repository = app
        .channel
        .and_then(|channel| app.projects.get(&channel))
        .map_or_else(String::new, |project| {
            format!(
                " · Repo {}",
                visible(
                    &project
                        .root
                        .file_name()
                        .unwrap_or(project.root.as_os_str())
                        .to_string_lossy()
                )
            )
        });
    let device = app
        .device
        .as_ref()
        .and_then(|device| app.named_peer(&hex::encode(device.id)))
        .map_or_else(String::new, |name| format!(" · {name}"));
    let headline = Line::from(vec![
        Span::styled("Howl", Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)),
        Span::styled(format!("{device} · "), Style::new().fg(MUTED)),
        Span::styled(
            mesh,
            Style::new().fg(if app.mesh_available { READY } else { MUTED }),
        ),
        Span::styled(repository, Style::new().fg(MUTED)),
    ]);
    frame.render_widget(
        Paragraph::new(headline).style(Style::new().bg(SURFACE)),
        header,
    );

    if app.focus == Focus::Device {
        hits.0.push((body, Hit::Pane(Focus::Device)));
        draw_device(frame, body, app);
    } else {
        let [navigation, messages] = Layout::horizontal([
            Constraint::Length((body.width / 3).clamp(14, 28)),
            Constraint::Min(1),
        ])
        .areas(body);
        draw_navigation(frame, app, &mut hits, navigation);
        draw_messages(frame, app, &mut hits, messages);
    }
    frame.render_widget(
        Paragraph::new(status).style(Style::new().fg(MUTED)),
        status_area,
    );
    if show_suggestions {
        let mut row = recipient_row;
        let hint = if skills.is_empty() {
            "Tab to choose"
        } else {
            "Tab to attach"
        };
        frame.render_widget(Paragraph::new(hint).style(Style::new().fg(MUTED)), row);
        let label_width = 15.min(row.width);
        row.x = row.x.saturating_add(label_width);
        row.width -= label_width;
        for (name, destination) in suggestions.iter().take(5) {
            let label = if suggestions
                .iter()
                .filter(|(other, _)| other == name)
                .count()
                > 1
            {
                let id = destination.1.unwrap_or(destination.0);
                format!("{name} ({})", short(&hex::encode(id)))
            } else {
                name.clone()
            };
            button(
                frame,
                &mut hits,
                &mut row,
                &label,
                Hit::Recipient(*destination),
                false,
            );
        }
        for (index, name) in skills.iter().take(5).enumerate() {
            button(
                frame,
                &mut hits,
                &mut row,
                &format!("${name}"),
                Hit::Skill(index),
                false,
            );
        }
    }
    let [compose, controls] = Layout::horizontal([
        Constraint::Min(1),
        Constraint::Length(if app.confirm.is_some() { 20 } else { 8 }),
    ])
    .areas(compose);
    let composer = if let Some(action) = &app.confirm {
        match action {
            Action::Cancel { root, .. } => format!(
                "Pause run {}? Press y to confirm.",
                short(&hex::encode(root))
            ),
            Action::CancelWake { peer, wake, .. } => format!(
                "Cancel wake {} to peer {}? Press y to confirm.",
                short(&hex::encode(wake)),
                short(&hex::encode(peer)),
            ),
            _ => String::new(),
        }
    } else if app.pending {
        "Working…".into()
    } else if app.draft.is_empty() {
        match app.conversation() {
            Some((_, None)) => {
                "Channel chat · :ask @name to address one agent · $ for skills".into()
            }
            Some((_, Some(_))) => "Direct message · $ for skills".into(),
            None => "Join a channel to start chatting".into(),
        }
    } else {
        let shown = compose.width.saturating_sub(2) as usize;
        let tail = app.draft.chars().rev().take(shown).collect::<Vec<_>>();
        tail.into_iter().rev().map(display_char).collect()
    };
    let target = app
        .draft
        .split_whitespace()
        .next()
        .and_then(|prefix| app.recipient(prefix).ok().flatten())
        .or_else(|| app.conversation());
    let title = target.map_or_else(
        || "Compose".into(),
        |destination| format!("To {}", app.destination_label(destination)),
    );
    let cursor = if app.draft.is_empty() {
        0
    } else {
        Line::from(composer.as_str()).width()
    };
    hits.0.push((compose, Hit::Pane(Focus::Compose)));
    frame.render_widget(
        Paragraph::new(composer)
            .style(Style::new().fg(if app.draft.is_empty() { MUTED } else { INK }))
            .block(panel(&title, app.focus == Focus::Compose)),
        compose,
    );
    if app.focus == Focus::Compose
        && !app.pending
        && app.confirm.is_none()
        && compose.width > 2
        && compose.height > 2
    {
        let column = cursor.min(compose.width as usize - 3);
        frame.set_cursor_position((compose.x + 1 + column as u16, compose.y + 1));
    }
    let mut controls = Rect::new(
        controls.x,
        controls.y.saturating_add(1),
        controls.width,
        controls.height.min(2).saturating_sub(1),
    );
    if app.confirm.is_some() {
        button(
            frame,
            &mut hits,
            &mut controls,
            "[Confirm]",
            Hit::Confirm,
            true,
        );
        button(
            frame,
            &mut hits,
            &mut controls,
            "[Back]",
            Hit::Dismiss,
            false,
        );
    } else if !app.pending && !app.draft.trim().is_empty() {
        button(frame, &mut hits, &mut controls, "[Send]", Hit::Send, true);
    }
    let mut footer = footer;
    for (label, focus) in [("Chat", Focus::Compose), ("Device", Focus::Device)] {
        button(
            frame,
            &mut hits,
            &mut footer,
            label,
            Hit::Tab(focus),
            app.focus == focus,
        );
    }
    button(frame, &mut hits, &mut footer, "Repo", Hit::Repo, false);
    button(
        frame,
        &mut hits,
        &mut footer,
        "Refresh",
        Hit::Refresh,
        false,
    );
    button(
        frame,
        &mut hits,
        &mut footer,
        "Ctrl+Q Quit",
        Hit::Quit,
        false,
    );
    hits
}

fn button(
    frame: &mut Frame<'_>,
    hits: &mut HitMap,
    row: &mut Rect,
    label: &str,
    hit: Hit,
    active: bool,
) {
    let width = Line::from(label).width() as u16;
    if width > row.width || row.height == 0 {
        return;
    }
    let area = Rect::new(row.x, row.y, width, 1);
    let style = if active {
        Style::new()
            .bg(ACCENT)
            .fg(BACKGROUND)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::new().fg(MUTED).add_modifier(Modifier::UNDERLINED)
    };
    frame.render_widget(Paragraph::new(label).style(style), area);
    hits.0.push((area, hit));
    let used = (width + 2).min(row.width);
    row.x = row.x.saturating_add(used);
    row.width -= used;
}

fn panel(title: &str, focused: bool) -> Block<'_> {
    let color = if focused { ACCENT } else { BORDER };
    Block::bordered()
        .border_type(BorderType::Rounded)
        .style(Style::new().bg(SURFACE).fg(INK))
        .title(Span::styled(
            title,
            Style::new()
                .fg(if focused { ACCENT } else { MUTED })
                .add_modifier(Modifier::BOLD),
        ))
        .border_style(Style::new().fg(color))
}

fn draw_navigation(frame: &mut Frame<'_>, app: &App, hits: &mut HitMap, navigation: Rect) {
    let channel_height = app
        .channels
        .len()
        .saturating_add(2)
        .min(navigation.height as usize / 2);
    let [channels, peers] = Layout::vertical([
        Constraint::Length((channel_height as u16).max(3)),
        Constraint::Min(3),
    ])
    .areas(navigation);
    let channel_selection = app
        .channels
        .iter()
        .position(|entry| Some(entry.id) == app.channel);
    let channel_list = app
        .channels
        .iter()
        .map(|entry| ListItem::new(app.destination_label((entry.id, None))));
    draw_list(
        frame,
        hits,
        Focus::Channels,
        channels,
        panel("Channels", app.focus == Focus::Channels),
        channel_list,
        channel_selection,
    );
    let selected = app.peers().iter().position(|peer| Some(*peer) == app.peer);
    let peers_list = app
        .peers()
        .iter()
        .map(|peer| ListItem::new(format!("@{}", app.peer_label(peer))));
    draw_list(
        frame,
        hits,
        Focus::Peers,
        peers,
        panel("Direct messages", app.focus == Focus::Peers),
        peers_list,
        selected,
    );
}

fn draw_list<'a>(
    frame: &mut Frame<'_>,
    hits: &mut HitMap,
    focus: Focus,
    area: Rect,
    block: Block<'a>,
    items: impl IntoIterator<Item = ListItem<'a>>,
    selected: Option<usize>,
) {
    hits.0.push((area, Hit::Pane(focus)));
    let inner = block.inner(area);
    let items: Vec<_> = items.into_iter().collect();
    let heights: Vec<_> = items.iter().map(ListItem::height).collect();
    let list = List::new(items)
        .block(block)
        .highlight_style(Style::new().bg(SELECTED));
    let mut state = ListState::default().with_selected(selected);
    frame.render_stateful_widget(list, area, &mut state);
    let mut row = inner.y;
    for (index, height) in heights.into_iter().enumerate().skip(state.offset()) {
        if height > usize::from(inner.bottom().saturating_sub(row)) {
            break;
        }
        hits.0.push((
            Rect::new(inner.x, row, inner.width, height as u16),
            Hit::Row(focus, index),
        ));
        row += height as u16;
    }
}

fn draw_messages(frame: &mut Frame<'_>, app: &App, hits: &mut HitMap, area: Rect) {
    let block = panel("Messages", app.focus == Focus::Messages);
    let Some(view) = app.conversation().and_then(|key| app.views.get(&key)) else {
        hits.0.push((area, Hit::Pane(Focus::Messages)));
        frame.render_widget(
            Paragraph::new("Select an enrolled channel to view messages.").block(block),
            area,
        );
        return;
    };
    if app.detail
        && let Some(event) = view.events.get(view.selected)
    {
        hits.0.push((area, Hit::Pane(Focus::Messages)));
        let message = &event.message;
        let task = match message.role {
            Some("task") => Some(message.message.as_str()),
            Some("task_update") => message.in_reply_to.as_deref(),
            _ => None,
        };
        let mut lines = Vec::new();
        for item in view.events.iter().filter(|item| match task {
            Some(task) => {
                (item.message.role == Some("task") && item.message.message == task)
                    || (item.message.role == Some("task_update")
                        && item.message.in_reply_to.as_deref() == Some(task))
            }
            None => item.cursor == event.cursor,
        }) {
            if !lines.is_empty() {
                lines.push(Line::default());
            }
            lines.extend(
                chat_bubble(
                    chat_author(app, &item.message),
                    chat_body(item),
                    block.inner(area).width.into(),
                    usize::MAX,
                )
                .lines,
            );
        }
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .block(block)
                .wrap(Wrap { trim: false })
                .scroll((app.scroll, 0)),
            area,
        );
        return;
    }
    if view.events.is_empty() {
        hits.0.push((area, Hit::Pane(Focus::Messages)));
        frame.render_widget(Paragraph::new("No messages yet.").block(block), area);
        return;
    }
    let inner = block.inner(area);
    if inner.is_empty() {
        frame.render_widget(block, area);
        return;
    }
    let items = view.events.iter().map(|event| {
        let body = chat_body(event);
        let body = if event.message.role.is_none() {
            chat_without_skills(body)
        } else {
            body
        };
        ListItem::new(chat_bubble(
            chat_author(app, &event.message),
            body,
            inner.width.into(),
            inner.height.into(),
        ))
    });
    draw_list(
        frame,
        hits,
        Focus::Messages,
        area,
        block,
        items,
        Some(view.selected),
    );
}

fn chat_body(event: &Event) -> &str {
    let text = &event.message.text;
    if matches!(event.message.role, Some("task" | "task_update")) {
        return text.split_once('\n').map_or(text, |(_, text)| text);
    }
    if event.recipient.is_none() && event.message.role.is_none() && text.starts_with(":ask @") {
        return text.strip_prefix(":ask ").unwrap_or(text);
    }
    text
}

fn chat_author(app: &App, message: &Message) -> Line<'static> {
    let name = app.chat_sender(message);
    let color = if name == "You" { MUTED } else { ACCENT };
    Line::styled(name, Style::new().fg(color).add_modifier(Modifier::BOLD))
        .alignment(chat_alignment(app, message))
}

fn chat_alignment(app: &App, message: &Message) -> Alignment {
    if app.chat_sender(message) == "You" {
        Alignment::Right
    } else {
        Alignment::Left
    }
}

fn markdown_lines(text: &str) -> impl Iterator<Item = Line<'static>> {
    let mut fence = None;
    text.split('\n').filter_map(move |line| {
        let trimmed = line.trim_start();
        if let Some((delimiter, count)) = fence {
            let run = trimmed.chars().take_while(|ch| *ch == delimiter).count();
            if run >= count && trimmed[run..].trim().is_empty() {
                fence = None;
                return None;
            }
            return Some(Line::styled(
                visible(&line.replace('\t', "    ")),
                Style::new().fg(READY),
            ));
        }
        if line.starts_with("    ") || line.starts_with('\t') {
            return Some(Line::styled(
                visible(&line.replace('\t', "    ")),
                Style::new().fg(READY),
            ));
        }
        if let Some(delimiter @ ('`' | '~')) = trimmed.chars().next() {
            let count = trimmed.chars().take_while(|ch| *ch == delimiter).count();
            if count >= 3 {
                fence = Some((delimiter, count));
                let language = trimmed[count..].trim();
                return (!language.is_empty())
                    .then(|| Line::styled(visible(language), Style::new().fg(MUTED)));
            }
        }
        let heading = trimmed.trim_start_matches('#');
        let depth = trimmed.len() - heading.len();
        if (1..=6).contains(&depth)
            && let Some(title) = heading.strip_prefix(' ')
        {
            return Some(Line::styled(
                visible(title),
                Style::new().fg(INK).add_modifier(Modifier::BOLD),
            ));
        }
        Some(Line::styled(visible(line), Style::new().fg(INK)))
    })
}

fn chat_bubble(author: Line<'static>, body: &str, width: usize, height: usize) -> Text<'static> {
    let width = (width.saturating_mul(3) / 4).clamp(1, 79);
    let alignment = author.alignment.unwrap_or(Alignment::Left);
    let author_width = author.width();
    let padding = 4;
    let inner = width.saturating_sub(padding);
    if height < 3 || inner <= author_width {
        let mut text = if height < 2 {
            Text::default()
        } else {
            chat_text(body, width, height - 1)
        };
        text.lines.insert(0, author);
        for line in &mut text.lines {
            line.alignment = Some(alignment);
        }
        return text;
    }

    let mut message = chat_text(body, inner, height - 2);
    let content_width = message.width().max(author_width + 1).min(inner);
    let border = Style::new().fg(if alignment == Alignment::Right {
        ACCENT
    } else {
        BORDER
    });
    let mut title = vec![Span::styled("╭─ ", border)];
    title.extend(author.spans.into_iter().map(|mut span| {
        span.style = author.style.patch(span.style);
        span
    }));
    title.push(Span::styled(
        format!(" {}╮", "─".repeat(content_width - author_width - 1)),
        border,
    ));
    let mut lines = vec![Line::from(title)];
    for line in message.lines.drain(..) {
        let used = line.width();
        let mut spans = vec![Span::styled("│ ", border)];
        spans.extend(line.spans.into_iter().map(|mut span| {
            span.style = line.style.patch(span.style);
            span
        }));
        spans.push(Span::styled(
            format!("{} │", " ".repeat(content_width.saturating_sub(used))),
            border,
        ));
        lines.push(Line::from(spans));
    }
    lines.push(Line::styled(
        format!("╰{}╯", "─".repeat(content_width + 2)),
        border,
    ));
    Text::from(
        lines
            .into_iter()
            .map(|line| line.alignment(alignment))
            .collect::<Vec<_>>(),
    )
}

fn chat_text(text: &str, width: usize, limit: usize) -> Text<'static> {
    let mut lines = Vec::new();
    let mut clipped = false;
    'message: for paragraph in markdown_lines(text) {
        if lines.len() == limit {
            clipped = true;
            break;
        }
        let mut line = String::new();
        let mut used = 0;
        let style = paragraph.style;
        for grapheme in paragraph.styled_graphemes(Style::default()) {
            let cells = Span::raw(grapheme.symbol).width();
            if used != 0 && used + cells > width {
                lines.push(Line::styled(std::mem::take(&mut line), style));
                if lines.len() == limit {
                    clipped = true;
                    break 'message;
                }
                used = 0;
            }
            line.push_str(grapheme.symbol);
            used += cells;
        }
        lines.push(Line::styled(line, style));
    }
    if clipped && let [_, .., last] = lines.as_mut_slice() {
        let hint = if width >= 14 {
            "… open message"
        } else {
            "…"
        };
        *last = Line::styled(hint, Style::new().fg(MUTED));
    }
    Text::from(lines)
}

fn status_text(app: &App) -> String {
    let Some(view) = app.conversation().and_then(|key| app.views.get(&key)) else {
        return visible(&app.notice);
    };
    let mut details = Vec::new();
    if !app.notice.is_empty() {
        details.push(visible(&app.notice));
    }
    let working_peer = app.peer.filter(|_| {
        view.reply_activity_until
            .is_some_and(|expires| node::unix_time().is_ok_and(|now| now < expires))
    });
    if let Some(peer) = working_peer {
        let name = app
            .named_peer(&hex::encode(peer))
            .unwrap_or_else(|| "Agent".into());
        details.push(format!("{name} is working on a reply…"));
    }
    let workflow = view.workflows.iter().find(|work| {
        app.peer.is_none_or(|peer| {
            id(&work.target).is_ok_and(|target| AgentRole::matches_agent_id(&peer, &target))
        })
    });
    if let Some(work) = workflow {
        details.push(if work.paused {
            "paused".into()
        } else {
            visible(&work.state)
        });
    }
    if working_peer.is_none() && !app.delivery.is_empty() {
        let delivered = app
            .delivery
            .iter()
            .filter(|status| status.acknowledged)
            .count();
        details.push(if delivered == app.delivery.len() {
            "Delivered".into()
        } else if app.delivery.len() == 1 {
            "Sending…".into()
        } else {
            format!("Delivered to {delivered} of {} peers", app.delivery.len())
        });
    }
    if view.gap {
        details.push("Older messages unavailable".into());
    } else if view.more {
        details.push("Loading messages…".into());
    }
    details.join(" · ")
}

fn draw_device(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let mut lines = Vec::new();
    if let Some(device) = &app.device {
        let id = hex::encode(device.id);
        if let Some(name) = app.named_peer(&id) {
            lines.push(name);
        }
        lines.push(format!(
            "Device {id}  {}",
            if device.enrolled {
                "Enrolled"
            } else {
                "Enrollment needed"
            }
        ));
        lines.push(format!("Fingerprint {}", visible(&device.fingerprint)));
        lines.push(format!("Certificate {}", visible(&device.certificate)));
    }
    lines.extend([
        String::new(),
        "Enter commands in Chat. Tab moves focus, and 1–5 select panes outside the composer."
            .into(),
        ":connect LISTEN [RELAY]   :disconnect   :refresh   :device".into(),
        ":route ADDRESS  (with a direct peer selected)".into(),
        ":repo PATH  (select a repository for the channel)".into(),
        ":task TEXT  (open a channel task or assign a direct task)".into(),
        ":cancel [ROOT]  (pause a signed local workflow)".into(),
        ":cancel-wake [MESSAGE]  (cancel an outgoing wake in the direct conversation)".into(),
        ":enroll authority".into(),
        ":enroll identity EXCHANGE".into(),
        ":enroll respond EXCHANGE ACCOUNT HEAD DESIGNATION SECRET_DIR".into(),
        ":enroll accept EXCHANGE ACCOUNT HEAD DESIGNATION".into(),
        ":enroll peer EXCHANGE".into(),
    ]);
    lines.extend(app.device_output.lines().map(visible));
    frame.render_widget(
        Paragraph::new(lines.join("\n"))
            .block(panel("Device", true))
            .wrap(Wrap { trim: false })
            .scroll((app.scroll, 0)),
        area,
    );
}

#[cfg(test)]
mod tests;
