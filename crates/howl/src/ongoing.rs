mod context;
mod github;
mod pickup;
mod tokens;
mod tools;

pub(crate) use tools::WorkTools;

use std::{
    collections::{BTreeMap, HashSet},
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Deserializer, de};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{Instant, interval, timeout},
};

use crate::{
    channel::{Channel, member},
    delivery::{
        ChannelReplies, DeliveryStore, Id, OngoingInput, OngoingSchedule, OngoingSource,
        OngoingThread, SharedThread,
    },
    enrollment::ChannelPermission,
    identity::{LocalIdentity, PeerTrust, StateDirectory},
    managed_acp::{Harness, ManagedSession},
    node,
    observer::{ObserverProvider, Snapshot},
    peer_names,
};

const TICK: Duration = Duration::from_secs(1);
const TURN_LIMIT: Duration = Duration::from_secs(120);
const REPLY_ACTIVITY_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    model: Option<String>,
    context: Option<context::Policy>,
    #[serde(rename = "work_runner")]
    _retired_runner: Option<de::IgnoredAny>,
    conversations: Vec<Conversation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Conversation {
    #[serde(deserialize_with = "decode_id")]
    channel: Id,
    #[serde(deserialize_with = "decode_id")]
    peer: Id,
    integration: Option<String>,
    shared_thread: Option<String>,
    channel_replies: Option<ChannelReplies>,
    route: Option<String>,
    repository: PathBuf,
    revision: String,
    #[serde(rename = "work")]
    _retired_work: Option<de::IgnoredAny>,
    #[serde(rename = "work_control_from")]
    _retired_work_controls: Option<de::IgnoredAny>,
    #[serde(default)]
    peers: Vec<AgentPeer>,
    #[serde(default)]
    schedules: Vec<Schedule>,
    #[serde(default, deserialize_with = "decode_ids")]
    task_pickup_from: Vec<Id>,
    #[serde(default)]
    task_pickup_labels: Vec<String>,
    #[serde(skip)]
    member_channel: Option<Id>,
}

#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct AgentPeer {
    #[serde(deserialize_with = "decode_id")]
    id: Id,
    route: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schedule {
    github_pull_requests: Option<String>,
    name: String,
    seconds: i64,
    instruction: String,
}

fn valid_thread_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

impl Conversation {
    fn validate(&mut self) -> io::Result<Option<Id>> {
        let origin = self.integration.as_deref().map(parse_id).transpose()?;
        if self
            .shared_thread
            .as_deref()
            .is_some_and(|name| !valid_thread_name(name))
        {
            return Err(invalid("invalid shared thread name"));
        }
        if let Some(rules) = &mut self.channel_replies {
            if origin.is_some() || !valid_thread_name(&rules.mention) {
                return Err(invalid(
                    "channel replies require a human conversation and a valid mention name",
                ));
            }
            rules.mention.make_ascii_lowercase();
        }
        if !self.task_pickup_from.is_empty()
            && (self.channel_replies.is_none()
                || self.task_pickup_from.len() > 8
                || self.task_pickup_from.iter().collect::<HashSet<_>>().len()
                    != self.task_pickup_from.len())
        {
            return Err(invalid(
                "automatic pickup requires channel replies and up to eight distinct task authors",
            ));
        }
        self.task_pickup_labels = crate::task_threads::task_labels(&self.task_pickup_labels)?;
        if !self.task_pickup_labels.is_empty() && self.task_pickup_from.is_empty() {
            return Err(invalid(
                "task pickup labels require configured task authors",
            ));
        }
        node::parse_route(self.route().as_bytes())?;
        let mut peers = HashSet::new();
        if self.peers.len() > 8
            || self.peers.iter().any(|peer| {
                peer.id == self.peer
                    || !peers.insert(peer.id)
                    || peer.name.as_ref().is_some_and(|name| name.len() > 64)
            })
        {
            return Err(invalid("invalid conversation peers"));
        }
        for peer in &self.peers {
            node::parse_route(peer.route.as_deref().unwrap_or("-").as_bytes())?;
        }
        let mut names = HashSet::new();
        if !self.repository.is_absolute()
            || self.revision.trim().is_empty()
            || self.schedules.len() > 8
            || self.schedules.iter().any(|schedule| {
                schedule
                    .github_pull_requests
                    .as_deref()
                    .is_some_and(|name| !github::valid_repository(name))
                    || schedule.name.is_empty()
                    || !names.insert(&schedule.name)
                    || !(60..=31_536_000).contains(&schedule.seconds)
                    || schedule.instruction.trim().is_empty()
                    || schedule.instruction.len() > 4096
            })
        {
            return Err(invalid("invalid agent conversation or schedule"));
        }
        self.repository = self.repository.canonicalize()?;
        self.revision = self.revision.trim().to_owned();
        Ok(origin)
    }

    fn route(&self) -> &str {
        self.route.as_deref().unwrap_or("-")
    }

    fn channel_names(&self, state: &Path) -> BTreeMap<String, String> {
        let mut names = peer_names::load(state);
        for peer in &self.peers {
            if let Some(name) = &peer.name {
                names
                    .entry(hex::encode(peer.id))
                    .or_insert_with(|| name.clone());
            }
        }
        names
    }

    fn schedules(&self) -> Vec<OngoingSchedule> {
        self.schedules
            .iter()
            .map(|schedule| {
                let mut hash = Sha256::new()
                    .chain_update(schedule.seconds.to_be_bytes())
                    .chain_update(schedule.name.as_bytes())
                    .chain_update([0])
                    .chain_update(schedule.instruction.as_bytes());
                if let Some(repo) = &schedule.github_pull_requests {
                    hash = Sha256::new()
                        .chain_update(b"howl/github-pr-schedule/v1")
                        .chain_update(hash.finalize())
                        .chain_update(repo.as_bytes());
                }
                OngoingSchedule {
                    id: hash.finalize().into(),
                    seconds: schedule.seconds,
                    text: schedule.instruction.clone(),
                    github_pull_requests: schedule.github_pull_requests.clone(),
                }
            })
            .collect()
    }
}

struct AgentContext<F> {
    context_policy: Option<context::Policy>,
    state: PathBuf,
    observer: ObserverProvider,
    identity: LocalIdentity,
    profile: Id,
    sending_peer: Arc<tokio::sync::Mutex<()>>,
    task_worker: Option<pickup::Worker>,
    harness: F,
}

pub async fn serve<F>(state: &Path, observer: ObserverProvider, harness: F) -> io::Result<()>
where
    F: Fn() -> io::Result<Harness> + Send + Sync + 'static,
{
    let directory = StateDirectory::open(state)?;
    let _lock = directory.lock("ongoing-agent.lock")?;
    let bytes = directory.read_bounded("conversations.json", 65_536)?;
    let mut config: Configuration = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if config.conversations.is_empty() || config.conversations.len() > 8 {
        return Err(invalid("configure one to eight conversations"));
    }
    let mut keys = HashSet::new();
    let mut conversations = Vec::new();
    for mut conversation in config.conversations.drain(..) {
        let origin = conversation.validate()?;
        if !keys.insert((conversation.channel, conversation.peer, origin)) {
            return Err(invalid("duplicate agent conversation"));
        }
        conversations.push((conversation, origin));
    }
    if let Some(policy) = &config.context {
        policy.budget()?;
    }
    let initial_harness = harness()?;
    let profile = initial_harness.fingerprint();
    let task_worker = conversations
        .iter()
        .any(|(conversation, _)| !conversation.task_pickup_from.is_empty())
        .then(|| pickup::Worker::new(initial_harness.local_driver(), config.model.clone()))
        .transpose()?;
    let model = config.model;
    let harness = move || {
        let agent = harness()?;
        match &model {
            Some(model) => agent.with_model(model),
            None => Ok(agent),
        }
    };
    harness()?;
    let identity = LocalIdentity::load_or_create(state)?;
    ManagedSession::reap_observers(&state.join("ongoing-acp"), &observer)
        .map_err(io::Error::other)?;
    let context = Arc::new(AgentContext {
        context_policy: config.context,
        state: state.to_owned(),
        observer,
        identity,
        profile,
        sending_peer: Default::default(),
        task_worker,
        harness,
    });
    let (stop, stopping) = watch::channel(false);
    let mut threads = JoinSet::new();
    let mut public_channels = BTreeMap::new();
    let shared_groups: Vec<_> = conversations
        .iter()
        .map(|(conversation, _)| {
            let name = conversation.shared_thread.as_ref()?;
            let mut members: Vec<_> = conversations
                .iter()
                .filter(|(other, _)| {
                    other.channel == conversation.channel
                        && other.shared_thread == conversation.shared_thread
                        && other.repository == conversation.repository
                        && other.revision == conversation.revision
                })
                .map(|(other, origin)| (other.peer, *origin))
                .collect();
            members.sort();
            let bytes = serde_json::to_vec(&(
                name,
                members,
                &conversation.repository,
                &conversation.revision,
            ))
            .ok()?;
            Some(Id::from(Sha256::digest(bytes)))
        })
        .collect();
    for ((conversation, origin), group) in conversations.into_iter().zip(shared_groups) {
        let conversation = Arc::new(conversation);
        if conversation.channel_replies.is_some() {
            public_channels
                .entry((conversation.channel, conversation.peer))
                .or_insert_with(|| conversation.clone());
            threads.spawn(run_channel(
                context.clone(),
                conversation.clone(),
                stopping.clone(),
            ));
        }
        threads.spawn(run(
            context.clone(),
            conversation,
            origin,
            group,
            false,
            stopping.clone(),
        ));
    }
    let mut discover = interval(Duration::from_secs(4));
    discover.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let outcome = loop {
        tokio::select! {
            signal = tokio::signal::ctrl_c() => break signal,
            thread = threads.join_next() => break thread.ok_or_else(|| io::Error::other("agent runner stopped"))?
                .map_err(io::Error::other)?,
            _ = discover.tick(), if !public_channels.is_empty() => {
                for channel in member::ids(&context.state)? {
                    if public_channels.range((channel, [0; 32])..=(channel, [u8::MAX; 32])).next().is_some() {
                        continue;
                    }
                    let Ok(roster) = Channel::load(&context.state, &context.identity, &channel) else {
                        continue;
                    };
                    let Some((source, creator, _)) = member::details(&roster) else { continue };
                    let Some(parent) = public_channels.get(&(source, creator)) else { continue };
                    let conversation = Arc::new(Conversation {
                        channel,
                        peer: *context.identity.certificate().device_id(),
                        integration: None,
                        shared_thread: None,
                        channel_replies: parent.channel_replies.clone(),
                        route: None,
                        repository: parent.repository.clone(),
                        revision: parent.revision.clone(),
                        _retired_work: None,
                        _retired_work_controls: None,
                        peers: parent.peers.iter().filter(|peer| node::can_respond(&roster, &peer.id)).cloned().collect(),
                        schedules: Vec::new(),
                        task_pickup_from: parent.task_pickup_from.clone(),
                        task_pickup_labels: parent.task_pickup_labels.clone(),
                        member_channel: Some(creator),
                    });
                    public_channels.insert((channel, creator), conversation.clone());
                    threads.spawn(run_channel(context.clone(), conversation, stopping.clone()));
                }
            }
        }
    };
    stop.send_replace(true);
    let _ = timeout(Duration::from_secs(8), async {
        while threads.join_next().await.is_some() {}
    })
    .await;
    outcome
}

async fn run_channel<F>(
    context: Arc<AgentContext<F>>,
    conversation: Arc<Conversation>,
    stopping: watch::Receiver<bool>,
) -> io::Result<()>
where
    F: Fn() -> io::Result<Harness> + Send + Sync + 'static,
{
    let chat = run(
        context.clone(),
        conversation.clone(),
        None,
        None,
        true,
        stopping.clone(),
    );
    if let Some(worker) = &context.task_worker
        && !conversation.task_pickup_from.is_empty()
    {
        tokio::try_join!(chat, worker.run(&context, &conversation, stopping))?;
    } else {
        chat.await?;
    }
    Ok(())
}

async fn run<F>(
    context: Arc<AgentContext<F>>,
    conversation: Arc<Conversation>,
    origin: Option<Id>,
    group: Option<Id>,
    channel_mode: bool,
    mut stopping: watch::Receiver<bool>,
) -> io::Result<()>
where
    F: Fn() -> io::Result<Harness> + Send + Sync + 'static,
{
    let channel_rules = if channel_mode {
        conversation.channel_replies.as_ref()
    } else {
        None
    };
    let directory = StateDirectory::open(&context.state)?;
    let mut delivery =
        node::open_delivery(&context.state, &directory, &context.identity.certificate())?;
    let mut turns: JoinSet<FinishedTurn> = JoinSet::new();
    let (cancel_turns, _) = watch::channel(());
    let mut active = None;
    let mut session = None;
    let schedules = conversation.schedules();
    let mut tick = interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = stopping.changed() => break,
            Some(done) = turns.join_next() => {
                let done = done.map_err(io::Error::other)?;
                delivery.finish_ongoing(done.id, &done.text, done.success).map_err(io::Error::other)?;
                if done.session.is_some() {
                    session = done.session;
                }
            }
            _ = tick.tick() => {},
        }
        let thread = match authorized(&context, &conversation, origin) {
            Ok(thread) => scoped_thread(thread, channel_mode),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                close(&mut session).await;
                stop_turns(&cancel_turns, &mut turns).await?;
                active = None;
                continue;
            }
            Err(error) => return Err(error),
        };
        if active != Some(thread.scope) {
            close(&mut session).await;
            stop_turns(&cancel_turns, &mut turns).await?;
            delivery
                .prepare_thread(thread, conversation.member_channel.is_some())
                .map_err(io::Error::other)?;
            active = Some(thread.scope);
        }
        if let Some(publication) = delivery
            .pending_ongoing(thread.scope)
            .map_err(io::Error::other)?
        {
            node::queue_ongoing_reply(
                &context.state,
                &context.identity,
                &mut delivery,
                thread,
                conversation.route(),
                &publication,
            )?;
        }
        if turns.len() >= 2 {
            continue;
        }
        let shared = group.map(|group| {
            Id::from(
                Sha256::new()
                    .chain_update(b"howl/shared-thread/v1")
                    .chain_update(context.profile)
                    .chain_update(thread.channel)
                    .chain_update(thread.epoch.to_be_bytes())
                    .chain_update(group)
                    .finalize(),
            )
        });
        let now = i64::try_from(node::unix_time()?).map_err(io::Error::other)?;
        let input = if let Some(rules) = channel_rules {
            let (members, reply_channel) = if conversation.member_channel.is_some() {
                let Ok(roster) = Channel::load(&context.state, &context.identity, &thread.channel)
                else {
                    continue;
                };
                let reply_channel =
                    match peer_reply_channel(&context.state, &context.identity, &roster) {
                        Ok(channel) => channel,
                        Err(_) => continue,
                    };
                (
                    Some(
                        roster
                            .members()
                            .iter()
                            .map(|peer| *peer.device_id())
                            .collect::<Vec<_>>(),
                    ),
                    reply_channel,
                )
            } else {
                (None, (thread.channel, thread.epoch))
            };
            delivery.next_channel_turn(thread, rules, members.as_deref(), reply_channel, now)
        } else {
            delivery.next_ongoing(
                thread,
                &schedules,
                conversation
                    .shared_thread
                    .as_deref()
                    .zip(shared)
                    .map(|(name, id)| SharedThread {
                        name,
                        id,
                        channel_mentions: conversation.channel_replies.is_none(),
                    }),
                now,
            )
        };
        let Some(input) = input.map_err(io::Error::other)? else {
            continue;
        };
        if matches!(
            input.source,
            OngoingSource::DirectMessage | OngoingSource::PeerRequest
        ) && input.text.starts_with("/thread ")
            && input.shared.is_none()
        {
            delivery
                .finish_ongoing(
                    input.id,
                    "Use /thread NAME MESSAGE with a configured shared thread.",
                    false,
                )
                .map_err(io::Error::other)?;
            continue;
        }
        let reusable =
            context.context_policy.is_none() && input.shared.is_none() && turns.is_empty();
        let mut current = if reusable { session.take() } else { None };
        let context = context.clone();
        let conversation = conversation.clone();
        let mut stopping = cancel_turns.subscribe();
        turns.spawn(async move {
            let result = turn(
                &context,
                &conversation,
                thread,
                &input,
                &mut current,
                &mut stopping,
            )
            .await;
            if !reusable || result.is_err() {
                close(&mut current).await;
            }
            let (text, success) = match result {
                Ok(text) => (text, true),
                Err(error) => {
                    eprintln!("Howl conversation failed. {error}");
                    let message = if error.kind() == io::ErrorKind::InvalidInput
                        && error.to_string().starts_with("Howl context: ")
                    {
                        error.to_string()
                    } else {
                        "Agent turn ended without a reply. Send another message to continue.".into()
                    };
                    (message, false)
                }
            };
            FinishedTurn {
                id: input.id,
                text,
                success,
                session: current,
            }
        });
    }
    stop_turns(&cancel_turns, &mut turns).await?;
    close(&mut session).await;
    Ok(())
}

struct FinishedTurn {
    id: i64,
    text: String,
    success: bool,
    session: Option<TurnSession>,
}

struct TurnSession {
    session: ManagedSession,
    catalog: Option<Id>,
}

async fn stop_turns(
    cancel: &watch::Sender<()>,
    turns: &mut JoinSet<FinishedTurn>,
) -> io::Result<()> {
    cancel.send_replace(());
    while let Some(done) = turns.join_next().await {
        close(&mut done.map_err(io::Error::other)?.session).await;
    }
    Ok(())
}

fn authorized<F>(
    context: &AgentContext<F>,
    conversation: &Conversation,
    origin: Option<Id>,
) -> io::Result<OngoingThread> {
    let local = context.identity.certificate();
    let roster = Channel::load(&context.state, &context.identity, &conversation.channel)?;
    for permission in [ChannelPermission::Receive, ChannelPermission::Send] {
        if !roster.allows(local.device_id(), permission)
            || !roster.allows(&conversation.peer, permission)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "conversation permission revoked",
            ));
        }
    }
    let peer = if let Some(creator) = conversation.member_channel {
        if !roster.allows(&creator, ChannelPermission::Send) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        local
    } else {
        PeerTrust::open(&context.state)?.pinned(&conversation.peer)?
    };
    let peer = node::device_for(&context.state, &peer)?;
    let epoch = roster.epoch();
    let scope = Sha256::new()
        .chain_update(b"howl/ongoing-thread/v1\0")
        .chain_update(context.profile)
        .chain_update(conversation.channel)
        .chain_update(peer.device)
        .chain_update(peer.account)
        .chain_update(epoch.to_be_bytes())
        .chain_update([u8::from(origin.is_some())])
        .chain_update(origin.unwrap_or_default())
        .chain_update(conversation.repository.as_os_str().as_encoded_bytes())
        .finalize()
        .into();
    Ok(OngoingThread {
        scope,
        channel: conversation.channel,
        peer,
        epoch,
        origin,
    })
}

fn scoped_thread(mut thread: OngoingThread, channel_mode: bool) -> OngoingThread {
    if channel_mode {
        thread.scope = Sha256::new()
            .chain_update(b"howl/channel-conversation/v1\0")
            .chain_update(thread.scope)
            .finalize()
            .into();
    }
    thread
}

fn peer_reply_channel(
    state: &Path,
    identity: &LocalIdentity,
    roster: &Channel,
) -> io::Result<(Id, u64)> {
    let mut resolved = (*roster.id(), roster.epoch());
    let mut parent = member::details(roster).map(|(source, _, _)| source);
    while let Some(source) = parent {
        let channel = Channel::load(state, identity, &source)?;
        resolved = (source, channel.epoch());
        parent = member::details(&channel).map(|(source, _, _)| source);
    }
    Ok(resolved)
}

async fn turn<F>(
    context: &AgentContext<F>,
    conversation: &Conversation,
    thread: OngoingThread,
    input: &OngoingInput,
    session: &mut Option<TurnSession>,
    stopping: &mut watch::Receiver<()>,
) -> io::Result<String>
where
    F: Fn() -> io::Result<Harness>,
{
    let channel_mode = input.source.in_channel();
    let run = async {
        let catalog = crate::agent_catalog::resolve(
            &context.state,
            *context.identity.certificate().device_id(),
            thread.channel,
        )?;
        if session
            .as_ref()
            .is_some_and(|current| current.catalog != catalog.fingerprint)
        {
            close(session).await;
        }
        let text = context::build(context, conversation, thread, input, &catalog.skills).await?;
        if session.is_none() {
            let snapshot =
                Snapshot::from_repository(&conversation.repository, &conversation.revision)
                    .map_err(io::Error::other)?;
            let mut harness = (context.harness)()?
                .with_catalog_servers(catalog.servers)
                .map_err(io::Error::other)?;
            if (thread.origin.is_none() && conversation.channel_replies.is_some())
                || (!channel_mode && !conversation.peers.is_empty())
            {
                let work_thread = scoped_thread(
                    authorized(context, conversation, thread.origin)?,
                    channel_mode,
                );
                if work_thread.scope != thread.scope {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                harness = harness.with_work_tools(WorkTools::new(
                    context.state.clone(),
                    work_thread,
                    conversation,
                    context.sending_peer.clone(),
                    channel_mode,
                ));
            }
            *session = Some(TurnSession {
                session: ManagedSession::start(
                    &context.state.join("ongoing-acp"),
                    &context.observer,
                    snapshot,
                    harness,
                )
                .await
                .map_err(io::Error::other)?,
                catalog: catalog.fingerprint,
            });
        }
        let session = session
            .as_ref()
            .ok_or_else(|| io::Error::other("ACP session unavailable"))?;
        session.session.conversation_source(input.source, input.id);
        session.session.prompt_text(text, TURN_LIMIT).await
    };
    tokio::pin!(run);
    let mut guard = interval(TICK);
    let mut next_activity = Instant::now();
    loop {
        tokio::select! {
            biased;
            _ = stopping.changed() => return Err(io::ErrorKind::Interrupted.into()),
            result = &mut run => return result,
            _ = guard.tick() => {
                if scoped_thread(authorized(context, conversation, thread.origin)?, channel_mode).scope != thread.scope {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                if let Some(message) = input.reply_activity
                    && Instant::now() >= next_activity
                {
                    next_activity = Instant::now() + REPLY_ACTIVITY_INTERVAL;
                    let (recipient, route) = if channel_mode {
                        (input.sender, "-")
                    } else {
                        (thread.peer.device, conversation.route())
                    };
                    let _ = node::queue_reply_activity(&context.state, &context.identity, thread.channel, recipient, route, message);
                }
            }
        }
    }
}

async fn close(session: &mut Option<TurnSession>) {
    if let Some(session) = session.take() {
        close_managed(session.session).await;
    }
}

async fn close_managed(session: ManagedSession) {
    let _ = timeout(Duration::from_secs(2), session.cancel()).await;
    let _ = timeout(Duration::from_secs(5), async {
        let _ = session.close().await;
        let _ = session.wait_for_observer_stop().await;
    })
    .await;
}

fn decode_id<'de, D: Deserializer<'de>>(input: D) -> Result<Id, D::Error> {
    parse_id(&String::deserialize(input)?).map_err(de::Error::custom)
}

fn decode_ids<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<Id>, D::Error> {
    Vec::<String>::deserialize(input)?
        .iter()
        .map(|value| parse_id(value).map_err(de::Error::custom))
        .collect()
}

fn parse_id(value: &str) -> io::Result<Id> {
    let mut id = [0; 32];
    hex::decode_to_slice(value, &mut id).map_err(|_| invalid("invalid conversation ID"))?;
    Ok(id)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
