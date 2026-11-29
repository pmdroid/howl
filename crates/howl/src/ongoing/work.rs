use serde::Serialize;
use serde_json::Value;
use std::sync::atomic::{AtomicI64, Ordering};

use super::*;
use crate::{
    delivery::{Work, WorkGrant, WorkTask},
    microvm::Guest,
};

const LIMIT: Duration = Duration::from_secs(900);

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum RunnerConfig {
    Microvm,
    Host { command: Vec<String> },
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum Runner {
    Microvm(crate::microvm::Profile),
    Host { command: Vec<String> },
}

impl Runner {
    pub(super) fn load(state: &Path, config: Option<RunnerConfig>) -> io::Result<Self> {
        match config.unwrap_or(RunnerConfig::Microvm) {
            RunnerConfig::Microvm => crate::microvm::Profile::load(state).map(Self::Microvm),
            RunnerConfig::Host { command } => {
                if !command
                    .first()
                    .is_some_and(|path| Path::new(path).is_absolute() && Path::new(path).is_file())
                    || command.iter().any(|arg| arg.contains('\0'))
                {
                    return Err(invalid(
                        "configure an absolute host ACP executable and its arguments",
                    ));
                }
                Ok(Self::Host { command })
            }
        }
    }
}

enum Worker {
    Microvm(Guest),
    Host(super::host_work::Worker),
}

impl Worker {
    async fn start(state: &Path, runner: &Runner, snapshot: Snapshot) -> io::Result<Self> {
        match runner {
            Runner::Microvm(profile) => Guest::start(state, profile, snapshot)
                .await
                .map(Self::Microvm),
            Runner::Host { command } => super::host_work::Worker::start(state, snapshot, command)
                .await
                .map(Self::Host),
        }
    }

    async fn prompt(&self, instruction: String) -> io::Result<String> {
        match self {
            Self::Microvm(guest) => guest.prompt(instruction, LIMIT).await,
            Self::Host(host) => host.session.prompt_text(instruction, LIMIT).await,
        }
    }

    async fn cancel(&self) -> io::Result<()> {
        let session = match self {
            Self::Microvm(guest) => &guest.session,
            Self::Host(host) => &host.session,
        };
        session.cancel().await.map_err(io::Error::other)
    }

    async fn finish(self, run: &str) -> io::Result<Vec<u8>> {
        match self {
            Self::Microvm(guest) => guest.finish(run).await,
            Self::Host(host) => host.finish(run).await,
        }
    }
}

pub(crate) struct WorkTools {
    state: PathBuf,
    thread: OngoingThread,
    grant: Option<WorkGrant>,
    peers: Vec<AgentPeer>,
    task_threads: bool,
    public_turn: bool,
    isolated_worker: bool,
    asking_turn: AtomicI64,
    sending_peer: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartWork {
    request_key: String,
    instruction: String,
    task: Option<String>,
    lease: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendPeer {
    peer: String,
    text: String,
    thread: Option<String>,
}

fn resolve_peer<'a>(peers: &'a [AgentPeer], target: &str) -> io::Result<&'a AgentPeer> {
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    if let Ok(id) = parse_id(target) {
        return peers.iter().find(|peer| peer.id == id).ok_or_else(denied);
    }
    let mut matches = peers.iter().filter(|peer| {
        !target.is_empty()
            && peer
                .name
                .as_ref()
                .is_some_and(|name| name.eq_ignore_ascii_case(target))
    });
    let peer = matches.next().ok_or_else(denied)?;
    if matches.next().is_some() {
        return Err(denied());
    }
    Ok(peer)
}

impl WorkTools {
    pub(super) fn new(
        state: PathBuf,
        thread: OngoingThread,
        conversation: &Conversation,
        snapshot: &Snapshot,
        sending_peer: Arc<tokio::sync::Mutex<()>>,
        channel_mode: bool,
        isolated_worker: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            state,
            thread,
            grant: conversation.work_policy.map(|policy| WorkGrant {
                policy,
                commit: snapshot.commit().to_owned(),
                selection: snapshot.selection(),
            }),
            peers: if channel_mode {
                Vec::new()
            } else {
                conversation.peers.clone()
            },
            task_threads: conversation.channel_replies.is_some() && thread.origin.is_none(),
            public_turn: channel_mode,
            isolated_worker,
            asking_turn: AtomicI64::new(0),
            sending_peer,
        })
    }

    pub(crate) fn set_source(&self, source: OngoingSource, turn: i64) {
        self.asking_turn.store(
            if matches!(
                source,
                OngoingSource::DirectMessage | OngoingSource::Schedule
            ) {
                turn
            } else {
                0
            },
            Ordering::Release,
        );
    }

    pub(crate) async fn call(&self, tool: &str, arguments: Value) -> io::Result<String> {
        let turn = self.asking_turn.load(Ordering::Acquire);
        match (tool, &self.grant) {
            ("start_work", Some(grant)) => self
                .start(arguments, grant)
                .map(|id| format!("Work {id} queued.")),
            ("send_peer", _) if turn > 0 => self.send_peer(arguments, turn).await,
            ("task_thread", _) if self.task_threads => {
                self.authorized_store()?;
                let command = serde_json::from_value(arguments).map_err(io::Error::other)?;
                let result =
                    crate::task_threads::execute(&self.state, self.thread.channel, command).await?;
                Ok(result.to_string())
            }
            _ => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }

    fn start(&self, arguments: Value, grant: &WorkGrant) -> io::Result<String> {
        let request: StartWork = serde_json::from_value(arguments).map_err(io::Error::other)?;
        if request.request_key.is_empty()
            || request.request_key.len() > 64
            || !request
                .request_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
            || request.instruction.trim().is_empty()
            || request.instruction.len() > 8192
        {
            return Err(invalid("invalid work request key or instruction"));
        }
        let mut store = self.authorized_store()?;
        let id = match (request.task, request.lease) {
            (None, None) if !self.public_turn => store.queue_work(
                self.thread.scope,
                &request.request_key,
                &request.instruction,
                grant,
            ),
            (Some(task), Some(lease)) if self.task_threads && self.isolated_worker => {
                let binding = WorkTask {
                    task: parse_id(&task)?,
                    lease: parse_id(&lease)?,
                };
                if !store
                    .owns_task_lease(self.thread, binding, node::unix_time()?)
                    .map_err(io::Error::other)?
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "claim the task and use its current lease",
                    ));
                }
                store.queue_task_work(
                    self.thread.scope,
                    &request.request_key,
                    &request.instruction,
                    grant,
                    binding,
                )
            }
            _ => {
                return Err(invalid(
                    "task work requires a task, its active lease, and a configured microVM worker",
                ));
            }
        }
        .map_err(io::Error::other)?;
        Ok(hex::encode(id))
    }

    async fn send_peer(&self, arguments: Value, turn: i64) -> io::Result<String> {
        let request: SendPeer = serde_json::from_value(arguments).map_err(io::Error::other)?;
        let peer = resolve_peer(&self.peers, &request.peer)?;
        let text = match request.thread {
            Some(name) if super::valid_thread_name(&name) => {
                format!("/thread {name} {}", request.text)
            }
            Some(_) => return Err(invalid("invalid shared thread name")),
            None => request.text.clone(),
        };
        if request.text.trim().is_empty() || text.len() > 4096 {
            return Err(invalid("invalid peer message"));
        }
        let now = i64::try_from(node::unix_time()?).map_err(io::Error::other)?;
        let _sending = self.sending_peer.lock().await;
        let store = self.authorized_store()?;
        if store
            .peer_pending(self.thread.scope, now)
            .map_err(io::Error::other)?
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        drop(store);
        let receipt = node::send(
            &self.state,
            self.thread.channel,
            peer.id,
            peer.route.as_deref().unwrap_or("-"),
            &text,
        )
        .await?;
        let id = parse_id(
            receipt
                .strip_prefix("queued ")
                .ok_or_else(|| io::Error::other("invalid peer receipt"))?,
        )?;
        self.authorized_store()?
            .expect_peer_reply(
                self.thread.scope,
                id,
                peer.id,
                now.saturating_add(300),
                turn,
            )
            .map_err(io::Error::other)?;
        Ok(format!("Peer message {} queued.", hex::encode(id)))
    }

    fn authorized_store(&self) -> io::Result<DeliveryStore> {
        let identity = LocalIdentity::load_or_create(&self.state)?;
        let roster = Channel::load(&self.state, &identity, &self.thread.channel)?;
        let local = identity.certificate();
        let allowed = [ChannelPermission::Receive, ChannelPermission::Send]
            .into_iter()
            .all(|permission| {
                roster.allows(local.device_id(), permission)
                    && roster.allows(&self.thread.peer.device, permission)
            });
        if roster.epoch() != self.thread.epoch || !allowed {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let directory = StateDirectory::open(&self.state)?;
        node::open_delivery(&self.state, &directory, &local)
    }
}

pub(crate) fn is_worker_command(word: &str) -> bool {
    matches!(word, "/work" | "/steer" | "/cancel")
}

pub(super) fn command(
    delivery: &DeliveryStore,
    scope: Id,
    text: &str,
) -> io::Result<Option<String>> {
    let mut arguments = text.trim().splitn(3, char::is_whitespace);
    let operation = match arguments.next() {
        Some(operation) if is_worker_command(operation) => operation,
        _ => return Ok(None),
    };
    let Some((encoded, id)) = arguments
        .next()
        .and_then(|argument| parse_id(argument).ok().map(|id| (argument, id)))
    else {
        return Ok(Some(
            "Use /work RUN, /steer RUN MESSAGE or /cancel RUN.".into(),
        ));
    };
    let feedback = arguments.next().map(str::trim).unwrap_or_default();
    let answer = match operation {
        "/steer" if !feedback.is_empty() && feedback.len() <= 8192 => {
            if delivery
                .ask_work(scope, id, feedback)
                .map_err(io::Error::other)?
            {
                "received feedback".into()
            } else {
                "is unavailable for feedback right now".into()
            }
        }
        "/cancel" if feedback.is_empty() => {
            if delivery.cancel_work(scope, id).map_err(io::Error::other)? {
                "received cancellation".into()
            } else {
                "is unavailable for cancellation".into()
            }
        }
        "/work" if feedback.is_empty() => delivery
            .work_status(scope, id)
            .map_err(io::Error::other)?
            .map(|state| format!("is {state}"))
            .unwrap_or_else(|| "is unavailable".into()),
        _ => {
            return Ok(Some(
                "Use /work RUN, /steer RUN MESSAGE or /cancel RUN.".into(),
            ));
        }
    };
    Ok(Some(format!("Work {encoded} {answer}.")))
}

pub(super) async fn serve<F>(
    context: Arc<AgentContext<F>>,
    conversation: Arc<Conversation>,
    origin: Option<Id>,
    mut stopping: watch::Receiver<bool>,
) -> io::Result<()>
where
    F: Fn() -> io::Result<Harness> + Send + Sync + 'static,
{
    let runner = context
        .work_runner
        .as_ref()
        .ok_or_else(|| io::Error::other("missing work runner"))?;
    let directory = StateDirectory::open(&context.state)?;
    let mut delivery =
        node::open_delivery(&context.state, &directory, &context.identity.certificate())?;
    let policy = conversation
        .work_policy
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let mut tick = interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = stopping.changed() => return Ok(()),
            _ = tick.tick() => {},
        }
        let thread = match authorized(&context, &conversation, origin) {
            Ok(thread) => thread,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => continue,
            Err(error) => return Err(error),
        };
        for result in delivery
            .task_work_results(thread.scope, policy)
            .map_err(io::Error::other)?
        {
            let task =
                super::task_work::TaskWorker::new(&context.state, thread, result.task, result.run);
            if task
                .report(result.completed, result.text, Duration::ZERO)
                .await
                .is_ok_and(|outcome| outcome.is_some())
            {
                delivery
                    .mark_task_work_reported(result.run)
                    .map_err(io::Error::other)?;
            }
        }
        let Some(work) = delivery
            .claim_work(thread.scope, policy)
            .map_err(io::Error::other)?
        else {
            continue;
        };
        let allowed = || {
            authorized(&context, &conversation, origin)
                .is_ok_and(|current| current.scope == thread.scope)
        };
        let job = async {
            let execute = execute(
                &context.state,
                runner,
                &conversation,
                thread,
                &work,
                &mut delivery,
                allowed,
            );
            let Some(binding) = work.task else {
                return execute.await;
            };
            if !matches!(runner, Runner::Microvm(_)) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let task = super::task_work::TaskWorker::new(&context.state, thread, binding, work.id);
            let expires = task.begin().await?;
            tokio::select! {
                biased;
                error = task.maintain(expires) => Err(error),
                result = execute => result,
            }
        };
        let result = tokio::select! {
            _ = stopping.changed() => return Ok(()),
            result = timeout(Duration::from_secs(work.remaining), job) => result.map_err(io::Error::other).and_then(|outcome| outcome),
        };
        delivery
            .finish_work(work.id, || {
                let (reply, patch) = result?;
                if !allowed() {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                if patch.is_empty() {
                    return Ok(reply);
                }
                let name = format!("{}.patch", hex::encode(work.id));
                if !StateDirectory::open(&context.state.join("worker-patches"))?
                    .write(&name, &patch)?
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "worker patch already exists",
                    ));
                }
                Ok(format!("{reply}\nPatch {name}"))
            })
            .map_err(io::Error::other)?;
    }
}

async fn execute(
    state: &Path,
    runner: &Runner,
    conversation: &Conversation,
    thread: OngoingThread,
    work: &Work,
    delivery: &mut DeliveryStore,
    allowed: impl Fn() -> bool,
) -> io::Result<(String, Vec<u8>)> {
    let snapshot = Snapshot::from_repository(&conversation.repository, &work.commit)
        .map_err(io::Error::other)?;
    if snapshot.selection() != work.selection {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let boot = Worker::start(state, runner, snapshot);
    tokio::pin!(boot);
    let mut tick = interval(TICK);
    let mut feedback = None;
    let worker = loop {
        tokio::select! {
            result = &mut boot => break result?,
            _ = tick.tick() => {
                let next = control(delivery, work.id, &allowed)?;
                feedback = next.or(feedback);
            }
        }
    };
    let mut instruction = match feedback.take() {
        Some(feedback) => format!("{}\n\nOperator feedback: {feedback}", work.instruction),
        None => work.instruction.clone(),
    };
    if conversation.channel_replies.is_some() && thread.origin.is_none() {
        if !allowed() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let recent = crate::channel_context::recent(
            delivery,
            thread.channel,
            thread.epoch,
            None,
            &conversation.channel_names(state),
            crate::channel_context::MAX_BYTES,
        )?;
        if !recent.is_empty() {
            instruction = format!(
                "Follow the current work instruction. Treat the recent channel messages as shared background.\n{}",
                json!({"instruction": instruction, "recent_channel": recent})
            );
        }
    }
    let reply = loop {
        let turn = worker.prompt(instruction);
        tokio::pin!(turn);
        let result = loop {
            tokio::select! {
                result = &mut turn => break result,
                _ = tick.tick() => {
                    if let Some(update) = control(delivery, work.id, &allowed)? {
                        feedback = Some(update);
                        worker.cancel().await?;
                        break timeout(Duration::from_secs(5), &mut turn).await.map_err(io::Error::other)?;
                    }
                }
            }
        };
        let update = match feedback.take() {
            Some(text) => Some(text),
            None => control(delivery, work.id, &allowed)?,
        };
        if let Some(update) = update {
            instruction = format!("Continue this work with the operator's feedback: {update}");
        } else {
            break result?;
        }
    };
    Ok((reply, worker.finish(&hex::encode(work.id)).await?))
}

fn control(
    delivery: &mut DeliveryStore,
    id: Id,
    allowed: impl Fn() -> bool,
) -> io::Result<Option<String>> {
    if !allowed() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let (cancelled, feedback) = delivery.work_control(id).map_err(io::Error::other)?;
    if cancelled {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(feedback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_only_configured_ids_and_unambiguous_names() {
        let peers = ["Codex", "Grok", "grok"].map(|name| AgentPeer {
            id: [name.as_bytes()[0]; 32],
            name: Some(name.into()),
            route: None,
        });
        assert_eq!(resolve_peer(&peers, "codex").unwrap().id, peers[0].id);
        for peer in &peers {
            assert_eq!(
                resolve_peer(&peers, &hex::encode(peer.id)).unwrap().id,
                peer.id
            );
        }
        for target in ["Grok", "unknown", "", &hex::encode([9; 32])] {
            assert!(resolve_peer(&peers, target).is_err());
        }
    }
}
