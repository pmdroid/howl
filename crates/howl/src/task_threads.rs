use std::{io, path::Path, time::Duration};

use howl_envelope::Id;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::{Instant, sleep};

use crate::{
    channel::Channel,
    delivery::{DeliveryStore, Device},
    enrollment::ChannelPermission,
    identity::{LocalIdentity, StateDirectory},
    node,
};

pub(crate) const PREFIX: &str = ":howl-task/v1 ";
const MAX_TEXT: usize = 4096;

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    List,
    ListOpen,
    Read {
        task: String,
    },
    Outcome {
        task: String,
        request: String,
    },
    Create {
        text: String,
        #[serde(default)]
        needs: Vec<String>,
        #[serde(default)]
        pickup: Option<String>,
    },
    Claim {
        task: String,
        seconds: u64,
    },
    Renew {
        task: String,
        lease: String,
        seconds: u64,
    },
    Progress {
        task: String,
        lease: String,
        text: String,
    },
    Complete {
        task: String,
        lease: String,
        text: String,
    },
    Fail {
        task: String,
        lease: String,
        text: String,
    },
    Retry {
        task: String,
    },
}

impl Command {
    fn mutation(&self) -> io::Result<Id> {
        let task = match self {
            Self::Claim { task, seconds } => {
                duration(*seconds)?;
                task
            }
            Self::Renew {
                task,
                lease,
                seconds,
            } => {
                id(lease)?;
                duration(*seconds)?;
                task
            }
            Self::Progress { task, lease, text }
            | Self::Complete { task, lease, text }
            | Self::Fail { task, lease, text } => {
                id(lease)?;
                note(text)?;
                task
            }
            Self::Retry { task } => task,
            _ => return Err(invalid("expected a task mutation")),
        };
        id(task)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Status {
    Ready,
    Claimed {
        holder: String,
        lease: String,
        expires_at: u64,
    },
    Completed {
        holder: String,
    },
    Failed {
        holder: String,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Action {
    Claim,
    Renew,
    Progress,
    Complete,
    Fail,
    Retry,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Event {
    Open {
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        needs: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pickup: Option<String>,
    },
    Request {
        command: Command,
    },
    Applied {
        task: String,
        request: String,
        actor: String,
        action: Action,
        status: Status,
        text: Option<String>,
    },
    Rejected {
        task: String,
        request: String,
        reason: String,
    },
}

impl Event {
    pub(crate) fn decode(text: &str) -> Option<Self> {
        let event: Self = serde_json::from_str(text.strip_prefix(PREFIX)?).ok()?;
        match &event {
            Self::Open {
                text,
                needs,
                pickup,
            } => {
                note(text).ok()?;
                dependencies(needs).ok()?;
                pickup_target(pickup.as_deref()).ok()?;
            }
            Self::Request { command } => {
                command.mutation().ok()?;
            }
            Self::Applied {
                task,
                request,
                actor,
                text,
                ..
            } => {
                id(task).ok()?;
                id(request).ok()?;
                id(actor).ok()?;
                if let Some(text) = text {
                    note(text).ok()?;
                }
            }
            Self::Rejected {
                task,
                request,
                reason,
            } => {
                id(task).ok()?;
                id(request).ok()?;
                note(reason).ok()?;
            }
        }
        Some(event)
    }

    pub(crate) fn index(&self, message: Id) -> (Id, u8, Option<Id>) {
        match self {
            Self::Open { .. } => (message, 0, None),
            Self::Request { command } => (command.mutation().expect("validated request"), 1, None),
            Self::Applied { task, request, .. } => (id(task).unwrap(), 2, id(request).ok()),
            Self::Rejected { task, request, .. } => (id(task).unwrap(), 3, id(request).ok()),
        }
    }

    fn encode(&self) -> io::Result<String> {
        Ok(format!("{PREFIX}{}", serde_json::to_string(self)?))
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn id(text: &str) -> io::Result<Id> {
    let mut id = [0; 32];
    hex::decode_to_slice(text, &mut id)
        .map_err(|_| invalid("expected a full task, request, or lease ID"))?;
    Ok(id)
}

fn note(text: &str) -> io::Result<()> {
    if text.trim().is_empty() || text.len() > MAX_TEXT {
        return Err(invalid("task text must contain 1 to 4096 bytes"));
    }
    Ok(())
}

pub(crate) fn dependencies(needs: &[String]) -> io::Result<Vec<Id>> {
    if needs.len() > 8 {
        return Err(invalid("a task can have at most eight prerequisites"));
    }
    let mut ids = Vec::new();
    for need in needs {
        let need = id(need)?;
        if ids.contains(&need) {
            return Err(invalid("task prerequisites must be distinct"));
        }
        ids.push(need);
    }
    Ok(ids)
}

fn pickup_target(pickup: Option<&str>) -> io::Result<Option<Id>> {
    pickup.filter(|target| *target != "any").map(id).transpose()
}

fn duration(seconds: u64) -> io::Result<()> {
    if !(5..=3600).contains(&seconds) {
        return Err(invalid("lease must be between 5 and 3600 seconds"));
    }
    Ok(())
}

fn permission(roster: &Channel, device: &Id, write: bool) -> bool {
    roster.allows(device, ChannelPermission::Receive)
        && (!write || roster.allows(device, ChannelPermission::Send))
}

pub async fn execute(state: &Path, channel: Id, command: Command) -> io::Result<Value> {
    let identity = LocalIdentity::load_or_create(state)?;
    let local = identity.certificate();
    let roster = Channel::load(state, &identity, &channel)?;
    let write = !matches!(
        command,
        Command::Read { .. } | Command::List | Command::ListOpen | Command::Outcome { .. }
    );
    if !permission(&roster, local.device_id(), write) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let epoch = roster.epoch();
    let store = node::open_delivery(state, &StateDirectory::open(state)?, &local)?;
    let sender = hex::encode(local.device_id());
    match command {
        Command::List | Command::ListOpen => Ok(json!({
            "you": sender,
            "tasks": store.list_tasks(channel, epoch, node::unix_time()?, matches!(command, Command::ListOpen)).map_err(io::Error::other)?,
        })),
        Command::Read { task } => {
            let root = store
                .task_root(channel, epoch, id(&task)?)
                .map_err(io::Error::other)?;
            let thread = store
                .task_thread(&root, node::unix_time()?)
                .map_err(io::Error::other)?;
            Ok(json!({"you": sender, "thread": thread}))
        }
        Command::Outcome { task, request } => {
            let root = store
                .task_root(channel, epoch, id(&task)?)
                .map_err(io::Error::other)?;
            let answer = store
                .task_answer(&root, id(&request)?)
                .map_err(io::Error::other)?;
            Ok(match answer {
                Some(event) => json!({"task": task, "you": sender, "outcome": event}),
                None => json!({"task": task, "request": request, "status": "pending"}),
            })
        }
        Command::Create {
            text,
            needs,
            pickup,
        } => {
            note(&text)?;
            let needs = dependencies(&needs)?;
            for prerequisite in &needs {
                store
                    .task_root(channel, epoch, *prerequisite)
                    .map_err(io::Error::other)?;
            }
            let target = pickup_target(pickup.as_deref())?;
            if target.is_some_and(|target| !node::can_respond(&roster, &target)) {
                return Err(invalid(
                    "the assigned agent must be a channel member with send and receive access",
                ));
            }
            let pickup = target.map(hex::encode).or(pickup);
            drop(store);
            let event = Event::Open {
                text,
                needs: needs.into_iter().map(hex::encode).collect(),
                pickup,
            };
            let receipt = node::send_channel(state, channel, &event.encode()?).await?;
            Ok(json!({"task": receipt_id(&receipt)?, "owner": sender}))
        }
        command => {
            let task = command.mutation()?;
            let root = store
                .task_root(channel, epoch, task)
                .map_err(io::Error::other)?;
            drop(store);
            let receipt =
                node::send_channel(state, channel, &Event::Request { command }.encode()?).await?;
            let request = id(receipt_id(&receipt)?)?;
            let deadline = Instant::now() + Duration::from_secs(4);
            loop {
                let roster = Channel::load(state, &identity, &channel)?;
                if roster.epoch() != epoch || !permission(&roster, local.device_id(), true) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                let store = node::open_delivery(state, &StateDirectory::open(state)?, &local)?;
                if let Some(event) = store
                    .task_answer(&root, request)
                    .map_err(io::Error::other)?
                {
                    return Ok(json!({"task": hex::encode(task), "you": sender, "outcome": event}));
                }
                drop(store);
                if Instant::now() >= deadline {
                    return Ok(
                        json!({"task": hex::encode(task), "request": hex::encode(request), "status": "pending"}),
                    );
                }
                sleep(Duration::from_millis(150)).await;
            }
        }
    }
}

fn receipt_id(receipt: &str) -> io::Result<&str> {
    receipt
        .strip_prefix("queued ")
        .ok_or_else(|| io::Error::other("invalid task receipt"))
}

pub(crate) fn apply(
    state: &Path,
    identity: &LocalIdentity,
    store: &mut DeliveryStore,
    cursor: &mut i64,
) -> io::Result<()> {
    let pending = store.pending_tasks(*cursor).map_err(io::Error::other)?;
    if pending.is_empty() {
        *cursor = 0;
    }
    for request in pending {
        *cursor = request.cursor;
        let roster = match Channel::load(state, identity, &request.channel) {
            Ok(roster) => roster,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        if roster.epoch() != request.epoch {
            store
                .set_epoch(request.channel, roster.epoch())
                .map_err(io::Error::other)?;
            continue;
        }
        if !permission(&roster, identity.certificate().device_id(), true) {
            continue;
        }
        let Some(Event::Request { command }) = Event::decode(&request.body) else {
            continue;
        };
        let task = command.mutation()?;
        let now = node::unix_time()?;
        store.establish_wake_time(now).map_err(io::Error::other)?;
        let actor = request.sender;
        let outcome = if permission(&roster, &actor.device, true) {
            let root = store
                .task_root(request.channel, request.epoch, task)
                .map_err(io::Error::other)?;
            match store.task_status(&root) {
                Ok(status) => {
                    if matches!(command, Command::Retry { .. }) && !root.opened_by(actor) {
                        Err(invalid("only the task opener can retry it"))
                    } else if matches!(command, Command::Claim { .. })
                        && !store
                            .task_unmet_needs(&root)
                            .map_err(io::Error::other)?
                            .is_empty()
                    {
                        Err(invalid("task prerequisites are incomplete"))
                    } else if matches!(command, Command::Claim { .. })
                        && !root.permits_claim(&actor.device)
                    {
                        Err(invalid("task is assigned to another device"))
                    } else {
                        decide(command, status, actor, request.message, now)
                    }
                }
                Err(crate::delivery::Error::Io(error))
                    if error.kind() == io::ErrorKind::NotFound =>
                {
                    Err(invalid("task state is unavailable"))
                }
                Err(error) => return Err(io::Error::other(error)),
            }
        } else {
            Err(invalid("task requester no longer has channel access"))
        };
        let message = hex::encode(request.message);
        let event = match outcome {
            Ok((action, status, text)) => Event::Applied {
                task: hex::encode(task),
                request: message,
                actor: hex::encode(actor.device),
                action,
                status,
                text,
            },
            Err(error) => Event::Rejected {
                task: hex::encode(task),
                request: message,
                reason: error.to_string(),
            },
        };
        node::queue_task_event(state, identity, store, request.channel, &event.encode()?)?;
    }
    Ok(())
}

fn decide(
    command: Command,
    status: Status,
    actor: Device,
    request: Id,
    now: u64,
) -> io::Result<(Action, Status, Option<String>)> {
    let holder = hex::encode(actor.device);
    match command {
        Command::Claim { seconds, .. } => {
            match status {
                Status::Completed { .. } | Status::Failed { .. } => {
                    return Err(invalid("task is already closed"));
                }
                Status::Claimed { expires_at, .. } if expires_at > now => {
                    return Err(invalid("task already has an active lease"));
                }
                _ => {}
            }
            Ok((
                Action::Claim,
                Status::Claimed {
                    holder,
                    lease: hex::encode(request),
                    expires_at: now.saturating_add(seconds),
                },
                None,
            ))
        }
        Command::Retry { .. } if matches!(status, Status::Failed { .. }) => {
            Ok((Action::Retry, Status::Ready, None))
        }
        Command::Retry { .. } => Err(invalid("only failed tasks can be retried")),
        Command::Renew { ref lease, .. }
        | Command::Progress { ref lease, .. }
        | Command::Complete { ref lease, .. }
        | Command::Fail { ref lease, .. } => {
            let Status::Claimed {
                holder: current,
                lease: ticket,
                expires_at,
            } = &status
            else {
                return Err(invalid("this action requires an active lease"));
            };
            if *current != holder || id(ticket)? != id(lease)? || *expires_at <= now {
                return Err(invalid("the lease expired or belongs to another claim"));
            }
            match command {
                Command::Renew { seconds, .. } => Ok((
                    Action::Renew,
                    Status::Claimed {
                        holder,
                        lease: ticket.clone(),
                        expires_at: (*expires_at).max(now.saturating_add(seconds)),
                    },
                    None,
                )),
                Command::Progress { text, .. } => Ok((Action::Progress, status, Some(text))),
                Command::Complete { text, .. } => {
                    Ok((Action::Complete, Status::Completed { holder }, Some(text)))
                }
                Command::Fail { text, .. } => {
                    Ok((Action::Fail, Status::Failed { holder }, Some(text)))
                }
                _ => unreachable!(),
            }
        }
        _ => Err(invalid("expected a task mutation")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_lease_cannot_finish_after_the_same_agent_reclaims() {
        let actor = Device {
            account: [1; 32],
            device: [2; 32],
        };
        let task = hex::encode([3; 32]);
        let claim = || Command::Claim {
            task: task.clone(),
            seconds: 5,
        };
        let first = [4; 32];
        let second = [5; 32];
        let (_, status, _) = decide(claim(), Status::Ready, actor, first, 100).unwrap();
        assert!(decide(claim(), status.clone(), actor, second, 104).is_err());
        let (_, status, _) = decide(claim(), status, actor, second, 105).unwrap();
        let complete = |lease| Command::Complete {
            task: task.clone(),
            lease: hex::encode(lease),
            text: "Finished".into(),
        };
        assert!(decide(complete(first), status.clone(), actor, [6; 32], 106).is_err());
        let (_, status, _) = decide(complete(second), status, actor, [7; 32], 106).unwrap();
        assert!(matches!(status, Status::Completed { .. }));
    }
}
