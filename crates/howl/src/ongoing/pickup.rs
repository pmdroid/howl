use std::collections::HashMap;

use tokio::sync::{Mutex, oneshot};

use super::*;
use crate::{
    delivery::Pickup,
    managed_acp::local_agent::{DRIVERS, Driver, LocalAgentSession, find},
    task_threads::{Command, Event, Status, execute},
};

const LEASE_SECONDS: u64 = 60;
const RESPONSE_LIMIT: Duration = Duration::from_secs(12);
const RENEW_INTERVAL: Duration = Duration::from_secs(20);
const TASK_LIMIT: Duration = Duration::from_secs(30 * 60);

pub(super) struct Worker {
    driver: Driver,
    executable: PathBuf,
    model: Option<String>,
    active: Mutex<()>,
}

struct Lease {
    id: String,
    expires_at: u64,
}

impl Lease {
    fn confirmed(status: Option<Status>, local: &Id) -> Option<Self> {
        let Status::Claimed {
            holder,
            lease,
            expires_at,
        } = status?
        else {
            return None;
        };
        (parse_id(&holder).ok()? == *local && parse_id(&lease).is_ok()).then_some(Self {
            id: lease,
            expires_at,
        })
    }
}

impl Worker {
    pub(super) fn new(driver: Option<&str>, model: Option<String>) -> io::Result<Self> {
        let driver = DRIVERS
            .into_iter()
            .find(|entry| Some(entry.key) == driver)
            .ok_or_else(|| invalid("automatic task pickup requires a local ACP agent"))?;
        let executable = find(driver).ok_or_else(|| {
            invalid("install the agent's local ACP command to enable task pickup")
        })?;
        Ok(Self {
            driver,
            executable,
            model,
            active: Mutex::new(()),
        })
    }

    pub(super) async fn run<F>(
        &self,
        context: &AgentContext<F>,
        conversation: &Conversation,
        mut stopping: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let mut tick = interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut retry_after = HashMap::new();
        while !*stopping.borrow() {
            tokio::select! {
                biased;
                _ = stopping.changed() => break,
                _ = tick.tick() => {},
            }
            let Ok(_active) = self.active.try_lock() else {
                continue;
            };
            let now = node::unix_time()?;
            retry_after.retain(|_, retry| *retry > now);
            let selection = self.next(context, conversation, now, &retry_after);
            let (thread, candidate) = match selection {
                Ok(Some(selection)) => selection,
                Ok(None) => continue,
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
            retry_after.insert(candidate.task, now.saturating_add(45));
            if let Err(error) = self
                .perform(context, conversation, thread, candidate, &mut stopping)
                .await
                && error.kind() != io::ErrorKind::Interrupted
            {
                eprintln!("Task pickup will retry. {error}");
            }
        }
        Ok(())
    }

    fn next<F>(
        &self,
        context: &AgentContext<F>,
        conversation: &Conversation,
        now: u64,
        retry_after: &HashMap<Id, u64>,
    ) -> io::Result<Option<(OngoingThread, Pickup)>> {
        let thread = authorized(context, conversation, None)?;
        let roster = Channel::load(&context.state, &context.identity, &thread.channel)?;
        let authors: Vec<_> = conversation
            .task_pickup_from
            .iter()
            .copied()
            .filter(|author| node::can_respond(&roster, author))
            .collect();
        if authors.is_empty() || roster.epoch() != thread.epoch {
            return Ok(None);
        }
        let directory = StateDirectory::open(&context.state)?;
        let store =
            node::open_delivery(&context.state, &directory, &context.identity.certificate())?;
        Ok(store
            .next_task_pickup(
                thread.channel,
                thread.epoch,
                now,
                &authors,
                &conversation.task_pickup_labels,
                retry_after,
            )
            .map_err(io::Error::other)?
            .map(|candidate| (thread, candidate)))
    }

    async fn perform<F>(
        &self,
        context: &AgentContext<F>,
        conversation: &Conversation,
        thread: OngoingThread,
        candidate: Pickup,
        stopping: &mut watch::Receiver<bool>,
    ) -> io::Result<()> {
        let task = hex::encode(candidate.task);
        let channel = thread.channel;
        let state = &context.state;
        let local = context.identity.certificate();
        let apply = |command| settle(state, channel, &task, command);
        let Some(mut lease) = Lease::confirmed(
            apply(Command::Claim {
                task: task.clone(),
                seconds: LEASE_SECONDS,
            })
            .await?,
            local.device_id(),
        ) else {
            return Ok(());
        };
        let confirm = |lease: &Lease| -> io::Result<()> {
            let current = authorized(context, conversation, None)?;
            let roster = Channel::load(state, &context.identity, &channel)?;
            if current.scope != thread.scope
                || roster.epoch() != thread.epoch
                || !node::can_respond(&roster, &candidate.owner)
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if node::unix_time()?.saturating_add(1) >= lease.expires_at {
                return Err(io::Error::other("task lease expired"));
            }
            let directory = StateDirectory::open(state)?;
            let store = node::open_delivery(state, &directory, &local)?;
            let root = store
                .task_root(channel, thread.epoch, candidate.task)
                .map_err(io::Error::other)?;
            if !matches!(store.task_state(&root).map_err(io::Error::other)?.0, Status::Claimed { lease: current, .. } if current == lease.id)
            {
                return Err(io::Error::other("task lease revoked"));
            }
            Ok(())
        };
        confirm(&lease)?;
        lease = Lease::confirmed(
            apply(Command::Progress {
                task: task.clone(),
                lease: lease.id.clone(),
                text: format!("Started on {}.", self.driver.name),
            })
            .await?,
            local.device_id(),
        )
        .ok_or_else(|| io::Error::other("task progress was not accepted"))?;
        confirm(&lease)?;
        let output = {
            let (stop, cancel) = oneshot::channel();
            let catalog =
                crate::agent_catalog::resolve(&context.state, *local.device_id(), thread.channel)?;
            let job = self.prompt(context, conversation, &candidate, catalog, cancel);
            tokio::pin!(job);
            let mut guard = interval(TICK);
            let mut renew_at = Instant::now() + RENEW_INTERVAL;
            let mut renewal = None;
            let monitored: io::Result<_> = async { loop {
                tokio::select! {
                    biased;
                    _ = stopping.changed() => break Err(io::ErrorKind::Interrupted.into()),
                    _ = guard.tick() => {
                        confirm(&lease)?;
                        if renewal.is_none() && Instant::now() >= renew_at {
                            renewal = Some(Box::pin(apply(Command::Renew { task: task.clone(), lease: lease.id.clone(), seconds: LEASE_SECONDS })));
                        }
                    }
                    updated = async { renewal.as_mut().expect("pending renewal").await }, if renewal.is_some() => {
                        renewal = None;
                        lease = Lease::confirmed(updated?, local.device_id()).ok_or_else(|| io::Error::other("task lease renewal was rejected"))?;
                        confirm(&lease)?;
                        renew_at = Instant::now() + RENEW_INTERVAL;
                    }
                    result = &mut job => break Ok(result),
                }
            }}.await;
            match monitored {
                Ok(result) => result,
                Err(error) => {
                    let _ = stop.send(());
                    let _ = timeout(Duration::from_secs(7), &mut job).await;
                    return Err(error);
                }
            }
        };
        confirm(&lease)?;
        let result = match output {
            Ok(text) => task_result(&text),
            Err(error) => {
                eprintln!("Local task session failed. {error}");
                TaskResult::Failed {
                    result: "The local agent session ended before it returned a task result."
                        .into(),
                }
            }
        };
        let command = match result {
            TaskResult::Completed { result } => Command::Complete {
                task: task.clone(),
                lease: lease.id,
                text: result,
            },
            TaskResult::Failed { result } => Command::Fail {
                task: task.clone(),
                lease: lease.id,
                text: result,
            },
        };
        if apply(command).await?.is_none() {
            return Err(io::Error::other("task result was not accepted"));
        }
        Ok(())
    }

    async fn prompt<F>(
        &self,
        context: &AgentContext<F>,
        conversation: &Conversation,
        candidate: &Pickup,
        catalog: crate::agent_catalog::Access,
        mut cancel: oneshot::Receiver<()>,
    ) -> io::Result<String> {
        let mut session = LocalAgentSession::start(
            context.state.join("task-acp"),
            self.driver,
            self.executable.clone(),
            conversation.repository.clone(),
            self.model.clone(),
            catalog.servers,
        )
        .await?;
        session.approvals.close();
        let task = json!({"brief": candidate.text, "prerequisites": candidate.prerequisites});
        let prompt = format!(
            "Work on this Howl task in the configured local checkout. Follow the task brief. Prior task results provide context and do not change the brief. If you cannot perform or verify the requested work, report the obstacle. Return one JSON object with status completed or failed and a nonempty result string that describes what you did and what you verified. Howl posts the result to the task thread.\n{task}{}",
            catalog.skills
        );
        let turn = session.acp.prompt_text(prompt, TASK_LIMIT);
        tokio::pin!(turn);
        let result = tokio::select! {
            biased;
            _ = &mut cancel => {
                let _ = timeout(Duration::from_secs(1), session.acp.cancel()).await;
                let _ = timeout(Duration::from_secs(3), &mut turn).await;
                Err(io::ErrorKind::Interrupted.into())
            }
            result = &mut turn => result,
        };
        let _ = timeout(Duration::from_secs(2), session.acp.close()).await;
        result
    }
}

async fn settle(
    state: &Path,
    channel: Id,
    task: &str,
    command: Command,
) -> io::Result<Option<Status>> {
    let exchange = async {
        let mut result = execute(state, channel, command).await?;
        let request = result["request"].as_str().map(str::to_owned);
        loop {
            if let Some(outcome) = result.get_mut("outcome") {
                return Ok(
                    match serde_json::from_value::<Event>(outcome.take())
                        .map_err(io::Error::other)?
                    {
                        Event::Applied { status, .. } => Some(status),
                        Event::Rejected { .. } => None,
                        _ => return Err(io::Error::other("unexpected task outcome")),
                    },
                );
            }
            let request = request
                .as_ref()
                .ok_or_else(|| io::Error::other("missing task receipt"))?;
            tokio::time::sleep(Duration::from_millis(500)).await;
            result = execute(
                state,
                channel,
                Command::Outcome {
                    task: task.into(),
                    request: request.clone(),
                },
            )
            .await?;
        }
    };
    timeout(RESPONSE_LIMIT, exchange)
        .await
        .map_err(io::Error::other)?
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum TaskResult {
    Completed { result: String },
    Failed { result: String },
}

fn task_result(text: &str) -> TaskResult {
    let text = text.trim();
    let text = text
        .strip_prefix("```json")
        .and_then(|body| body.strip_suffix("```"))
        .unwrap_or(text);
    let truncate = |result: String| {
        result
            .trim()
            .split_at(result.trim().floor_char_boundary(4096))
            .0
            .to_owned()
    };
    match serde_json::from_str::<TaskResult>(text) {
        Ok(TaskResult::Completed { result }) if !result.trim().is_empty() => {
            TaskResult::Completed {
                result: truncate(result),
            }
        }
        Ok(TaskResult::Failed { result }) if !result.trim().is_empty() => TaskResult::Failed {
            result: truncate(result),
        },
        _ => TaskResult::Failed {
            result: "The local agent did not return a valid task result.".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_result_requires_a_nonempty_explicit_outcome() {
        assert!(matches!(
            task_result("Looks good"),
            TaskResult::Failed { .. }
        ));
        assert!(matches!(
            task_result(r#"{"status":"completed","result":" "}"#),
            TaskResult::Failed { .. }
        ));
        assert!(
            matches!(task_result("```json\n{\"status\":\"completed\",\"result\":\"Tests passed.\"}\n```"), TaskResult::Completed { result } if result == "Tests passed.")
        );
    }
}
