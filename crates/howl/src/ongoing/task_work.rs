use std::{io, path::Path, time::Duration};

use serde_json::Value;
use tokio::time::{Instant, sleep, sleep_until, timeout_at};

use crate::{
    delivery::{Id, OngoingThread, WorkTask},
    node,
    task_threads::{self, Command, Event, Status},
};

const LEASE_SECONDS: u64 = 120;
const REFRESH_MARGIN: Duration = Duration::from_secs(60);
const LEASE_MARGIN: Duration = Duration::from_secs(5);
const OUTCOME_LIMIT: Duration = Duration::from_secs(10);

pub(super) struct TaskWorker<'a> {
    state: &'a Path,
    thread: OngoingThread,
    binding: WorkTask,
    run: Id,
}

impl<'a> TaskWorker<'a> {
    pub(super) fn new(state: &'a Path, thread: OngoingThread, binding: WorkTask, run: Id) -> Self {
        Self {
            state,
            thread,
            binding,
            run,
        }
    }

    pub(super) async fn begin(&self) -> io::Result<Instant> {
        let expires = self.renew().await?;
        let report = self
            .report(
                false,
                format!(
                    "Work {} is starting in an isolated worker.",
                    hex::encode(self.run)
                ),
                Duration::from_secs(4),
            )
            .await?;
        if report != Some(true) {
            return Err(io::Error::other(
                "task owner did not confirm worker progress",
            ));
        }
        Ok(expires)
    }

    pub(super) async fn maintain(&self, mut expires: Instant) -> io::Error {
        loop {
            let now = Instant::now();
            sleep_until(expires.checked_sub(REFRESH_MARGIN).unwrap_or(now).max(now)).await;
            let Some(deadline) = expires.checked_sub(LEASE_MARGIN) else {
                return io::Error::new(io::ErrorKind::PermissionDenied, "task lease expired");
            };
            match timeout_at(deadline, self.renew()).await {
                Ok(Ok(next)) => expires = next,
                Ok(Err(error)) => return error,
                Err(_) => {
                    return io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "task lease renewal was not confirmed",
                    );
                }
            }
        }
    }

    async fn renew(&self) -> io::Result<Instant> {
        let task = hex::encode(self.binding.task);
        let lease = hex::encode(self.binding.lease);
        let deadline = Instant::now() + OUTCOME_LIMIT;
        let event = timeout_at(deadline, async {
            let mut result = task_threads::execute(
                self.state,
                self.thread.channel,
                Command::Renew {
                    task: task.clone(),
                    lease: lease.clone(),
                    seconds: LEASE_SECONDS,
                },
            )
            .await?;
            if let Some(request) = result["request"].as_str().map(str::to_owned) {
                while result["outcome"].is_null() {
                    sleep(Duration::from_millis(200)).await;
                    result = task_threads::execute(
                        self.state,
                        self.thread.channel,
                        Command::Outcome {
                            task: task.clone(),
                            request: request.clone(),
                        },
                    )
                    .await?;
                }
            }
            outcome(result)
        })
        .await
        .map_err(io::Error::other)??;
        match event {
            Some(Event::Applied {
                status:
                    Status::Claimed {
                        lease: held,
                        expires_at,
                        ..
                    },
                ..
            }) if held == lease => {
                let remaining = expires_at
                    .saturating_sub(node::unix_time()?)
                    .min(LEASE_SECONDS);
                if remaining > (REFRESH_MARGIN + LEASE_MARGIN).as_secs() {
                    Ok(Instant::now() + Duration::from_secs(remaining))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "task lease is about to expire",
                    ))
                }
            }
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "task owner rejected the lease renewal",
            )),
        }
    }

    pub(super) async fn report(
        &self,
        completed: bool,
        text: String,
        wait: Duration,
    ) -> io::Result<Option<bool>> {
        let task = hex::encode(self.binding.task);
        let lease = hex::encode(self.binding.lease);
        let text = excerpt(text);
        let command = if completed {
            Command::Complete { task, lease, text }
        } else {
            Command::Progress { task, lease, text }
        };
        let result = task_threads::report(self.state, self.thread.channel, command, wait).await?;
        Ok(outcome(result)?.map(|event| matches!(event, Event::Applied { .. })))
    }
}

fn outcome(mut response: Value) -> io::Result<Option<Event>> {
    response
        .as_object_mut()
        .and_then(|fields| fields.remove("outcome"))
        .map(|event| serde_json::from_value(event).map_err(io::Error::other))
        .transpose()
}

fn excerpt(text: String) -> String {
    if text.len() <= 4096 {
        return text;
    }
    let patch = text
        .rsplit_once('\n')
        .map(|(_, line)| line)
        .filter(|line| line.starts_with("Patch ") && line.len() <= 100)
        .unwrap_or("");
    let limit = text.floor_char_boundary(4096 - patch.len() - 4);
    format!("{}…\n{patch}", &text[..limit])
}
