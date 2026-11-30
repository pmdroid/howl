use std::collections::HashSet;

use sha2::{Digest, Sha256};

use super::*;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub(crate) nonce: String,
    pub(crate) tasks: Vec<PlanStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) swarm: Option<crate::swarm::RunInfo>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanStep {
    pub key: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pickup: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
}

impl Plan {
    pub(crate) fn is_webhook(&self) -> bool {
        self.swarm.as_ref().is_some_and(|info| info.webhook)
    }

    pub(crate) fn same_request(&self, other: &Self) -> bool {
        self == other
            || (self.nonce == other.nonce
                && self
                    .swarm
                    .as_ref()
                    .zip(other.swarm.as_ref())
                    .is_some_and(|(first, second)| first.same_lookup(second)))
    }

    pub(super) fn validate(&self) -> io::Result<()> {
        if let Some(swarm) = &self.swarm {
            swarm.validate()?;
        }
        let mut nonce = [0; 16];
        if hex::decode_to_slice(&self.nonce, &mut nonce).is_err()
            || hex::encode(nonce) != self.nonce
        {
            return Err(invalid("use a 32-character lowercase hex plan nonce"));
        }
        if !(1..=12).contains(&self.tasks.len()) {
            return Err(invalid("a plan must contain one to twelve tasks"));
        }
        let mut keys = HashSet::new();
        for task in &self.tasks {
            if task.key.is_empty()
                || task.key.len() > 32
                || !task.key.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte)
                })
                || !keys.insert(task.key.as_str())
            {
                return Err(invalid(
                    "use unique plan task keys like implement or review-2",
                ));
            }
            note(&task.text)?;
            pickup_target(task.pickup.as_deref())?;
            task_labels(&task.labels)?;
        }
        for task in &self.tasks {
            let mut needs = HashSet::new();
            if task.needs.len() > 8 {
                return Err(invalid("a task can have at most eight prerequisites"));
            }
            for need in &task.needs {
                let key = if keys.contains(need.as_str()) {
                    need.clone()
                } else {
                    hex::encode(id(need).map_err(|_| invalid("unknown plan prerequisite"))?)
                };
                if !needs.insert(key) {
                    return Err(invalid("task prerequisites must be distinct"));
                }
            }
        }
        let mut resolved = HashSet::new();
        loop {
            let before = resolved.len();
            for task in &self.tasks {
                if task
                    .needs
                    .iter()
                    .all(|need| !keys.contains(need.as_str()) || resolved.contains(need.as_str()))
                {
                    resolved.insert(task.key.as_str());
                }
            }
            if resolved.len() == self.tasks.len() {
                return Ok(());
            }
            if resolved.len() == before {
                return Err(invalid("a task plan cannot contain a dependency cycle"));
            }
        }
    }

    pub(super) fn validate_channel(
        &self,
        store: &DeliveryStore,
        roster: &Channel,
    ) -> io::Result<()> {
        for task in &self.tasks {
            if pickup_target(task.pickup.as_deref())?
                .is_some_and(|target| !node::can_respond(roster, &target))
            {
                return Err(invalid(
                    "the assigned agent must be a channel member with send and receive access",
                ));
            }
            for dependency in &task.needs {
                if let Ok(prerequisite) = id(dependency) {
                    store
                        .task_root(*roster.id(), roster.epoch(), prerequisite)
                        .map_err(io::Error::other)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn ids(&self, message: Id) -> impl Iterator<Item = Id> + '_ {
        (0..self.tasks.len()).map(move |index| {
            Sha256::new()
                .chain_update(b"howl/task-plan/v1\0")
                .chain_update(message)
                .chain_update((index as u32).to_be_bytes())
                .finalize()
                .into()
        })
    }

    pub(crate) fn open(&self, message: Id, task: Id) -> io::Result<Event> {
        let ids: Vec<_> = self.ids(message).collect();
        let index = ids
            .iter()
            .position(|candidate| *candidate == task)
            .ok_or_else(|| invalid("task is missing from its plan"))?;
        let step = &self.tasks[index];
        let needs = step
            .needs
            .iter()
            .map(|need| {
                self.tasks
                    .iter()
                    .position(|step| step.key == *need)
                    .map_or_else(|| id(need), |index| Ok(ids[index]))
                    .map(hex::encode)
            })
            .collect::<io::Result<_>>()?;
        Ok(Event::Open {
            text: step.text.clone(),
            needs,
            pickup: step.pickup.clone(),
            labels: step.labels.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_forward_references_and_rejects_cycles() {
        let mut plan: Plan = serde_json::from_value(json!({
            "nonce": "f".repeat(32),
            "tasks": [
                {"key": "review", "text": "Review the build", "needs": ["build"]},
                {"key": "build", "text": "Build the fixture"}
            ]
        }))
        .unwrap();
        plan.validate().unwrap();
        let message = [9; 32];
        let ids = plan.ids(message).collect::<Vec<_>>();
        let Event::Open { needs, .. } = plan.open(message, ids[0]).unwrap() else {
            panic!("expected a task")
        };
        assert_eq!(needs, [hex::encode(ids[1])]);
        plan.tasks[1].needs.push("review".into());
        assert!(plan.validate().unwrap_err().to_string().contains("cycle"));
    }
}
