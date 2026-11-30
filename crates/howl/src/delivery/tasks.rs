use std::{collections::HashMap, io};

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use super::{DeliveryStore, Device, Error, Id, Result};
use crate::task_threads::{Event, Plan, Routing, Status, dependencies, task_labels};

pub(crate) struct Root {
    channel: Id,
    epoch: u64,
    task: Id,
    owner: Device,
    text: String,
    needs: Vec<Id>,
    pickup: Option<String>,
    labels: Vec<String>,
}

impl Root {
    pub(crate) fn opened_by(&self, actor: Device) -> bool {
        self.owner == actor
    }

    pub(crate) fn routing(&self) -> Routing {
        Routing {
            pickup: self.pickup.clone(),
            claim_after: 0,
        }
    }
}

pub(crate) struct Pending {
    pub cursor: i64,
    pub channel: Id,
    pub epoch: u64,
    pub sender: Device,
    pub message: Id,
    pub body: String,
}

pub(crate) struct Pickup {
    pub task: Id,
    pub owner: Id,
    pub text: String,
    pub prerequisites: Vec<Value>,
}

pub(super) fn record(connection: &Connection, cursor: i64, message: Id, text: &str) -> Result<()> {
    let Some(event) = Event::decode(text) else {
        return Ok(());
    };
    if let Event::Plan { plan } = event {
        let added = connection.execute(
            "INSERT INTO channel_task_plans(cursor, nonce)
             SELECT ?1, ?2 FROM channel_event_addresses WHERE cursor = ?1 AND recipient IS NULL",
            params![cursor, plan.nonce],
        )?;
        if added > 0 {
            let mut insert = connection
                .prepare("INSERT INTO channel_tasks(cursor, task, kind) VALUES (?1, ?2, 0)")?;
            for task in plan.ids(message) {
                insert.execute(params![cursor, task])?;
            }
        }
        return Ok(());
    }
    let (task, kind, request) = event.index(message);
    connection.execute(
        "INSERT INTO channel_tasks(cursor, task, kind, request)
         SELECT ?1, ?2, ?3, ?4 FROM channel_event_addresses WHERE cursor = ?1 AND recipient IS NULL",
        params![cursor, task, kind, request],
    )?;
    Ok(())
}

fn decode(body: &str) -> Result<Event> {
    Event::decode(body).ok_or(Error::InvalidFrame)
}

impl DeliveryStore {
    pub(crate) fn task_plan(
        &self,
        channel: Id,
        epoch: u64,
        message: Id,
    ) -> Result<Option<(Plan, Id)>> {
        let row = self.connection.query_row(
            "SELECT i.body, substr(i.stream, 65, 32) FROM channel_task_plans p JOIN inbox i ON i.id = p.cursor
             WHERE i.message = ?1 AND substr(i.stream, 1, 32) = ?2 AND i.epoch = ?3 AND i.body IS NOT NULL",
            params![message, channel, epoch.to_be_bytes()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Id>(1)?)),
        ).optional()?;
        row.map(|(body, owner)| match decode(&body)? {
            Event::Plan { plan } => Ok((plan, owner)),
            _ => Err(Error::InvalidFrame),
        })
        .transpose()
    }

    pub(crate) fn local_task_plan(
        &self,
        channel: Id,
        epoch: u64,
        nonce: &str,
    ) -> Result<Option<(Id, Plan)>> {
        let found = self.connection.query_row(
            "SELECT i.message, i.body FROM channel_task_plans p JOIN inbox i ON i.id = p.cursor
             WHERE p.nonce = ?1 AND substr(i.stream, 1, 32) = ?2 AND substr(i.stream, 33, 64) = ?3 AND i.epoch = ?4
             ORDER BY i.sequence LIMIT 1",
            params![nonce, channel, self.local.encode(), epoch.to_be_bytes()],
            |row| Ok((row.get::<_, Id>(0)?, row.get::<_, Option<String>>(1)?)),
        ).optional()?;
        match found {
            None => Ok(None),
            Some((message, Some(body))) => match decode(&body)? {
                Event::Plan { plan } => Ok(Some((message, plan))),
                _ => Err(Error::InvalidFrame),
            },
            Some((_, None)) => {
                Err(io::Error::new(io::ErrorKind::NotFound, "the existing plan was pruned").into())
            }
        }
    }

    pub(crate) fn local_plan_has_other_route(
        &self,
        channel: Id,
        epoch: u64,
        nonce: &str,
    ) -> Result<bool> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM channel_task_plans p JOIN inbox i ON i.id = p.cursor
             WHERE p.nonce = ?1 AND substr(i.stream, 33, 64) = ?2
             AND (substr(i.stream, 1, 32) != ?3 OR i.epoch != ?4))",
            params![nonce, self.local.encode(), channel, epoch.to_be_bytes()],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn next_task_pickup(
        &self,
        channel: Id,
        epoch: u64,
        now: u64,
        owners: &[Id],
        labels: &[String],
        retry_after: &HashMap<Id, u64>,
    ) -> Result<Option<Pickup>> {
        let mut statement = self.connection.prepare(
            "SELECT t.task, substr(i.stream, 65, 32) FROM channel_tasks t JOIN inbox i ON i.id = t.cursor
             WHERE t.kind = 0 AND substr(i.stream, 1, 32) = ?1 AND i.epoch = ?2 AND i.body IS NOT NULL
             ORDER BY t.cursor",
        )?;
        let roots = statement.query_map(params![channel, epoch.to_be_bytes()], |row| {
            Ok((row.get::<_, Id>(0)?, row.get::<_, Id>(1)?))
        })?;
        for row in roots {
            let (task, owner) = row?;
            if !owners.contains(&owner) || retry_after.get(&task).is_some_and(|retry| *retry > now)
            {
                continue;
            }
            let root = self.task_root(channel, epoch, task)?;
            let (status, change) = match self.task_state(&root) {
                Ok(state) => state,
                Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let routing = change.unwrap_or_else(|| root.routing());
            if routing.pickup.is_none()
                || !routing.permits_claim(&self.local.device)
                || (routing.pickup.as_deref() == Some("any")
                    && !root.labels.iter().all(|label| labels.contains(label)))
                || !status.available(now)
                || routing.claim_after > now
                || !self.task_unmet_needs(&root)?.is_empty()
            {
                continue;
            }
            let mut prerequisites = Vec::new();
            for id in &root.needs {
                let prerequisite = self.task_root(channel, epoch, *id)?;
                let thread = self.task_thread(&prerequisite, now)?;
                let result = thread["updates"]
                    .as_array()
                    .and_then(|updates| updates.last());
                prerequisites.push(json!({"task": hex::encode(id), "brief": prerequisite.text, "result": result.and_then(|update| update["text"].as_str())}));
            }
            return Ok(Some(Pickup {
                task,
                owner,
                text: root.text,
                prerequisites,
            }));
        }
        Ok(None)
    }

    pub(crate) fn task_root(&self, channel: Id, epoch: u64, task: Id) -> Result<Root> {
        let record = self.connection.query_row(
            "SELECT substr(i.stream, 33, 64), i.body, i.message FROM channel_tasks t JOIN inbox i ON i.id = t.cursor
             WHERE t.task = ?1 AND t.kind = 0 AND substr(i.stream, 1, 32) = ?2 AND i.epoch = ?3",
            params![task, channel, epoch.to_be_bytes()],
            |row| Ok((row.get::<_, [u8; 64]>(0)?, row.get::<_, Option<String>>(1)?, row.get::<_, Id>(2)?)),
        ).optional()?;
        let Some((owner, Some(body), message)) = record else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "task is unavailable in this channel epoch",
            )
            .into());
        };
        let root = match decode(&body)? {
            Event::Plan { plan } => plan.open(message, task)?,
            open => open,
        };
        let Event::Open {
            text,
            needs,
            pickup,
            labels,
        } = root
        else {
            return Err(Error::InvalidFrame);
        };
        Ok(Root {
            channel,
            epoch,
            task,
            owner: Device::decode(owner),
            text,
            needs: dependencies(&needs)?,
            pickup,
            labels: task_labels(&labels)?,
        })
    }

    pub(crate) fn task_state(&self, root: &Root) -> Result<(Status, Option<Routing>)> {
        let latest = self
            .connection
            .query_row(
                "SELECT i.body FROM channel_tasks t JOIN inbox i ON i.id = t.cursor
             WHERE t.task = ?1 AND t.kind = 2 AND substr(i.stream, 1, 96) = ?2 AND i.epoch = ?3
             ORDER BY i.sequence DESC LIMIT 1",
                params![root.task, owner_stream(root), root.epoch.to_be_bytes()],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?;
        match latest {
            None => Ok((Status::Ready, None)),
            Some(Some(body)) => match decode(&body)? {
                Event::Applied {
                    status, routing, ..
                } => Ok((status, routing)),
                _ => Err(Error::InvalidFrame),
            },
            Some(None) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the task's current state was pruned",
            )
            .into()),
        }
    }

    pub(crate) fn task_answer(&self, root: &Root, request: Id) -> Result<Option<Event>> {
        let answer = self
            .connection
            .query_row(
                "SELECT i.body FROM channel_tasks t JOIN inbox i ON i.id = t.cursor
             WHERE t.request = ?1 AND t.task = ?2 AND substr(i.stream, 1, 96) = ?3 AND i.epoch = ?4
             AND i.body IS NOT NULL ORDER BY i.sequence DESC LIMIT 1",
                params![
                    request,
                    root.task,
                    owner_stream(root),
                    root.epoch.to_be_bytes()
                ],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        answer.as_deref().map(decode).transpose()
    }

    pub(crate) fn task_unmet_needs(&self, root: &Root) -> Result<Vec<Id>> {
        let mut pending = Vec::new();
        for prerequisite in &root.needs {
            let status = self
                .task_root(root.channel, root.epoch, *prerequisite)
                .and_then(|root| self.task_state(&root));
            match status {
                Ok((Status::Completed { .. }, _)) => {}
                Ok(_) => pending.push(*prerequisite),
                Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                    pending.push(*prerequisite)
                }
                Err(error) => return Err(error),
            }
        }
        Ok(pending)
    }

    pub(crate) fn pending_tasks(&self, after: i64) -> Result<Vec<Pending>> {
        let mut statement = self.connection.prepare(
            "SELECT p.cursor, substr(i.stream, 1, 32), i.epoch, substr(i.stream, 33, 64), i.message, i.body
             FROM channel_tasks p JOIN inbox i ON i.id = p.cursor
             JOIN channel_tasks t ON t.task = p.task AND t.kind = 0
             JOIN inbox root ON root.id = t.cursor AND root.epoch = i.epoch
               AND substr(root.stream, 1, 32) = substr(i.stream, 1, 32)
             JOIN channels c ON c.channel = substr(i.stream, 1, 32) AND c.epoch = i.epoch
             WHERE p.kind = 1 AND i.body IS NOT NULL AND root.body IS NOT NULL AND p.cursor > ?2
               AND substr(root.stream, 33, 64) = ?1
               AND NOT EXISTS (
                 SELECT 1 FROM channel_tasks answered JOIN inbox reply ON reply.id = answered.cursor
                 WHERE answered.task = p.task AND answered.request = i.message AND reply.epoch = i.epoch
                   AND substr(reply.stream, 1, 96) = substr(root.stream, 1, 96)
               )
             ORDER BY p.cursor LIMIT 8",
        )?;
        let pending = statement
            .query_map(params![self.local.encode(), after], |row| {
                Ok(Pending {
                    cursor: row.get(0)?,
                    channel: row.get(1)?,
                    epoch: u64::from_be_bytes(row.get(2)?),
                    sender: Device::decode(row.get(3)?),
                    message: row.get(4)?,
                    body: row.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(pending)
    }

    pub(crate) fn list_tasks(
        &self,
        channel: Id,
        epoch: u64,
        now: u64,
        open: bool,
    ) -> Result<Vec<Value>> {
        let mut statement = self.connection.prepare(
            "SELECT t.task FROM channel_tasks t JOIN inbox i ON i.id = t.cursor
             WHERE t.kind = 0 AND substr(i.stream, 1, 32) = ?1 AND i.epoch = ?2 AND i.body IS NOT NULL
             ORDER BY t.cursor DESC",
        )?;
        let mut tasks = Vec::new();
        let roots = statement.query_map(params![channel, epoch.to_be_bytes()], |row| {
            row.get::<_, Id>(0)
        })?;
        for task in roots {
            let summary = self.task_summary(&self.task_root(channel, epoch, task?)?, now)?;
            if !open
                || !matches!(
                    summary["state"]["status"].as_str(),
                    Some("completed" | "cancelled")
                )
            {
                tasks.push(summary);
                if tasks.len() == 32 {
                    break;
                }
            }
        }
        Ok(tasks)
    }

    fn task_summary(&self, root: &Root, now: u64) -> Result<Value> {
        let (status, routing) = self.task_state(root)?;
        let routing = routing.unwrap_or_else(|| root.routing());
        let waiting_for = self.task_unmet_needs(root)?;
        let ready = status.available(now) && routing.claim_after <= now && waiting_for.is_empty();
        Ok(json!({
            "task": hex::encode(root.task),
            "owner": hex::encode(root.owner.device),
            "text": root.text,
            "state": status,
            "ready": ready,
            "needs": root.needs.iter().map(hex::encode).collect::<Vec<_>>(),
            "waiting_for": waiting_for.iter().map(hex::encode).collect::<Vec<_>>(),
            "pickup": routing.pickup,
            "labels": root.labels,
            "claim_after": (routing.claim_after > now).then_some(routing.claim_after),
        }))
    }

    pub(crate) fn task_thread(&self, root: &Root, now: u64) -> Result<Value> {
        let mut thread = self.task_summary(root, now)?;
        let mut statement = self.connection.prepare(
            "SELECT i.body FROM channel_tasks t JOIN inbox i ON i.id = t.cursor
             WHERE t.task = ?1 AND t.kind = 2 AND substr(i.stream, 1, 96) = ?2 AND i.epoch = ?3
             AND i.body IS NOT NULL ORDER BY i.sequence DESC LIMIT 24",
        )?;
        let mut events = statement
            .query_map(
                params![root.task, owner_stream(root), root.epoch.to_be_bytes()],
                |row| row.get::<_, String>(0),
            )?
            .map(|row| decode(&row?))
            .collect::<Result<Vec<_>>>()?;
        events.reverse();
        thread["updates"] = json!(events);
        Ok(thread)
    }
}

fn owner_stream(root: &Root) -> [u8; 96] {
    [root.channel, root.owner.account, root.owner.device]
        .as_flattened()
        .try_into()
        .expect("fixed stream prefix")
}
