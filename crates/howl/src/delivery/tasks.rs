use std::io;

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use super::{DeliveryStore, Device, Error, Id, OngoingThread, Result, WorkTask};
use crate::task_threads::{Event, Status};

pub(crate) struct Root {
    channel: Id,
    epoch: u64,
    task: Id,
    owner: Device,
    text: String,
}

pub(crate) struct Pending {
    pub cursor: i64,
    pub channel: Id,
    pub epoch: u64,
    pub sender: Device,
    pub message: Id,
    pub body: String,
}

pub(super) fn record(connection: &Connection, cursor: i64, message: Id, text: &str) -> Result<()> {
    let Some(event) = Event::decode(text) else {
        return Ok(());
    };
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
    pub(crate) fn owns_task_lease(
        &self,
        thread: OngoingThread,
        task: WorkTask,
        now: u64,
    ) -> Result<bool> {
        let root = self.task_root(thread.channel, thread.epoch, task.task)?;
        Ok(matches!(
            self.task_status(&root)?,
            Status::Claimed { holder, lease, expires_at }
                if holder == hex::encode(self.local.device)
                    && lease == hex::encode(task.lease) && expires_at > now
        ))
    }

    pub(crate) fn sent_task_report(
        &self,
        channel: Id,
        epoch: u64,
        task: Id,
        body: &str,
    ) -> Result<Option<Id>> {
        Ok(self
            .connection
            .query_row(
                "SELECT i.message FROM channel_tasks t JOIN inbox i ON i.id = t.cursor
             JOIN channel_event_addresses e ON e.cursor = i.id AND e.outbound = 1
             WHERE t.task = ?1 AND t.kind = 1 AND substr(i.stream, 1, 32) = ?2
               AND i.epoch = ?3 AND i.body = ?4 ORDER BY t.cursor LIMIT 1",
                params![task, channel, epoch.to_be_bytes(), body],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub(crate) fn task_root(&self, channel: Id, epoch: u64, task: Id) -> Result<Root> {
        let record = self.connection.query_row(
            "SELECT substr(i.stream, 33, 64), i.body FROM channel_tasks t JOIN inbox i ON i.id = t.cursor
             WHERE t.task = ?1 AND t.kind = 0 AND substr(i.stream, 1, 32) = ?2 AND i.epoch = ?3",
            params![task, channel, epoch.to_be_bytes()],
            |row| Ok((row.get::<_, [u8; 64]>(0)?, row.get::<_, Option<String>>(1)?)),
        ).optional()?;
        let Some((owner, Some(body))) = record else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "task is unavailable in this channel epoch",
            )
            .into());
        };
        let Event::Open { text } = decode(&body)? else {
            return Err(Error::InvalidFrame);
        };
        Ok(Root {
            channel,
            epoch,
            task,
            owner: Device::decode(owner),
            text,
        })
    }

    pub(crate) fn task_status(&self, root: &Root) -> Result<Status> {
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
            None => Ok(Status::Ready),
            Some(Some(body)) => match decode(&body)? {
                Event::Applied { status, .. } => Ok(status),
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

    pub(crate) fn list_tasks(&self, channel: Id, epoch: u64, now: u64) -> Result<Vec<Value>> {
        let mut statement = self.connection.prepare(
            "SELECT t.task FROM channel_tasks t JOIN inbox i ON i.id = t.cursor
             WHERE t.kind = 0 AND substr(i.stream, 1, 32) = ?1 AND i.epoch = ?2 AND i.body IS NOT NULL
             ORDER BY t.cursor DESC LIMIT 32",
        )?;
        statement
            .query_map(params![channel, epoch.to_be_bytes()], |row| {
                row.get::<_, Id>(0)
            })?
            .map(|task| self.task_summary(&self.task_root(channel, epoch, task?)?, now))
            .collect()
    }

    fn task_summary(&self, root: &Root, now: u64) -> Result<Value> {
        let status = self.task_status(root)?;
        let ready = match &status {
            Status::Ready => true,
            Status::Claimed { expires_at, .. } => *expires_at <= now,
            Status::Completed { .. } => false,
        };
        Ok(json!({
            "task": hex::encode(root.task),
            "owner": hex::encode(root.owner.device),
            "text": root.text,
            "state": status,
            "ready": ready,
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
