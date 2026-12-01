use howl_envelope::{AgentReply, AgentRole, Body, inspect_single_recipient_unverified};
use rusqlite::{Connection, OptionalExtension, Row, params};

use super::{DeliveryStore, Device, Error, Id, Result, WakeClaim};
use crate::{interaction::CHAT_REPLY, thread_plans::History};

#[derive(Debug, Eq, PartialEq)]
pub struct ChannelMessage {
    pub sender: Device,
    pub message: Id,
    pub received_at: u64,
    pub body: Body<String>,
    pub integration: Option<Id>,
    pub(crate) responder: Option<Id>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ChannelEvent {
    pub cursor: u64,
    pub message: ChannelMessage,
    pub recipient: Option<Device>,
}

pub(crate) struct ChannelEventPage {
    pub events: Vec<ChannelEvent>,
    pub cursor: u64,
    pub gap: bool,
    pub more: bool,
}

const MESSAGE_FIELDS: &str = "
    substr(i.stream, 33, 64), i.message, i.received, i.body,
    i.kind, a.agent, a.role, a.in_reply_to, a.context_digest, i.target, g.actor AS integration_actor";

const MESSAGES: &str = "
    FROM inbox i LEFT JOIN agent_replies a ON a.cursor = i.id
    LEFT JOIN channel_event_addresses e ON e.cursor = i.id
    LEFT JOIN integration_events g ON g.cursor = i.id
    WHERE substr(i.stream, 1, 32) = ?1 AND i.body IS NOT NULL
    AND NOT (i.kind = 1 AND instr(i.body, ':howl-catalog/v1 ') = 1)
    AND NOT EXISTS (
        SELECT 1 FROM channel_tasks t WHERE t.cursor = i.id AND
        (t.kind IN (1, 3) OR (t.kind = 2 AND NOT EXISTS (
            SELECT 1 FROM channel_tasks root JOIN inbox original ON original.id = root.cursor
            WHERE root.task = t.task AND root.kind = 0
              AND substr(original.stream, 1, 96) = substr(i.stream, 1, 96) AND original.epoch = i.epoch
        )))
    )";

impl DeliveryStore {
    pub(crate) fn agent_catalog(
        &self,
        channel: Id,
        epoch: u64,
        publisher: Id,
    ) -> Result<Option<String>> {
        let prefix = crate::agent_catalog::PREFIX;
        Ok(self
            .connection
            .query_row(
                "SELECT substr(i.body, length(?4) + 1) FROM inbox i
             JOIN channel_event_addresses e ON e.cursor = i.id AND e.recipient IS NULL
             LEFT JOIN integration_events g ON g.cursor = i.id
             WHERE substr(i.stream, 1, 32) = ?1 AND substr(i.stream, 65, 32) = ?3
               AND i.epoch = ?2 AND i.kind = 1 AND g.actor IS NULL
               AND instr(i.body, ?4) = 1
             ORDER BY i.sequence DESC LIMIT 1",
                params![channel, epoch.to_be_bytes(), publisher, prefix],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub(crate) fn read_attachment(
        &self,
        cursor: u64,
        file: &crate::attachments::Attachment,
    ) -> Result<Option<Vec<u8>>> {
        use crate::attachments::{CHUNK_SIZE, KIND, chunk, decode_chunk};

        let cursor = i64::try_from(cursor).map_err(|_| Error::InvalidFrame)?;
        let count = file.size.div_ceil(CHUNK_SIZE);
        let scope = "FROM inbox m JOIN channel_event_addresses a ON a.cursor = m.id
             JOIN inbox i ON substr(i.stream, 1, 96) = substr(m.stream, 1, 96) AND i.epoch = m.epoch
             JOIN channel_event_addresses e ON e.cursor = i.id AND e.outbound = a.outbound AND e.recipient IS a.recipient
             WHERE m.id = ?1 AND i.target = ?2 AND i.kind = ?3 AND i.body IS NOT NULL";
        let file_id = file.id();
        let args = params![cursor, file_id, KIND];
        let received: i64 =
            self.connection
                .query_row(&format!("SELECT COUNT(*) {scope}"), args, |row| row.get(0))?;
        if received < count as i64 {
            return Ok(None);
        }
        let mut statement = self
            .connection
            .prepare(&format!("SELECT i.body {scope} ORDER BY i.id"))?;
        let mut present = vec![false; count];
        let mut bytes = vec![0; file.size];
        let mut rows = statement.query(args)?;
        while let Some(row) = rows.next()? {
            let body = row.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?;
            let Some((_, index, encoded)) = chunk(body) else {
                continue;
            };
            if index >= count || present[index] {
                continue;
            }
            let start = index * CHUNK_SIZE;
            let part = &mut bytes[start..(start + CHUNK_SIZE).min(file.size)];
            if let Some(decoded) = decode_chunk(encoded).filter(|value| value.len() == part.len()) {
                part.copy_from_slice(&decoded);
                present[index] = true;
            }
        }
        if !present.into_iter().all(|part| part) {
            return Ok(None);
        }
        if !file.matches(&bytes) {
            return Err(Error::InvalidFrame);
        }
        Ok(Some(bytes))
    }

    pub(crate) fn channel_unread(&self, channel: Id) -> Result<Option<u64>> {
        let latest: Option<i64> = self.connection.query_row(
            &format!(
                "SELECT MAX(i.id) {MESSAGES}
                 AND i.kind IN (1, 3) AND e.outbound = 0 AND e.recipient IS NULL
                 AND i.id > COALESCE((SELECT seen FROM web_channel_reads WHERE channel = ?1), 0)"
            ),
            [channel],
            |row| row.get(0),
        )?;
        Ok(latest.and_then(|id| u64::try_from(id).ok()))
    }

    pub(crate) fn read_channel(&self, channel: Id, through: u64) -> Result<()> {
        self.connection.execute(
            &format!(
                "INSERT INTO web_channel_reads (channel, seen)
                 SELECT ?1, MAX(i.id) {MESSAGES}
                 AND i.kind IN (1, 3) AND e.outbound = 0 AND e.recipient IS NULL AND i.id <= ?2
                 HAVING MAX(i.id) > COALESCE((SELECT seen FROM web_channel_reads WHERE channel = ?1), 0)
                 ON CONFLICT(channel) DO UPDATE SET seen = excluded.seen
                 WHERE excluded.seen > web_channel_reads.seen"
            ),
            params![channel, i64::try_from(through).unwrap_or(i64::MAX)],
        )?;
        Ok(())
    }

    pub(crate) fn public_channel_messages(
        &self,
        channel: Id,
        epoch: u64,
        omit: Option<Id>,
    ) -> Result<Vec<ChannelMessage>> {
        let mut statement = self.connection.prepare(&format!(
            "SELECT {MESSAGE_FIELDS} {MESSAGES}
             AND i.epoch = ?2 AND (?3 IS NULL OR i.message <> ?3)
             AND i.kind IN (1, 3) AND e.cursor IS NOT NULL AND e.recipient IS NULL
             AND NOT EXISTS (SELECT 1 FROM channel_tasks t WHERE t.cursor = i.id)
             ORDER BY i.id DESC LIMIT 24"
        ))?;
        Ok(statement
            .query_map(params![channel, epoch.to_be_bytes(), omit], read)?
            .collect::<std::result::Result<_, _>>()?)
    }

    pub(crate) fn human_wake(&self, cursor: i64) -> Result<bool> {
        Ok(self.connection.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM integration_events WHERE cursor = ?1)",
            [cursor],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn observer_history(
        &self,
        claim: &WakeClaim,
        scope: Id,
    ) -> Result<Vec<(String, String)>> {
        let mut statement = self.connection.prepare(
            "SELECT t.instruction, r.body FROM conversation_turns t
             JOIN inbox w ON w.id = t.wake_cursor
             JOIN inbox r ON r.id = t.reply_cursor
             JOIN wake_queue q ON q.cursor = w.id
             JOIN inbox current_wake ON current_wake.id = ?1
             JOIN wake_queue current_queue ON current_queue.cursor = current_wake.id
             LEFT JOIN integration_events origin ON origin.cursor = w.id
             LEFT JOIN integration_events current_origin ON current_origin.cursor = current_wake.id
             WHERE t.scope = ?2 AND r.body IS NOT NULL
               AND w.stream = current_wake.stream AND w.target = current_wake.target
               AND w.epoch = current_wake.epoch AND q.generation = current_queue.generation
               AND origin.actor IS current_origin.actor
             ORDER BY t.reply_cursor DESC LIMIT 6",
        )?;
        Ok(statement
            .query_map(params![claim.cursor, scope], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn channel_history(&self, channel: Id, limit: usize) -> Result<Vec<ChannelMessage>> {
        let mut statement = self.connection.prepare(&format!(
            "SELECT {MESSAGE_FIELDS} {MESSAGES} AND i.kind IN (1, 3, 4) AND e.outbound IS NOT 1
             ORDER BY i.received DESC, i.id DESC LIMIT ?2"
        ))?;
        Ok(statement
            .query_map(params![channel, limit.min(256) as u32], read)?
            .collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn channel_events(
        &self,
        channel: Id,
        after: u64,
        limit: usize,
    ) -> Result<Vec<ChannelEvent>> {
        self.channel_events_scoped(channel, after, limit, false)
    }

    fn channel_events_scoped(
        &self,
        channel: Id,
        after: u64,
        limit: usize,
        public_only: bool,
    ) -> Result<Vec<ChannelEvent>> {
        let Ok(after) = i64::try_from(after) else {
            return Ok(Vec::new());
        };
        let mut statement = self.connection.prepare(&format!(
            "SELECT {MESSAGE_FIELDS}, i.id AS cursor, e.recipient {MESSAGES}
             AND i.kind IN (1, 2, 3, 4) AND i.id > ?2
             AND (NOT ?4 OR (e.cursor IS NOT NULL AND e.recipient IS NULL))
             ORDER BY i.id LIMIT ?3"
        ))?;
        Ok(statement
            .query_map(
                params![channel, after, limit.min(256) as u32, public_only],
                read_event,
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn direct_events(
        &self,
        channel: Id,
        local: Device,
        peer: Device,
        after: u64,
        limit: usize,
    ) -> Result<Vec<ChannelEvent>> {
        if local != self.local || local == peer {
            return Err(Error::Device);
        }
        let Ok(after) = i64::try_from(after) else {
            return Ok(Vec::new());
        };
        let mut statement = self.connection.prepare(&format!(
            "SELECT {MESSAGE_FIELDS}, i.id AS cursor, e.recipient,
             CASE WHEN e.cursor IS NULL THEN i.frame END AS legacy_frame
             {MESSAGES} AND i.kind IN (1, 2, 3, 4) AND i.id > ?2
             AND ((e.outbound = 1 AND e.recipient = ?3)
               OR (e.outbound IS NOT 1 AND substr(i.stream, 33, 64) = ?3
                 AND (e.recipient = ?4 OR (e.cursor IS NULL AND i.frame IS NOT NULL))))
             ORDER BY i.id"
        ))?;
        let mut rows = statement.query(params![channel, after, peer.encode(), local.encode()])?;
        let mut events = Vec::new();
        while events.len() < limit.min(256)
            && let Some(row) = rows.next()?
        {
            let mut event = read_event(row)?;
            if event.recipient.is_none() {
                let Some(frame) = row.get::<_, Option<Vec<u8>>>("legacy_frame")? else {
                    continue;
                };
                event.recipient = sole_recipient(&frame).filter(|recipient| *recipient == local);
            }
            if event.recipient.is_some() {
                events.push(event);
            }
        }
        Ok(events)
    }

    pub(crate) fn event_page(
        &self,
        channel: Id,
        direct: Option<(Device, Device)>,
        after: u64,
        limit: usize,
        public_only: bool,
    ) -> Result<ChannelEventPage> {
        let tx = self.connection.unchecked_transaction()?;
        let limit = limit.clamp(1, 255);
        let mut events = match direct {
            Some((local, peer)) => self.direct_events(channel, local, peer, after, limit + 1)?,
            None => self.channel_events_scoped(channel, after, limit + 1, public_only)?,
        };
        let more = events.len() > limit;
        events.truncate(limit);
        let last = events.last().map(|event| event.cursor);
        let pruned = if let Ok(after) = i64::try_from(after) {
            let upper = last
                .and_then(|id| i64::try_from(id).ok())
                .unwrap_or(i64::MAX);
            let (local, peer) = direct
                .map(|(local, peer)| (local.encode(), peer.encode()))
                .unzip();
            tx.query_row(
                "SELECT MAX(i.id) FROM inbox i LEFT JOIN channel_event_addresses e ON e.cursor = i.id
                 WHERE substr(i.stream, 1, 32) = ?1 AND i.body IS NULL AND i.kind IN (1, 2, 3, 4)
                 AND i.id > ?2 AND i.id <= ?3
                 AND (NOT ?6 OR (e.cursor IS NOT NULL AND e.recipient IS NULL))
                 AND (?4 IS NULL OR (e.outbound = 1 AND e.recipient = ?4)
                    OR (e.outbound = 0 AND e.recipient = ?5 AND substr(i.stream, 33, 64) = ?4))",
                params![channel, after, upper, peer, local, public_only],
                |row| row.get::<_, Option<i64>>(0),
            )?
            .and_then(|id| u64::try_from(id).ok())
        } else {
            None
        };
        tx.commit()?;
        Ok(ChannelEventPage {
            events,
            cursor: last.or(pruned).unwrap_or(after),
            gap: pruned.is_some(),
            more,
        })
    }

    pub(crate) fn thread_plans(
        &self,
        channel: Id,
        direct: Option<(Device, Device)>,
        root: Id,
        revision: Option<Id>,
    ) -> Result<History> {
        if direct.is_some_and(|(local, peer)| local != self.local || local == peer) {
            return Err(Error::Device);
        }
        let (local, peer) = direct
            .map(|(local, peer)| (local.encode(), peer.encode()))
            .unzip();
        let mut statement = self.connection.prepare(
            "WITH RECURSIVE messages(cursor, message, parent, kind) AS MATERIALIZED (
                SELECT i.id, lower(hex(i.message)), CASE
                    WHEN i.kind = 3 THEN lower(hex(a.in_reply_to))
                    WHEN i.kind = 1 AND substr(i.body, 1, length(?5)) = ?5
                        AND substr(i.body, length(?5) + 65, 1) = char(10)
                    THEN substr(i.body, length(?5) + 1, 64) END, i.kind
                FROM inbox i JOIN channel_event_addresses e ON e.cursor = i.id
                LEFT JOIN agent_replies a ON a.cursor = i.id
                WHERE substr(i.stream, 1, 32) = ?1 AND i.body IS NOT NULL AND i.kind IN (1, 3, 4)
                    AND ((?2 IS NULL AND e.recipient IS NULL)
                      OR (e.outbound = 1 AND e.recipient = ?2)
                      OR (e.outbound = 0 AND e.recipient = ?3 AND substr(i.stream, 33, 64) = ?2))
            ), thread AS (
                SELECT * FROM messages WHERE message = ?4
                UNION
                SELECT m.* FROM messages m JOIN thread t ON m.parent = t.message
            )
            SELECT i.message, substr(i.stream, 65, 32), i.received, i.body
            FROM thread t JOIN inbox i ON i.id = t.cursor
            WHERE t.kind = 3 ORDER BY i.id DESC",
        )?;
        let mut rows =
            statement.query(params![channel, peer, local, hex::encode(root), CHAT_REPLY])?;
        let mut history = History::default();
        while let Some(row) = rows.next()? {
            history.push(
                row.get(0)?,
                row.get(1)?,
                u64::from_be_bytes(row.get(2)?),
                row.get_ref(3)?.as_str().map_err(rusqlite::Error::from)?,
                revision,
            );
        }
        Ok(history)
    }

    pub(crate) fn reply_activity_until(
        &self,
        channel: Id,
        peer: Device,
        now: u64,
    ) -> Result<Option<u64>> {
        let sender = [channel, peer.account, peer.device];
        let local = [channel, self.local.account, self.local.device];
        let expires = self.connection.query_row(
            "SELECT MAX(activity.expires) FROM inbox activity
                JOIN channels c ON c.channel = ?1 AND c.epoch = activity.epoch
                WHERE activity.kind = 6 AND activity.frame IS NOT NULL AND substr(activity.stream, 1, 96) = ?2
                  AND activity.expires > ?3
                  AND EXISTS (
                      SELECT 1 FROM inbox sent JOIN channel_event_addresses e ON e.cursor = sent.id
                      WHERE sent.message = activity.target AND sent.kind = 1 AND sent.epoch = activity.epoch
                        AND substr(sent.stream, 1, 96) = ?4 AND e.outbound = 1 AND e.recipient = ?5
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM agent_replies a JOIN inbox reply ON reply.id = a.cursor
                      WHERE a.in_reply_to = activity.target AND reply.epoch = activity.epoch
                        AND substr(reply.stream, 1, 96) = ?2
                  )",
            params![channel, sender.as_flattened(), now.to_be_bytes(), local.as_flattened(), peer.encode()],
            |row| row.get::<_, Option<[u8; 8]>>(0),
        )?;
        Ok(expires.map(u64::from_be_bytes))
    }

    pub(crate) fn channel_reply_activity(&self, channel: Id, now: u64) -> Result<Vec<(Id, Id)>> {
        let local = [channel, self.local.account, self.local.device];
        let mut query = self.connection.prepare(
            "SELECT activity.target, substr(activity.stream, 65, 32) FROM inbox activity
             JOIN channels c ON c.channel = ?1 AND c.epoch = activity.epoch
             WHERE activity.kind = 6 AND activity.frame IS NOT NULL AND substr(activity.stream, 1, 32) = ?1
               AND activity.expires > ?2
               AND EXISTS (
                   SELECT 1 FROM inbox sent JOIN channel_event_addresses e ON e.cursor = sent.id
                   WHERE sent.message = activity.target AND sent.kind = 1 AND sent.epoch = activity.epoch
                     AND substr(sent.stream, 1, 96) = ?3 AND e.outbound = 1 AND e.recipient IS NULL
               )
               AND NOT EXISTS (
                   SELECT 1 FROM agent_replies a JOIN inbox reply ON reply.id = a.cursor
                   WHERE a.in_reply_to = activity.target AND reply.epoch = activity.epoch
                     AND substr(reply.stream, 1, 96) = substr(activity.stream, 1, 96)
               )
             GROUP BY 1, 2 ORDER BY MAX(activity.expires) DESC LIMIT 32",
        )?;
        Ok(query
            .query_map(
                params![channel, now.to_be_bytes(), local.as_flattened()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?
            .collect::<std::result::Result<_, _>>()?)
    }

    pub fn channel_message(
        &self,
        channel: Id,
        sender: Device,
        message: Id,
    ) -> Result<Option<ChannelMessage>> {
        Ok(self
            .connection
            .query_row(
                &format!(
                    "SELECT {MESSAGE_FIELDS} {MESSAGES} AND i.kind IN (1, 3) AND e.outbound IS NOT 1
                         AND substr(i.stream, 33, 64) = ?2 AND i.message = ?3"
                ),
                params![channel, sender.encode(), message],
                read,
            )
            .optional()?)
    }
}

pub(super) fn record_outbound(
    connection: &Connection,
    envelope: i64,
    recipient: Option<Device>,
    now: u64,
    body: Body<&str>,
    chat_kind: u8,
    public_chat: bool,
) -> Result<i64> {
    let (kind, target, text) = match &body {
        Body::Chat(text) if chat_kind == 1 && public_chat => {
            let (target, text) = super::channel_routing::split(text);
            (chat_kind, target, text)
        }
        Body::Chat(text) => (
            chat_kind,
            (chat_kind == crate::attachments::KIND)
                .then(|| crate::attachments::chunk(text).map(|(file, _, _)| file))
                .flatten(),
            *text,
        ),
        Body::AgentReply(reply) => (3, None, reply.text),
        Body::Wake { session, text } => (4, Some(*session), *text),
        Body::CancelWake { .. } | Body::ReplyActivity { .. } => return Err(Error::InvalidFrame),
    };
    connection.execute(
        "INSERT INTO inbox (stream, message, sequence, epoch, received, expires, digest, kind, target, body)
         SELECT stream, message, sequence, epoch, ?2, expires, digest, ?3, ?4, ?5
         FROM outbox WHERE id = ?1",
        params![envelope, now.to_be_bytes(), kind, target, text],
    )?;
    let cursor = connection.last_insert_rowid();
    if let Body::AgentReply(reply) = body {
        record_agent_reply(connection, cursor, reply)?;
    }
    connection.execute(
        "INSERT INTO channel_event_addresses (cursor, outbound, recipient) VALUES (?1, 1, ?2)",
        params![cursor, recipient.map(Device::encode)],
    )?;
    Ok(cursor)
}

pub(super) fn record_integration(connection: &Connection, cursor: i64, actor: Id) -> Result<()> {
    connection.execute(
        "INSERT INTO integration_events (cursor, actor) VALUES (?1, ?2)",
        params![cursor, actor],
    )?;
    Ok(())
}

pub(super) fn record_agent_reply(
    connection: &Connection,
    cursor: i64,
    reply: AgentReply<&str>,
) -> Result<()> {
    connection.execute(
        "INSERT INTO agent_replies (cursor, agent, role, in_reply_to, context_digest)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            cursor,
            reply.agent,
            reply.role as u8,
            reply.in_reply_to,
            reply.context_digest
        ],
    )?;
    Ok(())
}

pub(super) fn record_inbound_recipient(
    connection: &Connection,
    cursor: i64,
    recipient: Option<Device>,
) -> Result<()> {
    connection.execute(
        "INSERT INTO channel_event_addresses (cursor, outbound, recipient) VALUES (?1, 0, ?2)",
        params![cursor, recipient.map(Device::encode)],
    )?;
    Ok(())
}

pub(super) fn sole_recipient(bytes: &[u8]) -> Option<Device> {
    let address = inspect_single_recipient_unverified(bytes).ok()??;
    Some(Device {
        account: address.account,
        device: address.device,
    })
}

fn read_event(row: &Row<'_>) -> rusqlite::Result<ChannelEvent> {
    Ok(ChannelEvent {
        cursor: u64::try_from(row.get::<_, i64>("cursor")?)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        message: read(row)?,
        recipient: row
            .get::<_, Option<[u8; 64]>>("recipient")?
            .map(Device::decode),
    })
}

fn read(row: &Row<'_>) -> rusqlite::Result<ChannelMessage> {
    let text = row.get(3)?;
    let kind = row.get::<_, u8>(4)?;
    let body = match kind {
        1 => Body::Chat(text),
        3 => Body::AgentReply(AgentReply {
            agent: row.get(5)?,
            role: AgentRole::try_from(row.get::<_, u8>(6)?)
                .map_err(|_| rusqlite::Error::InvalidQuery)?,
            in_reply_to: row.get(7)?,
            context_digest: row.get(8)?,
            text,
        }),
        2 | 4 => Body::Wake {
            session: row.get(9)?,
            text,
        },
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(ChannelMessage {
        sender: Device::decode(row.get(0)?),
        message: row.get(1)?,
        received_at: u64::from_be_bytes(row.get(2)?),
        body,
        integration: row.get("integration_actor")?,
        responder: if kind == 1 { row.get(9)? } else { None },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_history_stays_inside_its_thread_and_audience() {
        let directory = tempfile::tempdir().unwrap();
        let local = Device {
            account: [1; 32],
            device: [2; 32],
        };
        let peer = Device {
            account: [1; 32],
            device: [3; 32],
        };
        let other = Device {
            account: [1; 32],
            device: [4; 32],
        };
        let channel: Id = [5; 32];
        let store =
            DeliveryStore::open(&directory.path().join("history.db"), &[6; 32], local).unwrap();
        let insert = |message: u8,
                      sender: Device,
                      recipient: Option<Device>,
                      parent: Option<Id>,
                      text: &str| {
            let stream = [channel, sender.account, sender.device, [0; 32]];
            store.connection.execute(
                "INSERT INTO inbox (stream, message, sequence, epoch, received, expires, digest, kind, body)
                 VALUES (?1, ?2, ?3, ?4, ?3, ?4, ?2, ?5, ?6)",
                params![stream.as_flattened(), [message; 32], u64::from(message).to_be_bytes(), [0_u8; 8],
                    if parent.is_some() { 3 } else { 1 }, text],
            ).unwrap();
            let cursor = store.connection.last_insert_rowid();
            store.connection.execute(
                "INSERT INTO channel_event_addresses (cursor, outbound, recipient) VALUES (?1, ?2, ?3)",
                params![cursor, sender == local, recipient.map(Device::encode)],
            ).unwrap();
            if let Some(in_reply_to) = parent {
                record_agent_reply(
                    &store.connection,
                    cursor,
                    AgentReply {
                        agent: [8; 32],
                        role: AgentRole::default(),
                        in_reply_to,
                        context_digest: [9; 32],
                        text,
                    },
                )
                .unwrap();
            }
        };
        let root = [1; 32];
        let first = "Draft ready.\n:howl-plan/v1\n# First draft";
        let second = "Tests added.\n:howl-plan/v1\n# Revised plan";
        insert(1, local, Some(peer), None, "Plan the work");
        insert(2, peer, Some(local), Some(root), first);
        insert(
            3,
            local,
            Some(peer),
            None,
            &format!("{CHAT_REPLY}{}\nAdd tests", hex::encode(root)),
        );
        insert(4, peer, Some(local), Some([3; 32]), second);
        insert(
            5,
            peer,
            None,
            Some(root),
            "Wrong audience.\n:howl-plan/v1\n# Public text",
        );
        insert(
            6,
            other,
            Some(local),
            Some(root),
            "Wrong peer.\n:howl-plan/v1\n# Other DM",
        );
        insert(7, local, Some(peer), None, "Unrelated request");
        insert(8, peer, Some(local), Some([7; 32]), first);
        insert(9, local, None, None, "Public request");
        insert(10, peer, None, Some([9; 32]), first);

        let direct = Some((local, peer));
        let latest =
            serde_json::to_value(store.thread_plans(channel, direct, root, None).unwrap()).unwrap();
        assert_eq!(latest["revisions"].as_array().unwrap().len(), 2);
        assert_eq!(latest["revisions"][0]["update"], "Tests added.");
        assert_eq!(latest["document"]["markdown"], "# Revised plan");
        let old = serde_json::to_value(
            store
                .thread_plans(channel, direct, root, Some([2; 32]))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(old["document"]["markdown"], "# First draft");
        assert!(
            store
                .thread_plans(channel, direct, root, Some([8; 32]))
                .unwrap()
                .document
                .is_none()
        );
        assert!(
            store
                .thread_plans(channel, None, root, None)
                .unwrap()
                .revisions
                .is_empty()
        );
        assert!(
            store
                .thread_plans(channel, Some((local, other)), root, None)
                .unwrap()
                .revisions
                .is_empty()
        );
        assert_eq!(
            store
                .thread_plans(channel, None, [9; 32], None)
                .unwrap()
                .revisions
                .len(),
            1
        );
    }
}
