use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{DeliveryStore, Device, Error, Frame, Id, Result};
use crate::interaction::{chat_reply, peer_request};

#[derive(Clone, Copy)]
pub(crate) struct Thread {
    pub scope: Id,
    pub channel: Id,
    pub peer: Device,
    pub epoch: u64,
    pub origin: Option<Id>,
}

pub(crate) struct Schedule {
    pub github_pull_requests: Option<String>,
    pub id: Id,
    pub seconds: i64,
    pub text: String,
}

pub(crate) struct Input {
    pub github_pull_requests: Option<String>,
    pub id: i64,
    pub message: Id,
    pub shared: Option<Id>,
    pub sender: Id,
    pub source: Source,
    pub text: String,
    pub reply_activity: Option<Id>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Source {
    DirectMessage,
    PeerRequest,
    ChannelMessage,
    ChannelPeerReply,
    Schedule,
    PeerReply,
}

impl Source {
    pub(crate) fn in_channel(self) -> bool {
        matches!(self, Self::ChannelMessage | Self::ChannelPeerReply)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SharedThread<'a> {
    pub name: &'a str,
    pub id: Id,
    pub channel_mentions: bool,
}

#[derive(Clone, Deserialize)]
pub(crate) struct ChannelReplies {
    pub mention: String,
}

fn channel_instruction<'a>(text: &'a str, mention: &str) -> Option<&'a str> {
    let text = chat_reply(text).map_or(text, |(_, message)| message).trim();
    if let Some(ask) = text
        .strip_prefix(":ask")
        .filter(|rest| rest.starts_with(char::is_whitespace))
    {
        let (name, instruction) = ask.trim_start().split_once(char::is_whitespace)?;
        let instruction = instruction.trim_start();
        return (name.strip_prefix('@')?.eq_ignore_ascii_case(mention) && !instruction.is_empty())
            .then_some(instruction);
    }
    super::channel_routing::mentions(text)
        .any(|name| name.eq_ignore_ascii_case(mention))
        .then_some(text)
}

pub(crate) struct Publication {
    pub id: i64,
    pub source: Id,
    pub result: String,
    pub in_channel: bool,
}

#[derive(Clone, Serialize)]
pub(crate) struct Exchange {
    #[serde(skip)]
    pub(crate) id: i64,
    pub(crate) input: String,
    pub(crate) sender: String,
    pub(crate) reply: Option<String>,
}

impl Exchange {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            input: row.get(1)?,
            sender: row.get(2)?,
            reply: row.get(3)?,
        })
    }
}

impl DeliveryStore {
    pub(crate) fn prepare_thread(&self, thread: Thread, include_history: bool) -> Result<()> {
        self.connection.execute(
            "INSERT OR IGNORE INTO ongoing_threads (scope, channel, peer, epoch, cursor)
             VALUES (?1, ?2, ?3, ?4, CASE WHEN ?5 THEN 0 ELSE (SELECT COALESCE(MAX(id), 0) FROM inbox) END)",
            params![
                thread.scope,
                thread.channel,
                thread.peer.encode(),
                thread.epoch.to_be_bytes(),
                include_history
            ],
        )?;
        self.connection.execute(
            "UPDATE ongoing_turns SET finished = 1, input = '', result = CASE
                 WHEN EXISTS (SELECT 1 FROM ongoing_channel_turns WHERE turn = ongoing_turns.id) THEN ''
                 ELSE 'Agent turn interrupted. Send another message to continue.' END
             WHERE scope = ?1 AND finished = 0",
            [thread.scope],
        )?;
        Ok(())
    }

    pub(crate) fn next_ongoing(
        &mut self,
        thread: Thread,
        schedules: &[Schedule],
        shared_thread: Option<SharedThread<'_>>,
        now: i64,
    ) -> Result<Option<Input>> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(input) = take_peer_reply(
            &tx,
            self.local,
            thread,
            (thread.channel, thread.epoch),
            shared_thread.map(|shared| shared.id),
            now,
            false,
        )? {
            tx.commit()?;
            return Ok(Some(input));
        }
        let mut due = None;
        for schedule in schedules {
            tx.execute(
                "INSERT OR IGNORE INTO ongoing_schedules VALUES (?1, ?2, ?3)",
                params![
                    thread.scope,
                    schedule.id,
                    now.saturating_add(schedule.seconds)
                ],
            )?;
            let next = tx.query_row(
                "SELECT due FROM ongoing_schedules WHERE scope = ?1 AND schedule = ?2",
                params![thread.scope, schedule.id],
                |row| row.get::<_, i64>(0),
            )?;
            if next <= now && due.is_none_or(|(previous, _)| next < previous) {
                due = Some((next, schedule));
            }
        }
        let mut github_pull_requests = None;
        let mut shared = None;
        let mut reply_activity = None;
        let sender = thread.origin.unwrap_or(thread.peer.device);
        let selected = if let Some((due, schedule)) = due {
            github_pull_requests.clone_from(&schedule.github_pull_requests);
            let source = Sha256::new()
                .chain_update(b"howl/scheduled-turn/v1\0")
                .chain_update(thread.scope)
                .chain_update(schedule.id)
                .chain_update(due.to_be_bytes())
                .finalize();
            tx.execute(
                "UPDATE ongoing_schedules SET due = ?3 WHERE scope = ?1 AND schedule = ?2",
                params![
                    thread.scope,
                    schedule.id,
                    now.saturating_add(schedule.seconds)
                ],
            )?;
            Some((Id::from(source), schedule.text.clone(), Source::Schedule))
        } else {
            let message = tx.query_row(
                "SELECT i.id, i.message, i.body, e.recipient IS NULL FROM inbox i
                 JOIN channel_event_addresses e ON e.cursor = i.id AND e.outbound = 0
                 LEFT JOIN integration_events g ON g.cursor = i.id
                 WHERE substr(i.stream, 1, 32) = ?3 AND substr(i.stream, 33, 64) = ?4
                   AND i.epoch = ?5 AND i.kind = 1 AND i.body IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM channel_tasks t WHERE t.cursor = i.id)
                   AND (e.recipient = ?2 OR (e.recipient IS NULL AND ?7 IS NOT NULL AND g.actor IS ?6 AND substr(i.body,1,length(?7)) = ?7 AND length(trim(substr(i.body,length(?7)+1))) > 0))
                   AND g.actor IS ?6
                   AND i.id > (SELECT cursor FROM ongoing_threads WHERE scope = ?1)
                 ORDER BY i.id LIMIT 1",
                params![thread.scope, self.local.encode(), thread.channel, thread.peer.encode(), thread.epoch.to_be_bytes(), thread.origin, shared_thread.filter(|shared| shared.channel_mentions).map(|shared| format!("@{} ", shared.name))],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Id>(1)?, row.get::<_, String>(2)?,row.get::<_,bool>(3)?)),
            ).optional()?;
            if let Some((cursor, source, text, channel_post)) = message {
                tx.execute(
                    "UPDATE ongoing_threads SET cursor = ?2 WHERE scope = ?1",
                    params![thread.scope, cursor],
                )?;
                if channel_post {
                    shared = shared_thread.map(|shared| shared.id);
                } else if thread.origin.is_none() {
                    reply_activity = Some(source);
                }
                let text = match chat_reply(&text) {
                    Some((_, message)) => message.to_owned(),
                    None => text,
                };
                let (text, kind) = match peer_request(&text) {
                    Some(message) => (message.to_owned(), Source::PeerRequest),
                    None => (text, Source::DirectMessage),
                };
                (crate::attachments::Attachment::parse(&text).is_none())
                    .then_some((source, text, kind))
            } else {
                None
            }
        };
        let turn = if let Some((message, text, source)) = selected {
            tx.execute(
                "INSERT INTO ongoing_turns (scope, source, scheduled, input) VALUES (?1, ?2, ?3, ?4)",
                params![thread.scope, message, source == Source::Schedule, text],
            )?;
            let id = tx.last_insert_rowid();
            if matches!(source, Source::DirectMessage | Source::PeerRequest)
                && let Some(context) = shared_thread
                && text
                    .strip_prefix("/thread ")
                    .and_then(|body| body.split_once(' '))
                    .is_some_and(|(topic, question)| {
                        topic == context.name && !question.trim().is_empty()
                    })
            {
                shared = Some(context.id);
            }
            tx.execute(
                "INSERT INTO ongoing_turn_context (turn, shared, parent, sender) VALUES (?1, ?2, NULL, ?3)",
                params![id, shared, sender],
            )?;
            Some(Input {
                github_pull_requests,
                id,
                message,
                shared,
                sender,
                source,
                text,
                reply_activity,
            })
        } else {
            None
        };
        tx.commit()?;
        Ok(turn)
    }

    pub(crate) fn finish_ongoing(&self, id: i64, result: &str, successful: bool) -> Result<()> {
        let count = self.connection.execute(
            "UPDATE ongoing_turns SET finished = 1, result = ?2, input = CASE WHEN ?3 THEN input ELSE '' END
             WHERE id = ?1 AND finished = 0",
            params![id, result, successful],
        )?;
        if count != 1 {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub(crate) fn next_channel_turn(
        &mut self,
        thread: Thread,
        rules: &ChannelReplies,
        members: Option<&[Id]>,
        reply_channel: (Id, u64),
        now: i64,
    ) -> Result<Option<Input>> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(input) =
            take_peer_reply(&tx, self.local, thread, reply_channel, None, now, true)?
        {
            tx.commit()?;
            return Ok(Some(input));
        }
        let mut scanned = None;
        let message = {
            let mut statement = tx.prepare(
                "SELECT i.id, i.message, i.body, substr(i.stream, 33, 64), i.target FROM inbox i
                 JOIN channel_event_addresses e ON e.cursor = i.id AND e.outbound = 0 AND e.recipient IS NULL
                 LEFT JOIN integration_events g ON g.cursor = i.id
                 WHERE substr(i.stream, 1, 32) = ?1 AND (?5 OR substr(i.stream, 33, 64) = ?2)
                   AND i.epoch = ?3 AND i.kind = 1 AND i.body IS NOT NULL AND g.actor IS NULL
                   AND NOT EXISTS (SELECT 1 FROM channel_tasks t WHERE t.cursor = i.id)
                   AND i.id > (SELECT cursor FROM ongoing_threads WHERE scope = ?4)
                 ORDER BY i.id LIMIT 128",
            )?;
            let mut rows = statement.query(params![
                thread.channel,
                thread.peer.encode(),
                thread.epoch.to_be_bytes(),
                thread.scope,
                members.is_some()
            ])?;
            let mut selected = None;
            while let Some(row) = rows.next()? {
                scanned = Some(row.get::<_, i64>(0)?);
                let sender = Device::decode(row.get(3)?).device;
                if members.is_some_and(|members| !members.contains(&sender)) {
                    continue;
                }
                let text: String = row.get(2)?;
                if crate::attachments::is_notice(&text)
                    || text.starts_with(crate::agent_catalog::PREFIX)
                {
                    continue;
                }
                let target = row.get::<_, Option<Id>>(4)?;
                let instruction = match target {
                    Some(device) if device == self.local.device => Some(
                        chat_reply(&text)
                            .map_or(text.as_str(), |(_, body)| body)
                            .trim(),
                    ),
                    Some(_) => None,
                    None => channel_instruction(&text, &rules.mention),
                };
                if let Some(instruction) = instruction.filter(|text| !text.is_empty()) {
                    selected = Some((row.get::<_, Id>(1)?, instruction.to_owned(), sender));
                    break;
                }
            }
            selected
        };
        if let Some(cursor) = scanned {
            tx.execute(
                "UPDATE ongoing_threads SET cursor = ?2 WHERE scope = ?1",
                params![thread.scope, cursor],
            )?;
        }
        let Some((message, text, sender)) = message else {
            tx.commit()?;
            return Ok(None);
        };
        tx.execute(
            "INSERT INTO ongoing_turns (scope, source, scheduled, input) VALUES (?1, ?2, 0, ?3)",
            params![thread.scope, message, text],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute("INSERT INTO ongoing_channel_turns VALUES (?1)", [id])?;
        tx.execute(
            "INSERT INTO ongoing_turn_context (turn, sender) VALUES (?1, ?2)",
            params![id, sender],
        )?;
        tx.commit()?;
        Ok(Some(Input {
            github_pull_requests: None,
            id,
            message,
            shared: None,
            sender,
            source: Source::ChannelMessage,
            text,
            reply_activity: Some(message),
        }))
    }

    pub(crate) fn ongoing_history(
        &self,
        scope: Id,
        before: i64,
        shared: Option<Id>,
    ) -> Result<Vec<Exchange>> {
        let mut statement = self.connection.prepare(
            "SELECT id, input, sender, result FROM ongoing_history
             WHERE (scope = ?1 OR ?3 IS NOT NULL) AND shared IS ?3 AND id < ?2
             ORDER BY id DESC LIMIT 8",
        )?;
        let mut history = statement
            .query_map(params![scope, before, shared], Exchange::from_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        history.reverse();
        Ok(history)
    }

    pub(crate) fn ongoing_history_page(
        &self,
        scope: Id,
        shared: Option<Id>,
        after: i64,
        before: i64,
    ) -> Result<Vec<Exchange>> {
        let mut statement = self.connection.prepare(
            "SELECT id, input, sender, result FROM ongoing_history
             WHERE (scope = ?1 OR ?2 IS NOT NULL) AND shared IS ?2 AND id > ?3 AND id < ?4
             ORDER BY id LIMIT 32",
        )?;
        Ok(statement
            .query_map(params![scope, shared, after, before], Exchange::from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub(crate) fn ongoing_checkpoint(
        &self,
        scope: Id,
        shared: Option<Id>,
        before: i64,
    ) -> Result<Option<(i64, String)>> {
        Ok(self
            .connection
            .query_row(
                "SELECT through_turn, summary FROM ongoing_checkpoints
             WHERE audience = ?1 AND is_shared = ?2 AND through_turn < ?3
             ORDER BY through_turn DESC LIMIT 1",
                params![shared.unwrap_or(scope), shared.is_some(), before],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }

    pub(crate) fn save_ongoing_checkpoint(
        &self,
        scope: Id,
        shared: Option<Id>,
        before: i64,
        expected: i64,
        through: i64,
        summary: &str,
    ) -> Result<bool> {
        if through <= expected || through >= before || summary.trim().is_empty() {
            return Ok(false);
        }
        let saved = self.connection.execute(
            "INSERT INTO ongoing_checkpoints(audience, is_shared, through_turn, summary)
             SELECT ?1, ?2, ?3, ?4
             WHERE ?5 = (SELECT coalesce(max(through_turn), 0) FROM ongoing_checkpoints
                         WHERE audience = ?1 AND is_shared = ?2)
               AND EXISTS (SELECT 1 FROM ongoing_history WHERE id = ?3
                           AND (scope = ?6 OR ?7 IS NOT NULL) AND shared IS ?7)
               AND NOT EXISTS (SELECT 1 FROM ongoing_history WHERE id > ?5 AND id <= ?3
                               AND (scope = ?6 OR ?7 IS NOT NULL) AND shared IS ?7 AND finished = 0)",
            params![shared.unwrap_or(scope), shared.is_some(), through, summary, expected, scope, shared],
        )?;
        Ok(saved == 1)
    }

    pub(crate) fn pending_ongoing(&self, scope: Id) -> Result<Option<Publication>> {
        Ok(self.connection.query_row(
            "SELECT t.id, coalesce(p.source,t.source), t.result, EXISTS(SELECT 1 FROM ongoing_channel_turns WHERE turn=t.id) FROM ongoing_turns t LEFT JOIN ongoing_turn_context c ON c.turn=t.id LEFT JOIN ongoing_turns p ON p.id=c.parent WHERE t.scope = ?1 AND t.sent IS NULL AND t.result <> '' ORDER BY t.id LIMIT 1",
            [scope],
            |row| Ok(Publication { id: row.get(0)?, source: row.get(1)?, result: row.get(2)?, in_channel: row.get(3)? }),
        ).optional()?)
    }

    pub(crate) fn peer_pending(&self, scope: Id, now: i64, peer: Option<Id>) -> Result<bool> {
        self.connection.execute(
            "DELETE FROM ongoing_peer_requests WHERE scope = ?1 AND expires <= ?2",
            params![scope, now],
        )?;
        Ok(self.connection.query_row(
            "SELECT COUNT(*) >= 2 OR COALESCE(MAX(peer = ?2), 0) FROM ongoing_peer_requests WHERE scope = ?1",
            params![scope, peer],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn channel_turn_sender(&self, scope: Id, turn: i64) -> Result<Option<Id>> {
        Ok(self
            .connection
            .query_row(
                "SELECT context.sender FROM ongoing_turn_context context
             JOIN ongoing_turns t ON t.id = context.turn
             JOIN ongoing_channel_turns c ON c.turn = t.id
             WHERE t.id = ?1 AND t.scope = ?2 AND t.finished = 0 AND context.parent IS NULL",
                params![turn, scope],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub(crate) fn expect_peer_reply(
        &mut self,
        scope: Id,
        message: Id,
        peer: Id,
        expires: i64,
        turn: i64,
    ) -> Result<()> {
        let tx = self.connection.transaction()?;
        tx.execute(
            "INSERT INTO ongoing_peer_requests VALUES (?1, ?2, ?3, ?4)",
            params![scope, message, peer, expires],
        )?;
        tx.execute(
            "INSERT INTO ongoing_peer_parents VALUES (?1, ?2, ?3)",
            params![scope, message, turn],
        )?;
        tx.commit()?;
        Ok(())
    }
}

fn take_peer_reply(
    tx: &Connection,
    local: Device,
    thread: Thread,
    reply_channel: (Id, u64),
    shared: Option<Id>,
    now: i64,
    in_channel: bool,
) -> Result<Option<Input>> {
    let receipt = tx
        .query_row(
            "SELECT p.message, i.message, i.body, parent.turn, c.shared, p.peer, original.input
         FROM ongoing_peer_requests p
         LEFT JOIN ongoing_peer_parents parent USING(scope,message)
         LEFT JOIN ongoing_turns original ON original.id = parent.turn
         LEFT JOIN ongoing_turn_context c ON c.turn = parent.turn
         JOIN agent_replies a ON a.in_reply_to = p.message
         JOIN inbox i ON i.id = a.cursor AND i.kind = 3 AND i.body IS NOT NULL
         JOIN channel_event_addresses e ON e.cursor = i.id AND e.outbound = 0 AND e.recipient = ?2
         WHERE p.scope = ?1 AND substr(i.stream, 1, 32) = ?3 AND substr(i.stream, 65, 32) = p.peer
           AND i.epoch = ?4 AND p.expires > ?5 AND (c.shared IS NULL OR c.shared = ?6)
           AND (NOT ?7 OR (original.finished = 1 AND NOT EXISTS (
               SELECT 1 FROM ongoing_turns next JOIN ongoing_turn_context ctx ON ctx.turn = next.id
               WHERE ctx.parent = original.id AND next.finished = 0
           )))
         ORDER BY i.id LIMIT 1",
            params![
                thread.scope,
                local.encode(),
                reply_channel.0,
                reply_channel.1.to_be_bytes(),
                now,
                shared,
                in_channel
            ],
            |row| {
                Ok((
                    row.get::<_, Id>(0)?,
                    row.get::<_, Id>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, Option<Id>>(4)?,
                    row.get::<_, Id>(5)?,
                    row.get::<_, Option<String>>(6)?,
                ))
            },
        )
        .optional()?;
    let Some((request, message, reply, parent, shared, sender, question)) = receipt else {
        return Ok(None);
    };
    let text = serde_json::json!({"peer":hex::encode(sender), "reply":reply, "original_question":question}).to_string();
    tx.execute(
        "INSERT INTO ongoing_turns (scope, source, scheduled, input) VALUES (?1, ?2, 0, ?3)",
        params![thread.scope, message, text],
    )?;
    let id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO ongoing_turn_context (turn, shared, parent, sender) VALUES (?1, ?2, ?3, ?4)",
        params![id, shared, parent, sender],
    )?;
    if in_channel {
        tx.execute("INSERT INTO ongoing_channel_turns VALUES (?1)", [id])?;
    }
    tx.execute(
        "DELETE FROM ongoing_peer_requests WHERE scope = ?1 AND message = ?2",
        params![thread.scope, request],
    )?;
    let source = if in_channel {
        Source::ChannelPeerReply
    } else {
        Source::PeerReply
    };
    Ok(Some(Input {
        github_pull_requests: None,
        id,
        message,
        shared,
        sender,
        source,
        text,
        reply_activity: None,
    }))
}

pub(super) fn publication(
    tx: &Connection,
    frame: Frame,
    direct: Option<Device>,
    id: i64,
    reply: howl_envelope::AgentReply<&str>,
) -> Result<Option<Id>> {
    tx.query_row(
        "SELECT t.sent FROM ongoing_turns t JOIN ongoing_threads s ON s.scope = t.scope LEFT JOIN ongoing_turn_context c ON c.turn=t.id LEFT JOIN ongoing_turns p ON p.id=c.parent
         WHERE t.id = ?1 AND coalesce(p.source,t.source) = ?2 AND t.result = ?3
           AND s.channel = ?4 AND s.epoch = ?6
           AND ((?5 IS NULL) = EXISTS (SELECT 1 FROM ongoing_channel_turns WHERE turn = t.id))
           AND (?5 IS NULL OR s.peer = ?5)",
        params![
            id,
            reply.in_reply_to,
            reply.text,
            frame.stream.channel,
            direct.map(Device::encode),
            frame.epoch.to_be_bytes()
        ],
        |row| row.get(0),
    )
    .optional()?
    .ok_or(Error::Conflict)
}

pub(super) fn publish(tx: &Connection, id: i64, message: Id) -> Result<()> {
    tx.execute(
        "UPDATE ongoing_turns SET sent = ?2 WHERE id = ?1",
        params![id, message],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_addressed_channel_message_starts_a_turn() {
        let rules: ChannelReplies =
            serde_json::from_str(r#"{"mention":"grok","broadcast":true}"#).unwrap();
        for text in [
            "A plain update",
            "I emailed dev@grok",
            "Please ask @grokbot",
            ":ask @claude Please ask @grok",
            "Run $fixture\n\n---\n\nAttached skill instructions\n\n### $fixture\n\nAsk @grok",
        ] {
            assert_eq!(channel_instruction(text, &rules.mention), None, "{text}");
        }
        assert_eq!(
            channel_instruction("Can @Grok, help?", &rules.mention),
            Some("Can @Grok, help?")
        );
        assert_eq!(
            channel_instruction(
                ":ask @grok Check the results\nPlease be brief",
                &rules.mention
            ),
            Some("Check the results\nPlease be brief")
        );
    }

    #[test]
    fn public_turns_consume_only_their_assigned_messages_once() {
        let directory = tempfile::tempdir().unwrap();
        let local = Device {
            account: [1; 32],
            device: [2; 32],
        };
        let author = Device {
            account: local.account,
            device: [3; 32],
        };
        let thread = Thread {
            channel: [4; 32],
            scope: [5; 32],
            peer: author,
            epoch: 1,
            origin: None,
        };
        let members = [local.device, author.device, [8; 32]];
        let mut store =
            DeliveryStore::open(&directory.path().join("delivery.db"), &[9; 32], local).unwrap();
        store.prepare_thread(thread, true).unwrap();
        for (id, text, target) in [
            (1u8, "normal channel post", None),
            (2, "for another agent", Some([8; 32])),
            (3, "hey", Some(local.device)),
            (4, "@claude-code check this", None),
        ] {
            let stream = [thread.channel, author.account, author.device, [0; 32]];
            store.connection.execute(
                "INSERT INTO inbox(stream,message,sequence,epoch,received,expires,digest,kind,body,target)
                 VALUES (?1,?2,?3,?4,x'00',x'00',x'00',1,?5,?6)",
                params![stream.as_flattened(), [id; 32], [id], thread.epoch.to_be_bytes(), text, target],
            ).unwrap();
            let cursor = store.connection.last_insert_rowid();
            store
                .connection
                .execute(
                    "INSERT INTO channel_event_addresses VALUES (?1,0,NULL)",
                    [cursor],
                )
                .unwrap();
        }
        let rules = ChannelReplies {
            mention: "claude-code".to_owned(),
        };
        for (id, text) in [(3, "hey"), (4, "@claude-code check this")] {
            let input = store
                .next_channel_turn(
                    thread,
                    &rules,
                    Some(&members),
                    (thread.channel, thread.epoch),
                    1,
                )
                .unwrap()
                .unwrap();
            assert_eq!(input.message, [id; 32]);
            assert_eq!(input.text, text);
            assert_eq!(input.reply_activity, Some([id; 32]));
        }
        assert!(
            store
                .next_channel_turn(
                    thread,
                    &rules,
                    Some(&members),
                    (thread.channel, thread.epoch),
                    1
                )
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn named_channel_peer_reviews_continue_the_original_public_turn() {
        let directory = tempfile::tempdir().unwrap();
        let local = Device {
            account: [1; 32],
            device: [2; 32],
        };
        let author = [3; 32];
        let thread = Thread {
            channel: [4; 32],
            scope: [5; 32],
            peer: local,
            epoch: 1,
            origin: None,
        };
        let source = ([6; 32], 3_u64);
        let original = [7; 32];
        let mut store =
            DeliveryStore::open(&directory.path().join("delivery.db"), &[9; 32], local).unwrap();
        store.prepare_thread(thread, true).unwrap();
        store.connection.execute(
            "INSERT INTO ongoing_turns (id, scope, source, scheduled, input) VALUES (1, ?1, ?2, 0, 'Review this plan')",
            params![thread.scope, original],
        ).unwrap();
        store
            .connection
            .execute("INSERT INTO ongoing_channel_turns VALUES (1)", [])
            .unwrap();
        store
            .connection
            .execute(
                "INSERT INTO ongoing_turn_context(turn,sender) VALUES (1,?1)",
                [author],
            )
            .unwrap();
        assert_eq!(
            store.channel_turn_sender(thread.scope, 1).unwrap(),
            Some(author)
        );
        for (request, peer) in [(10, 20), (11, 21)] {
            store
                .expect_peer_reply(thread.scope, [request; 32], [peer; 32], 50, 1)
                .unwrap();
        }
        assert!(
            store
                .peer_pending(thread.scope, 10, Some([20; 32]))
                .unwrap()
        );
        for (request, sender) in [(10_u8, 22_u8), (10, 20), (11, 21)] {
            let stream = [source.0, local.account, [sender; 32], [0; 32]];
            store.connection.execute(
                "INSERT INTO inbox(stream,message,sequence,epoch,received,expires,digest,kind,body)
                 VALUES (?1,?2,?3,?4,x'00',x'00',x'00',3,'Looks good')",
                params![stream.as_flattened(), [sender; 32], [sender], source.1.to_be_bytes()],
            ).unwrap();
            let cursor = store.connection.last_insert_rowid();
            store
                .connection
                .execute(
                    "INSERT INTO channel_event_addresses VALUES (?1,0,?2)",
                    params![cursor, local.encode()],
                )
                .unwrap();
            store
                .connection
                .execute(
                    "INSERT INTO agent_replies VALUES (?1,?2,1,?3,?4)",
                    params![cursor, [sender; 32], [request; 32], [0_u8; 32]],
                )
                .unwrap();
        }
        let rules = ChannelReplies {
            mention: "helper".to_owned(),
        };
        let members = [local.device, author];
        assert!(
            store
                .next_channel_turn(thread, &rules, Some(&members), source, 10)
                .unwrap()
                .is_none()
        );
        store
            .finish_ongoing(1, "Queued both reviews", true)
            .unwrap();
        publish(&store.connection, 1, [8; 32]).unwrap();
        for peer in [20, 21] {
            let input = store
                .next_channel_turn(thread, &rules, Some(&members), source, 10)
                .unwrap()
                .unwrap();
            assert_eq!(input.sender, [peer; 32]);
            assert!(input.source == Source::ChannelPeerReply);
            assert!(input.text.contains("Review this plan"));
            assert!(
                store
                    .next_channel_turn(thread, &rules, Some(&members), source, 10)
                    .unwrap()
                    .is_none()
            );
            store
                .finish_ongoing(input.id, "Here is the review", true)
                .unwrap();
            let publication = store.pending_ongoing(thread.scope).unwrap().unwrap();
            assert!(publication.in_channel);
            assert_eq!(publication.source, original);
            publish(&store.connection, input.id, [peer + 20; 32]).unwrap();
        }
        assert!(
            store
                .next_channel_turn(thread, &rules, Some(&members), source, 10)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn checkpoints_advance_over_finished_turns_in_their_own_audience() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.db");
        let local = Device {
            account: [1; 32],
            device: [2; 32],
        };
        let first = Thread {
            scope: [3; 32],
            channel: [4; 32],
            peer: local,
            epoch: 1,
            origin: None,
        };
        let second = Thread {
            scope: [5; 32],
            ..first
        };
        let shared = Some(first.scope);
        let store = DeliveryStore::open(&path, &[9; 32], local).unwrap();
        store.prepare_thread(first, false).unwrap();
        store.prepare_thread(second, false).unwrap();
        let mut shared_turns = Vec::new();
        for number in 1..=38u8 {
            let scope = if number % 2 == 0 {
                first.scope
            } else {
                second.scope
            };
            let pending = number == 4;
            store
                .connection
                .execute(
                    "INSERT INTO ongoing_turns(scope, source, scheduled, input, finished, result)
                 VALUES (?1, ?2, 0, ?3, ?4, ?5)",
                    params![
                        scope,
                        [number; 32],
                        number.to_string(),
                        !pending,
                        (!pending).then_some("answered")
                    ],
                )
                .unwrap();
            let id = store.connection.last_insert_rowid();
            if number > 2 {
                store.connection.execute(
                    "INSERT INTO ongoing_turn_context(turn, shared, sender) VALUES (?1, ?2, ?3)",
                    params![id, shared, local.device],
                ).unwrap();
                shared_turns.push(id);
            }
        }
        let page = store
            .ongoing_history_page(first.scope, shared, 0, i64::MAX)
            .unwrap();
        assert_eq!(page.len(), 32);
        assert_eq!(page[0].input, "3");
        assert_eq!(page[1].reply, None);
        assert_eq!(page[31].id, shared_turns[31]);
        let rest = store
            .ongoing_history_page(second.scope, shared, page[31].id, i64::MAX)
            .unwrap();
        assert_eq!(rest.len(), 4);
        assert_eq!(rest[3].input, "38");
        assert_eq!(
            store
                .ongoing_history_page(first.scope, None, 0, i64::MAX)
                .unwrap()[0]
                .input,
            "2"
        );
        let summary = |expected, through, text| {
            store
                .save_ongoing_checkpoint(first.scope, shared, i64::MAX, expected, through, text)
                .unwrap()
        };
        assert!(!summary(
            0,
            shared_turns[2],
            "would swallow a pending question"
        ));
        assert!(!summary(0, 2, "private endpoint"));
        let cut = shared_turns[0];
        assert!(summary(0, cut, "first"));
        assert!(
            store
                .ongoing_checkpoint(first.scope, None, i64::MAX)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .save_ongoing_checkpoint(first.scope, None, i64::MAX, 0, 2, "private")
                .unwrap()
        );
        assert!(
            store
                .ongoing_checkpoint(second.scope, None, i64::MAX)
                .unwrap()
                .is_none()
        );
        store
            .finish_ongoing(shared_turns[1], "later answer", true)
            .unwrap();
        let next = shared_turns[2];
        assert!(summary(cut, next, "second"));
        assert!(!summary(cut, shared_turns[3], "stale writer"));
        assert!(
            !store
                .save_ongoing_checkpoint(
                    first.scope,
                    shared,
                    shared_turns[3],
                    next,
                    shared_turns[3],
                    "future"
                )
                .unwrap()
        );
        drop(store);
        let reopened = DeliveryStore::open(&path, &[9; 32], local).unwrap();
        assert_eq!(
            reopened
                .ongoing_checkpoint(second.scope, shared, next)
                .unwrap(),
            Some((cut, "first".into()))
        );
        assert_eq!(
            reopened
                .ongoing_checkpoint(second.scope, shared, next + 1)
                .unwrap(),
            Some((next, "second".into()))
        );
        assert_eq!(
            reopened
                .ongoing_history_page(first.scope, shared, 0, next)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn due_schedules_survive_restart_and_skip_missed_intervals() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.db");
        let local = Device {
            account: [1; 32],
            device: [2; 32],
        };
        let thread = Thread {
            scope: [3; 32],
            channel: [4; 32],
            peer: Device {
                account: [1; 32],
                device: [5; 32],
            },
            epoch: 1,
            origin: None,
        };
        let schedules = [Schedule {
            github_pull_requests: Some("pallets/click".to_owned()),
            id: [6; 32],
            seconds: 60,
            text: "Check in".into(),
        }];
        let mut store = DeliveryStore::open(&path, &[9; 32], local).unwrap();
        store.prepare_thread(thread, false).unwrap();
        assert!(
            store
                .next_ongoing(thread, &schedules, None, 10)
                .unwrap()
                .is_none()
        );
        drop(store);

        let mut store = DeliveryStore::open(&path, &[9; 32], local).unwrap();
        store.prepare_thread(thread, false).unwrap();
        let turn = store
            .next_ongoing(thread, &schedules, None, 500)
            .unwrap()
            .unwrap();
        assert!(turn.source == Source::Schedule);
        assert_eq!(turn.text, "Check in");
        assert_eq!(turn.github_pull_requests.as_deref(), Some("pallets/click"));
        assert!(
            store
                .next_ongoing(thread, &schedules, None, 500)
                .unwrap()
                .is_none()
        );
        store.finish_ongoing(turn.id, "Checked in", true).unwrap();
        assert_eq!(
            store.pending_ongoing(thread.scope).unwrap().unwrap().result,
            "Checked in"
        );
        assert!(
            store
                .next_ongoing(thread, &schedules, None, 559)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .next_ongoing(thread, &schedules, None, 560)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn delayed_peer_replies_keep_the_original_question_and_audience() {
        let dir = tempfile::tempdir().unwrap();
        let local = Device {
            account: [1; 32],
            device: [2; 32],
        };
        let thread = Thread {
            scope: [3; 32],
            channel: [4; 32],
            peer: local,
            epoch: 1,
            origin: None,
        };
        let shared = [8; 32];
        let mut store = DeliveryStore::open(&dir.path().join("test.db"), &[1; 32], local).unwrap();
        store.prepare_thread(thread, false).unwrap();
        for index in 1..=2u8 {
            let message = [index; 32];
            store.connection.execute("INSERT INTO ongoing_turns(scope,source,scheduled,input,finished,result,sent) VALUES (?1,?2,0,?3,1,'queued',?2)",params![thread.scope,message,format!("question {index}")]).unwrap();
            let parent = store.connection.last_insert_rowid();
            store
                .connection
                .execute(
                    "INSERT INTO ongoing_turn_context(turn,shared,sender) VALUES (?1,?2,?3)",
                    params![parent, shared, local.device],
                )
                .unwrap();
            store
                .expect_peer_reply(
                    thread.scope,
                    [index + 10; 32],
                    [index + 20; 32],
                    100,
                    parent,
                )
                .unwrap();
        }
        for index in [2, 1] {
            let peer = [index + 20; 32];
            let stream = super::super::Stream {
                channel: thread.channel,
                sender: Device {
                    account: local.account,
                    device: peer,
                },
                signing_key: [0; 32],
            }
            .encode();
            store.connection.execute("INSERT INTO inbox(stream,message,sequence,epoch,received,expires,digest,kind,body) VALUES (?1,?2,x'01',?3,x'00',x'00',x'00',3,'answer')",params![stream,[index+30;32],thread.epoch.to_be_bytes()]).unwrap();
            let cursor = store.connection.last_insert_rowid();
            store
                .connection
                .execute(
                    "INSERT INTO channel_event_addresses VALUES (?1,0,?2)",
                    params![cursor, local.encode()],
                )
                .unwrap();
            store
                .connection
                .execute(
                    "INSERT INTO agent_replies VALUES (?1,?2,1,?3,?2)",
                    params![cursor, peer, [index + 10; 32]],
                )
                .unwrap();
            assert!(
                store
                    .next_ongoing(
                        thread,
                        &[],
                        Some(SharedThread {
                            name: "changed",
                            id: [9; 32],
                            channel_mentions: false
                        }),
                        50,
                    )
                    .unwrap()
                    .is_none()
            );
            let input = store
                .next_ongoing(
                    thread,
                    &[],
                    Some(SharedThread {
                        name: "review",
                        id: shared,
                        channel_mentions: false,
                    }),
                    50,
                )
                .unwrap()
                .unwrap();
            assert_eq!(input.sender, peer);
            assert_eq!(input.shared, Some(shared));
            assert!(input.text.contains(&format!("question {index}")));
            store.finish_ongoing(input.id, "answered", true).unwrap();
            let reply = store.pending_ongoing(thread.scope).unwrap().unwrap();
            assert_eq!(reply.source, [index; 32]);
            publish(&store.connection, reply.id, [index + 40; 32]).unwrap();
        }
        assert!(
            store
                .ongoing_history(thread.scope, i64::MAX, None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn integration_messages_stay_in_their_own_conversation() {
        let dir = tempfile::tempdir().unwrap();
        let local = Device {
            account: [1; 32],
            device: [2; 32],
        };
        let owner = Thread {
            scope: [3; 32],
            channel: [4; 32],
            peer: local,
            epoch: 1,
            origin: None,
        };
        let actor = [5_u8; 32];
        let bot = Thread {
            scope: [6; 32],
            origin: Some(actor),
            ..owner
        };
        let mut store = DeliveryStore::open(&dir.path().join("db"), &[9; 32], local).unwrap();
        store.prepare_thread(owner, false).unwrap();
        store.prepare_thread(bot, false).unwrap();
        let stream = super::super::Stream {
            channel: owner.channel,
            sender: local,
            signing_key: [7; 32],
        }
        .encode();
        for (sequence, body, sender) in [
            (1u8, "/steer run change", actor),
            (2, "chat", actor),
            (3, "/cancel run", [8; 32]),
        ] {
            store.connection.execute(
                "INSERT INTO inbox(stream,message,sequence,epoch,received,expires,digest,kind,body)
                 VALUES (?1,?2,?3,?4,x'00',x'00',x'00',1,?5)",
                params![stream,[sequence;32],[sequence],owner.epoch.to_be_bytes(),body],
            ).unwrap();
            let cursor = store.connection.last_insert_rowid();
            store
                .connection
                .execute(
                    "INSERT INTO channel_event_addresses VALUES (?1,0,?2)",
                    params![cursor, local.encode()],
                )
                .unwrap();
            store
                .connection
                .execute(
                    "INSERT INTO integration_events VALUES (?1,?2)",
                    params![cursor, sender],
                )
                .unwrap();
        }
        let read =
            |store: &mut DeliveryStore, thread| store.next_ongoing(thread, &[], None, 10).unwrap();
        assert_eq!(read(&mut store, bot).unwrap().text, "/steer run change");
        assert_eq!(read(&mut store, bot).unwrap().text, "chat");
        assert!(read(&mut store, bot).is_none());
        assert!(read(&mut store, owner).is_none());
    }
}
