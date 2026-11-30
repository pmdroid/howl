mod budget;
mod channel_names;
pub(crate) mod channel_routing;
mod integration_runs;
mod mailbox_outbox;
mod messages;
mod ongoing;
#[cfg(test)]
mod reply_tests;
mod tasks;
pub(crate) use tasks::Pickup;
mod wake;
mod webhook_queue;
pub use budget::{
    ApprovedWake, BudgetError, BudgetLimit, BudgetLimits, ConversationBudget, HumanAction,
    HumanCommand, Turn, WakeApproval, WakeOutcome, WakeTurnError,
};
pub(crate) use channel_names::ChannelName;
pub(crate) use integration_runs::{
    Dispatch as IntegrationDispatch, IntegrationDelivery, IntegrationRun, IntegrationRunDetails,
    IntegrationRunState, IntegrationRunSummary, NewIntegrationRun, run_fingerprint,
    valid_integration_owner,
};
pub(crate) use mailbox_outbox::MAILBOX_OUTBOX_BATCH;
pub use messages::{ChannelEvent, ChannelMessage};
pub(crate) use ongoing::{
    ChannelReplies, Exchange as OngoingExchange, Input as OngoingInput,
    Publication as OngoingPublication, Schedule as OngoingSchedule, SharedThread,
    Source as OngoingSource, Thread as OngoingThread,
};
pub use wake::{WakeClaim, WakeJob, WakeState};
pub(crate) use webhook_queue::{WebhookAttempt, WebhookEventKind, WebhookFilter, WebhookOutcome};

use std::{fs::File, io, ops::RangeInclusive, path::Path, time::Duration};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use howl_envelope::{AgentReply, Body};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{channel::member, discovery::RouteHint};

pub type Id = [u8; 32];

const MAX_FRAME: usize = 77_112;
const ZERO_TIME: [u8; 8] = [0; 8];
const ACK_DOMAIN: &[u8] = b"howl/delivery-ack/v1\0";
pub const ACK_TAG: u8 = 2;
const ACK_BODY: usize = 257;
pub const ACK_LENGTH: usize = ACK_BODY + 64;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Device {
    pub account: Id,
    pub device: Id,
}

impl Device {
    pub(crate) fn encode(self) -> [u8; 64] {
        let mut bytes = [0; 64];
        bytes[..32].copy_from_slice(&self.account);
        bytes[32..].copy_from_slice(&self.device);
        bytes
    }

    fn decode(bytes: [u8; 64]) -> Self {
        Self {
            account: field(&bytes, 0),
            device: field(&bytes, 32),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stream {
    pub channel: Id,
    pub sender: Device,
    pub signing_key: Id,
}

impl Stream {
    fn encode(self) -> [u8; 128] {
        let mut bytes = [0; 128];
        bytes[..32].copy_from_slice(&self.channel);
        bytes[32..96].copy_from_slice(&self.sender.encode());
        bytes[96..].copy_from_slice(&self.signing_key);
        bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame {
    pub stream: Stream,
    pub message: Id,
    pub sequence: u64,
    pub epoch: u64,
    pub created_at: u64,
    pub expires_at: u64,
}

impl Frame {
    fn validate(self, bytes: &[u8]) -> Result<()> {
        if self.epoch == 0 || self.sequence == 0 || bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Err(Error::InvalidFrame);
        }
        if self.expires_at != 0
            && (!matches!(self.expires_at.checked_sub(self.created_at), Some(1..=300)))
        {
            return Err(Error::InvalidFrame);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Payload<'a> {
    Chat(&'a str),
    FileChunk(&'a str),
    Wake { target: Id, text: &'a str },
    CancelWake { wake: Id },
    ReplyActivity { in_reply_to: Id },
    AgentReply(AgentReply<&'a str>),
}

#[derive(Clone, Copy)]
pub struct ApprovedAgentReply<Text> {
    pub execution: Id,
    pub reply: AgentReply<Text>,
    pub conversation_scope: Option<Id>,
}

enum EnqueueTime<'a> {
    Ordinary(u64),
    Integration(u64, IntegrationDelivery),
    Conversation(u64, i64, AgentReply<&'a str>),
    Approved {
        approval: ApprovedAgentReply<&'a str>,
        clock: &'a dyn Fn() -> io::Result<u64>,
    },
}

pub(crate) enum AdmissionTime<'a> {
    Known(u64),
    MailboxHistory(u64),
    NetworkWake(&'a dyn Fn() -> io::Result<u64>),
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("delivery database failed")]
    Database(#[from] rusqlite::Error),
    #[error("delivery storage failed")]
    Io(#[from] io::Error),
    #[error("invalid delivery frame")]
    InvalidFrame,
    #[error("frame conflicts with a previously accepted message or sequence")]
    Conflict,
    #[error("unexpected or retired channel epoch")]
    Epoch,
    #[error("device does not match delivery storage")]
    Device,
    #[error("sender sequence was not reserved")]
    Unreserved,
    #[error("sender sequence is exhausted")]
    SequenceExhausted,
    #[error("wake frame is outside its allowed time window")]
    Expired,
    #[error("wake time has not been established or moved backward")]
    WakeClock,
    #[error("invalid or revoked wake grant generation")]
    WakeGrant,
    #[error("delivery acknowledgment is invalid")]
    Ack,
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Acknowledgment([u8; ACK_LENGTH]);

impl Acknowledgment {
    pub fn from_bytes(bytes: [u8; ACK_LENGTH]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; ACK_LENGTH] {
        &self.0
    }

    pub fn recipient(&self) -> Device {
        Device::decode(field(&self.0, 129))
    }

    fn sign(frame: Frame, recipient: Device, digest: Id, key: &SigningKey) -> Self {
        let mut bytes = [0; ACK_LENGTH];
        bytes[0] = ACK_TAG;
        bytes[1..129].copy_from_slice(&frame.stream.encode());
        bytes[129..193].copy_from_slice(&recipient.encode());
        bytes[193..225].copy_from_slice(&frame.message);
        bytes[225..257].copy_from_slice(&digest);
        let signature = key.sign(&[ACK_DOMAIN, &bytes[..ACK_BODY]].concat());
        bytes[ACK_BODY..].copy_from_slice(&signature.to_bytes());
        Self(bytes)
    }
}

#[derive(Debug)]
pub struct Receipt {
    pub acknowledgment: Acknowledgment,
    pub inserted: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Attempt {
    pub recipient: Device,
    pub frame: Vec<u8>,
    pub route: Option<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Chat {
    pub sender: Device,
    pub message: Id,
    pub received_at: u64,
    pub body: String,
}

#[derive(Debug, Eq, PartialEq)]
pub struct DeliveryStatus {
    pub recipient: Device,
    pub attempts: u32,
    pub acknowledged: bool,
}

pub struct DeliveryStore {
    connection: Connection,
    local: Device,
}

impl DeliveryStore {
    pub fn open(path: &Path, key: &Id, local: Device) -> Result<Self> {
        let mut connection = Connection::open(path)?;
        let encoded_key = sqlcipher_key(key);
        connection.pragma_update(None, "key", as_text(&encoded_key))?;
        connection.busy_timeout(Duration::from_secs(5))?;
        let cipher: String =
            connection.pragma_query_value(None, "cipher_version", |row| row.get(0))?;
        if cipher.is_empty() {
            return Err(Error::Io(io::Error::other("SQLCipher is required")));
        }
        connection.execute_batch(
            "PRAGMA cipher_memory_security = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = FULL;
             PRAGMA secure_delete = ON;",
        )?;
        let journal: String =
            connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        if journal != "wal" {
            return Err(Error::Io(io::Error::other("WAL mode is required")));
        }

        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(include_str!("delivery.sql"))?;
        let schema: u32 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if schema == 0 {
            tx.execute_batch(include_str!("delivery/channel_posts.sql"))?;
        }
        tx.execute_batch(include_str!("delivery/integration_runs.sql"))?;
        tx.execute_batch(include_str!("delivery/ongoing.sql"))?;
        tx.execute_batch(include_str!("delivery/tasks.sql"))?;
        if schema < 2 {
            tx.execute_batch(include_str!("delivery/task_plans.sql"))?;
        }
        tx.execute_batch(include_str!("presence.sql"))?;
        tx.execute_batch(include_str!("delivery/budget.sql"))?;
        tx.execute(
            "INSERT OR IGNORE INTO store(singleton, device) VALUES (1, ?1)",
            [local.encode()],
        )?;
        let stored: [u8; 64] =
            tx.query_row("SELECT device FROM store WHERE singleton = 1", [], |row| {
                row.get(0)
            })?;
        if stored != local.encode() {
            return Err(Error::Device);
        }
        tx.commit()?;

        Ok(Self { connection, local })
    }

    pub(crate) fn import_hint(&self, hint: &RouteHint) -> Result<bool> {
        let changed = self.connection.execute(
            "INSERT INTO peer_hints (device, issued, hint) VALUES (?1, ?2, ?3)
             ON CONFLICT(device) DO UPDATE SET issued = excluded.issued, hint = excluded.hint
             WHERE peer_hints.issued < excluded.issued OR peer_hints.hint = excluded.hint",
            params![hint.device(), hint.issued(), hint.as_bytes()],
        )?;
        Ok(changed > 0)
    }

    pub(crate) fn peer_hint(&self, device: &Id) -> Result<Option<RouteHint>> {
        let bytes = self
            .connection
            .query_row(
                "SELECT hint FROM peer_hints WHERE device = ?1",
                [device],
                |row| row.get(0),
            )
            .optional()?;
        Ok(bytes.map(RouteHint::from_bytes))
    }

    pub(crate) fn import_routes(&self, device: &Id, signed: &[u8]) -> Result<bool> {
        let changed = self.connection.execute(
            "INSERT INTO peer_route_sets (device, issued, payload) VALUES (?1, ?2, ?3)
             ON CONFLICT(device) DO UPDATE SET issued = excluded.issued, payload = excluded.payload
             WHERE peer_route_sets.issued < excluded.issued OR peer_route_sets.payload = excluded.payload",
            params![device, &signed[65..73], signed],
        )?;
        Ok(changed > 0)
    }

    pub(crate) fn peer_routes(&self, device: &Id) -> Result<Option<Vec<u8>>> {
        Ok(self
            .connection
            .query_row(
                "SELECT payload FROM peer_route_sets WHERE device = ?1",
                [device],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn presence(&mut self) -> crate::presence::Presence<'_> {
        crate::presence::Presence::new(&mut self.connection)
    }

    pub fn set_epoch(&mut self, channel: Id, epoch: u64) -> Result<()> {
        if epoch == 0 {
            return Err(Error::Epoch);
        }
        let changed = self.connection.execute(
            "INSERT INTO channels VALUES (?1, ?2)
             ON CONFLICT (channel) DO UPDATE SET epoch = excluded.epoch WHERE epoch <= excluded.epoch",
            params![channel, epoch.to_be_bytes()],
        )?;
        if changed == 0 {
            return Err(Error::Epoch);
        }
        Ok(())
    }

    pub fn reserve_sequence(&mut self, stream: Stream) -> Result<u64> {
        if stream.sender != self.local {
            return Err(Error::Device);
        }
        let stream = stream.encode();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let last: Option<[u8; 8]> = tx
            .query_row(
                "SELECT last FROM sequences WHERE stream = ?1",
                [stream],
                |row| row.get(0),
            )
            .optional()?;
        let sequence = u64::from_be_bytes(last.unwrap_or(ZERO_TIME))
            .checked_add(1)
            .ok_or(Error::SequenceExhausted)?;
        tx.execute(
            "INSERT INTO sequences VALUES (?1, ?2)
             ON CONFLICT (stream) DO UPDATE SET last = excluded.last",
            params![stream, sequence.to_be_bytes()],
        )?;
        tx.commit()?;
        Ok(sequence)
    }

    pub fn enqueue(
        &mut self,
        frame: Frame,
        bytes: &[u8],
        recipients: &[Device],
        now: u64,
    ) -> Result<()> {
        self.enqueue_frames(
            frame,
            bytes,
            recipients,
            EnqueueTime::Ordinary(now),
            None,
            None,
        )
        .map(|_| ())
    }

    pub fn enqueue_routed(
        &mut self,
        frame: Frame,
        bytes: &[u8],
        recipient: Device,
        route: &str,
        now: u64,
    ) -> Result<()> {
        self.enqueue_routed_message(frame, bytes, recipient, route, now, None)
    }

    pub(crate) fn enqueue_routed_message(
        &mut self,
        frame: Frame,
        bytes: &[u8],
        recipient: Device,
        route: &str,
        now: u64,
        body: Option<Body<&str>>,
    ) -> Result<()> {
        if route.is_empty() || route.len() > 64 {
            return Err(Error::InvalidFrame);
        }
        self.enqueue_frames(
            frame,
            bytes,
            &[recipient],
            EnqueueTime::Ordinary(now),
            Some(route),
            body,
        )
        .map(|_| ())
    }

    pub(crate) fn enqueue_integration(
        &mut self,
        frame: Frame,
        bytes: &[u8],
        recipients: &[Device],
        body: Body<&str>,
        now: u64,
        attribution: IntegrationDelivery,
    ) -> Result<Id> {
        self.enqueue_frames(
            frame,
            bytes,
            recipients,
            EnqueueTime::Integration(now, attribution),
            None,
            Some(body),
        )
    }

    pub(crate) fn enqueue_channel_message(
        &mut self,
        frame: Frame,
        bytes: &[u8],
        recipients: &[Device],
        body: Body<&str>,
        now: u64,
    ) -> Result<()> {
        self.enqueue_frames(
            frame,
            bytes,
            recipients,
            EnqueueTime::Ordinary(now),
            None,
            Some(body),
        )?;
        Ok(())
    }

    pub(crate) fn enqueue_agent_reply(
        &mut self,
        frame: Frame,
        bytes: &[u8],
        recipient: Device,
        route: &str,
        fresh_clock: impl Fn() -> io::Result<u64>,
        approved: ApprovedAgentReply<&str>,
    ) -> Result<()> {
        if route.is_empty() || route.len() > 64 || frame.expires_at != 0 {
            return Err(Error::InvalidFrame);
        }
        self.enqueue_frames(
            frame,
            bytes,
            &[recipient],
            EnqueueTime::Approved {
                approval: approved,
                clock: &fresh_clock,
            },
            Some(route),
            Some(Body::AgentReply(approved.reply)),
        )
        .map(|_| ())
    }

    pub(crate) fn enqueue_ongoing_reply(
        &mut self,
        frame: Frame,
        bytes: &[u8],
        recipients: &[Device],
        route: Option<&str>,
        turn: i64,
        reply: AgentReply<&str>,
    ) -> Result<Id> {
        self.enqueue_frames(
            frame,
            bytes,
            recipients,
            EnqueueTime::Conversation(frame.created_at, turn, reply),
            route,
            Some(Body::AgentReply(reply)),
        )
    }

    fn enqueue_frames(
        &mut self,
        frame: Frame,
        bytes: &[u8],
        recipients: &[Device],
        time: EnqueueTime<'_>,
        route: Option<&str>,
        body: Option<Body<&str>>,
    ) -> Result<Id> {
        frame.validate(bytes)?;
        if frame.stream.sender != self.local {
            return Err(Error::Device);
        }
        if let EnqueueTime::Ordinary(now) | EnqueueTime::Integration(now, _) = &time
            && frame.expires_at != 0
            && *now >= frame.expires_at
        {
            return Err(Error::Expired);
        }
        if recipients.is_empty() || recipients.len() > 64 {
            return Err(Error::InvalidFrame);
        }
        let mut recipients = recipients.to_vec();
        recipients.sort_unstable();
        if recipients.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::InvalidFrame);
        }

        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_epoch(&tx, frame)?;
        let (now, approved, integration, ongoing) = match time {
            EnqueueTime::Ordinary(now) => (now, None, None, None),
            EnqueueTime::Conversation(now, turn, reply) => {
                if route.is_some() && recipients.len() != 1 {
                    return Err(Error::InvalidFrame);
                }
                if let Some(message) =
                    ongoing::publication(&tx, frame, route.map(|_| recipients[0]), turn, reply)?
                {
                    return Ok(message);
                }
                (now, None, None, Some(turn))
            }
            EnqueueTime::Integration(now, attribution) => {
                if let Some(dispatch) = attribution.dispatch
                    && let (_, Some(message)) =
                        integration_runs::dispatch_status(&tx, dispatch, now)?
                {
                    return Ok(message);
                }
                (now, None, Some(attribution), None)
            }
            EnqueueTime::Approved { approval, clock } => {
                let now = clock()?;
                wake::record_wake_time(&tx, now)?;
                (now, Some(approval), None, None)
            }
        };
        let reply_cursor = match approved {
            Some(approval) => match approved_reply_cursor(&tx, frame, recipients[0], approval, now)
            {
                Ok(cursor) => Some(cursor),
                Err(Error::WakeGrant) => {
                    tx.commit()?;
                    return Err(Error::WakeGrant);
                }
                Err(error) => return Err(error),
            },
            None => None,
        };
        let stream = frame.stream.encode();
        let sequence = frame.sequence.to_be_bytes();
        let reserved = tx
            .query_row(
                "SELECT last >= ?2 FROM sequences WHERE stream = ?1",
                params![stream, sequence],
                |row| row.get::<_, bool>(0),
            )
            .optional()?;
        if reserved != Some(true) {
            return Err(Error::Unreserved);
        }
        let digest: Id = Sha256::digest(bytes).into();
        let changed = tx.execute(
            "INSERT INTO outbox (stream, message, sequence, epoch, expires, digest, frame)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT DO NOTHING",
            params![
                stream,
                frame.message,
                sequence,
                frame.epoch.to_be_bytes(),
                frame.expires_at.to_be_bytes(),
                digest,
                bytes,
            ],
        )?;
        let row = if changed == 0 {
            let existing = tx.query_row(
                "SELECT id, digest FROM outbox
                 WHERE stream = ?1 AND message = ?2 AND sequence = ?3 AND epoch = ?4 AND expires = ?5",
                params![stream, frame.message, sequence, frame.epoch.to_be_bytes(), frame.expires_at.to_be_bytes()],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Id>(1)?)),
            ).optional()?;
            let Some((id, saved_digest)) = existing else {
                return Err(Error::Conflict);
            };
            let mut statement =
                tx.prepare("SELECT device FROM recipients WHERE envelope = ?1 ORDER BY device")?;
            let saved = statement
                .query_map([id], |row| row.get::<_, [u8; 64]>(0))?
                .map(|device| device.map(Device::decode))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            if digest != saved_digest || recipients != saved {
                return Err(Error::Conflict);
            }
            id
        } else {
            let row = tx.last_insert_rowid();
            for recipient in &recipients {
                tx.execute(
                    "INSERT INTO recipients (envelope, device, due) VALUES (?1, ?2, ?3)",
                    params![row, recipient.encode(), now.to_be_bytes()],
                )?;
            }
            row
        };
        if let (Some(approved), Some(cursor)) = (approved, reply_cursor) {
            let added = tx.execute(
                "INSERT INTO wake_replies (cursor, envelope) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
                params![cursor, row],
            )?;
            if added == 0
                && !tx.query_row(
                    "SELECT envelope = ?2 FROM wake_replies WHERE cursor = ?1",
                    params![cursor, row],
                    |row| row.get::<_, bool>(0),
                )?
            {
                return Err(Error::Conflict);
            }
            finish_reply(&tx, cursor, approved.execution)?;
        }
        if let Some(route) = route {
            tx.execute(
                "INSERT INTO peer_routes (device, address) VALUES (?1, ?2)
                 ON CONFLICT(device) DO UPDATE SET address = excluded.address",
                params![recipients[0].encode(), route],
            )?;
        }
        if changed != 0
            && let Some(body) = body
        {
            let recipient = (recipients.len() == 1 && (route.is_some() || integration.is_some()))
                .then_some(recipients[0]);
            let channel_text = match &body {
                Body::Chat(text) if recipient.is_none() && integration.is_none() => Some(*text),
                _ => None,
            };
            let name = channel_text.and_then(|text| ChannelName::decode(text, now));
            let responder =
                channel_text.and_then(|text| channel_routing::Responder::decode(text, now));
            let chat_kind = if name.is_some() {
                7
            } else if channel_text.is_some_and(member::is_invitation) {
                8
            } else if responder.is_some() {
                9
            } else if integration.is_none()
                && matches!(&body, Body::Chat(text) if crate::attachments::chunk(text).is_some())
            {
                crate::attachments::KIND
            } else {
                1
            };
            let cursor = messages::record_outbound(
                &tx,
                row,
                recipient,
                now,
                body,
                chat_kind,
                channel_text.is_some(),
            )?;
            if let Some(scope) = approved.and_then(|approval| approval.conversation_scope)
                && let Some(wake_cursor) = reply_cursor
            {
                tx.execute(
                    "INSERT INTO conversation_turns (wake_cursor, reply_cursor, scope, instruction)
                     SELECT id, ?2, ?3, body FROM inbox WHERE id = ?1",
                    params![wake_cursor, cursor, scope],
                )?;
            }
            if let Some(integration) = integration {
                messages::record_integration(&tx, cursor, integration.actor)?;
            } else if let Some(name) = name {
                channel_names::record(&tx, frame.stream.channel, frame.epoch, &name)?;
            } else if let Some(responder) = responder {
                channel_routing::record(&tx, frame.stream.channel, frame.epoch, &responder)?;
            } else if chat_kind == 1
                && let Some(text) = channel_text
            {
                tasks::record(&tx, cursor, frame.message, text)?;
            }
        }
        if let Some(dispatch) = integration.and_then(|attribution| attribution.dispatch) {
            integration_runs::link_dispatch(&tx, dispatch, frame, row, now)?;
        }
        if let Some(turn) = ongoing {
            ongoing::publish(&tx, turn, frame.message)?;
        }
        tx.commit()?;
        Ok(frame.message)
    }

    pub fn claim_due(
        &mut self,
        channel: Option<Id>,
        now: u64,
        limit: usize,
    ) -> Result<Vec<Attempt>> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let activity = [howl_envelope::Intent::ReplyActivity as u8];
        tx.execute(
            "DELETE FROM recipients WHERE envelope IN (
                 SELECT id FROM outbox WHERE expires <> X'0000000000000000' AND expires <= ?1
                     AND frame IS NOT NULL AND substr(frame, 2, 1) = ?2
             )",
            params![now.to_be_bytes(), activity],
        )?;
        tx.execute(
            "UPDATE outbox SET frame = NULL WHERE expires <> X'0000000000000000' AND expires <= ?1
                 AND frame IS NOT NULL AND substr(frame, 2, 1) = ?2",
            params![now.to_be_bytes(), activity],
        )?;
        tx.execute(
            "UPDATE inbox SET frame = NULL WHERE kind = 6 AND expires <= ?1 AND frame IS NOT NULL
                 AND NOT EXISTS (SELECT 1 FROM conflicts WHERE inbox_id = inbox.id)",
            [now.to_be_bytes()],
        )?;
        let due = {
            let mut statement = tx.prepare(
                "SELECT o.id, r.device, o.frame, r.attempt, p.address FROM recipients r
                 JOIN outbox o ON o.id = r.envelope
                 JOIN channels c ON c.channel = substr(o.stream, 1, 32) AND c.epoch = o.epoch
                 LEFT JOIN peer_routes p ON p.device = r.device
                 WHERE (?1 IS NULL OR c.channel = ?1) AND r.acknowledged = 0 AND r.due <= ?2
                 AND o.frame IS NOT NULL AND (o.expires = ?3 OR o.expires > ?2)
                 ORDER BY substr(o.frame, 2, 1) IN (?5, ?6), r.due, o.id, r.device LIMIT ?4",
            )?;
            statement
                .query_map(
                    params![
                        channel,
                        now.to_be_bytes(),
                        ZERO_TIME,
                        limit.min(256) as u32,
                        [howl_envelope::Intent::FileChunk as u8],
                        [howl_envelope::Intent::ChannelFileChunk as u8]
                    ],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, [u8; 64]>(1)?,
                            row.get::<_, Vec<u8>>(2)?,
                            row.get::<_, u32>(3)?,
                            row.get::<_, Option<String>>(4)?,
                        ))
                    },
                )?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut messages = Vec::with_capacity(due.len());
        for (id, device, bytes, attempt, route) in due {
            let interval = 1_u64 << attempt.min(8);
            let jitter = getrandom::u64().map_err(io::Error::other)? % interval;
            let due = now.checked_add(interval + jitter).map(u64::to_be_bytes);
            tx.execute(
                "UPDATE recipients SET due = ?1, attempt = ?2 WHERE envelope = ?3 AND device = ?4",
                params![due, attempt.saturating_add(1), id, device],
            )?;
            messages.push(Attempt {
                recipient: Device::decode(device),
                frame: bytes,
                route,
            });
        }
        tx.commit()?;
        Ok(messages)
    }

    pub fn apply_ack(
        &mut self,
        ack: &Acknowledgment,
        authenticated_recipient: Device,
        key: &VerifyingKey,
    ) -> Result<()> {
        if ack.0[0] != ACK_TAG || ack.recipient() != authenticated_recipient {
            return Err(Error::Ack);
        }
        key.verify_strict(
            &[ACK_DOMAIN, &ack.0[..ACK_BODY]].concat(),
            &Signature::from_bytes(&field(&ack.0, ACK_BODY)),
        )
        .map_err(|_| Error::Ack)?;
        let stream: [u8; 128] = field(&ack.0, 1);
        let message: Id = field(&ack.0, 193);
        let digest: Id = field(&ack.0, 225);
        let changed = self.connection.execute(
            "UPDATE recipients SET acknowledged = 1, due = NULL
             WHERE device = ?1 AND envelope =
                 (SELECT id FROM outbox WHERE stream = ?2 AND message = ?3 AND digest = ?4)",
            params![authenticated_recipient.encode(), stream, message, digest],
        )?;
        if changed == 0 {
            return Err(Error::Ack);
        }
        Ok(())
    }

    pub fn delivery_status(&self, stream: Stream, message: Id) -> Result<Vec<DeliveryStatus>> {
        let mut statement = self.connection.prepare(
            "SELECT r.device, r.attempt, r.acknowledged FROM recipients r JOIN outbox o ON o.id = r.envelope
             WHERE o.stream = ?1 AND o.message = ?2 ORDER BY r.device",
        )?;
        Ok(statement
            .query_map(params![stream.encode(), message], |row| {
                Ok(DeliveryStatus {
                    recipient: Device::decode(row.get(0)?),
                    attempts: row.get(1)?,
                    acknowledged: row.get(2)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn chat_history(&self, channel: Id, limit: usize) -> Result<Vec<Chat>> {
        let mut statement = self.connection.prepare(
            "SELECT substr(stream, 33, 64), message, received, body FROM inbox
             WHERE substr(stream, 1, 32) = ?1 AND kind = 1 AND body IS NOT NULL
             AND NOT EXISTS (
                 SELECT 1 FROM channel_event_addresses WHERE cursor = inbox.id AND outbound = 1
             )
             ORDER BY received DESC, id DESC LIMIT ?2",
        )?;
        Ok(statement
            .query_map(params![channel, limit.min(256) as u32], |row| {
                Ok(Chat {
                    sender: Device::decode(row.get(0)?),
                    message: row.get(1)?,
                    received_at: u64::from_be_bytes(row.get(2)?),
                    body: row.get(3)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn establish_wake_time(&self, trusted_now: u64) -> Result<()> {
        let changed = self.connection.execute(
            "UPDATE store SET wake_clock = ?1 WHERE wake_clock IS NULL OR wake_clock <= ?1",
            [trusted_now.to_be_bytes()],
        )?;
        if changed == 0 {
            return Err(Error::WakeClock);
        }
        Ok(())
    }

    pub fn observe_wake_time(&self, now: u64) -> Result<()> {
        wake::record_wake_time(&self.connection, now)
    }

    pub fn accept_authenticated(
        &mut self,
        frame: Frame,
        bytes: &[u8],
        payload: Payload<'_>,
        now: u64,
        local_signer: &SigningKey,
    ) -> Result<Receipt> {
        self.accept_payload(
            frame,
            bytes,
            payload,
            AdmissionTime::Known(now),
            None,
            local_signer,
        )
    }

    #[cfg(test)]
    pub(crate) fn accept_network_wake(
        &mut self,
        frame: Frame,
        bytes: &[u8],
        payload: Payload<'_>,
        fresh_clock: impl Fn() -> io::Result<u64>,
        local_signer: &SigningKey,
    ) -> Result<Receipt> {
        self.accept_payload(
            frame,
            bytes,
            payload,
            AdmissionTime::NetworkWake(&fresh_clock),
            None,
            local_signer,
        )
    }

    pub(crate) fn accept_payload(
        &mut self,
        frame: Frame,
        bytes: &[u8],
        payload: Payload<'_>,
        time: AdmissionTime<'_>,
        integration: Option<Id>,
        local_signer: &SigningKey,
    ) -> Result<Receipt> {
        frame.validate(bytes)?;
        let (kind, target, body, agent_reply) = match payload {
            Payload::Chat(body)
                if frame.expires_at == 0 && !body.is_empty() && body.len() <= 65_536 =>
            {
                (1, None, body, None)
            }
            Payload::FileChunk(body) if integration.is_none() && frame.expires_at == 0 => {
                let (file, _, _) = crate::attachments::chunk(body).ok_or(Error::InvalidFrame)?;
                (crate::attachments::KIND, Some(file), body, None)
            }
            Payload::Wake { target, text } if frame.expires_at != 0 && text.len() <= 65_504 => {
                let kind = if matches!(time, AdmissionTime::MailboxHistory(_)) {
                    4
                } else {
                    2
                };
                (kind, Some(target), text, None)
            }
            Payload::CancelWake { wake } if frame.expires_at == 0 => (5, Some(wake), "", None),
            Payload::ReplyActivity { in_reply_to }
                if integration.is_none()
                    && matches!(time, AdmissionTime::Known(now) if now < frame.expires_at)
                    && matches!(
                        frame.expires_at.checked_sub(frame.created_at),
                        Some(1..=howl_envelope::REPLY_ACTIVITY_TTL)
                    ) =>
            {
                (6, Some(in_reply_to), "", None)
            }
            Payload::AgentReply(reply)
                if frame.expires_at == 0
                    && !reply.text.is_empty()
                    && reply.text.len() <= 65_435
                    && reply.agent == reply.role.agent_id(&frame.stream.sender.device) =>
            {
                (3, None, reply.text, Some(reply))
            }
            _ => return Err(Error::InvalidFrame),
        };
        if kind == 2
            && let AdmissionTime::Known(now) = time
        {
            self.observe_wake_time(now)?;
            if expired_wake(frame, now) {
                return Err(Error::Expired);
            }
        }

        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_epoch(&tx, frame)?;
        let now = match time {
            AdmissionTime::Known(now) => {
                if kind == 2 {
                    let current: bool = tx.query_row(
                        "SELECT wake_clock <= ?1 FROM store WHERE singleton = 1",
                        [now.to_be_bytes()],
                        |row| row.get(0),
                    )?;
                    if !current {
                        return Err(Error::WakeClock);
                    }
                }
                now
            }
            AdmissionTime::MailboxHistory(now) => now,
            AdmissionTime::NetworkWake(clock) => {
                let target = target.ok_or(Error::InvalidFrame)?;
                let now = clock()?;
                wake::record_wake_time(&tx, now)?;
                if expired_wake(frame, now) {
                    tx.commit()?;
                    return Err(Error::Expired);
                }
                if wake::grant_generation(&tx, frame.stream.channel, frame.stream.sender, target)?
                    .is_none()
                {
                    tx.commit()?;
                    return Err(Error::WakeGrant);
                }
                now
            }
        };
        let stream = frame.stream.encode();
        let sequence = frame.sequence.to_be_bytes();
        let digest: Id = Sha256::digest(bytes).into();
        let matches = {
            let mut statement = tx.prepare(
                "SELECT id, digest, stream = ?1 AND message = ?3 AND sequence = ?4
                        AND epoch = ?5 AND expires = ?6
                 FROM inbox WHERE (substr(stream, 1, 96) = ?2 AND message = ?3)
                                OR (stream = ?1 AND sequence = ?4)",
            )?;
            statement
                .query_map(
                    params![
                        stream,
                        &stream[..96],
                        frame.message,
                        sequence,
                        frame.epoch.to_be_bytes(),
                        frame.expires_at.to_be_bytes()
                    ],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, Id>(1)?,
                            row.get::<_, bool>(2)?,
                        ))
                    },
                )?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let inserted = matches.is_empty();
        let mut conflict = false;
        for (id, previous, exact) in matches {
            if !exact || previous != digest {
                tx.execute(
                    "INSERT OR IGNORE INTO conflicts VALUES (?1, ?2, ?3)",
                    params![id, digest, bytes],
                )?;
                conflict = true;
            }
        }
        if inserted {
            let recipient = (kind != 6)
                .then(|| messages::sole_recipient(bytes))
                .flatten();
            let public_chat = kind == 1 && recipient.is_none() && integration.is_none();
            let name = public_chat
                .then(|| ChannelName::decode(body, now))
                .flatten();
            let responder = public_chat
                .then(|| channel_routing::Responder::decode(body, now))
                .flatten();
            let kind = if name.is_some() {
                7
            } else if public_chat && member::is_invitation(body) {
                8
            } else if responder.is_some() {
                9
            } else {
                kind
            };
            let (target, body) = if kind == 1 && public_chat {
                let (responder, text) = channel_routing::split(body);
                (responder, text)
            } else {
                (target, body)
            };
            tx.execute(
                "INSERT INTO inbox (stream, message, sequence, epoch, received, expires, digest, frame, kind, target, body)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    stream, frame.message, sequence, frame.epoch.to_be_bytes(), now.to_be_bytes(),
                    frame.expires_at.to_be_bytes(), digest, bytes, kind, target, (kind != 6).then_some(body),
                ],
            )?;
            let cursor = tx.last_insert_rowid();
            if kind != 6 {
                messages::record_inbound_recipient(
                    &tx,
                    cursor,
                    recipient.filter(|recipient| *recipient == self.local),
                )?;
            }
            if let Some(integration) = integration {
                messages::record_integration(&tx, cursor, integration)?;
            }
            if let Some(name) = name {
                channel_names::record(&tx, frame.stream.channel, frame.epoch, &name)?;
            } else if let Some(responder) = responder {
                channel_routing::record(&tx, frame.stream.channel, frame.epoch, &responder)?;
            } else if kind == 1 {
                if integration.is_none() {
                    tasks::record(&tx, cursor, frame.message, body)?;
                }
                tx.execute(
                    "INSERT INTO chat_search (rowid, body) VALUES (?1, ?2)",
                    params![cursor, body],
                )?;
            } else if let Some(reply) = agent_reply {
                messages::record_agent_reply(&tx, cursor, reply)?;
                integration_runs::record_reply(&tx, frame, reply, now)?;
            } else if kind == 2 {
                let cancelled = tx.query_row(
                    "SELECT EXISTS (
                        SELECT 1 FROM peer_wake_cancellations
                        WHERE channel = ?1 AND sender = ?2 AND wake = ?3 AND valid_through >= ?4
                    )",
                    params![
                        frame.stream.channel,
                        frame.stream.sender.encode(),
                        frame.message,
                        now.to_be_bytes(),
                    ],
                    |row| row.get::<_, bool>(0),
                )?;
                tx.execute(
                    "INSERT INTO wake_queue (cursor, generation, state)
                     SELECT ?1, generation, ?4 FROM wake_targets WHERE channel = ?2 AND target = ?3 AND status = 1",
                    params![cursor, frame.stream.channel, target, if cancelled { 4 } else { 0 }],
                )?;
            } else if kind == 5 {
                wake::record_peer_cancel(&tx, frame, target.ok_or(Error::InvalidFrame)?, now)?;
            }
        }
        tx.commit()?;

        if conflict {
            return Err(Error::Conflict);
        }
        Ok(Receipt {
            acknowledgment: Acknowledgment::sign(frame, self.local, digest, local_signer),
            inserted,
        })
    }

    pub fn gaps(
        &self,
        stream: Stream,
        first_expected: u64,
        limit: usize,
    ) -> Result<Vec<RangeInclusive<u64>>> {
        let mut wanted = first_expected.max(1);
        let mut ranges = Vec::new();
        let mut statement = self.connection.prepare(
            "SELECT sequence FROM inbox WHERE stream = ?1 AND sequence >= ?2 ORDER BY sequence",
        )?;
        let sequences = statement
            .query_map(params![stream.encode(), wanted.to_be_bytes()], |row| {
                row.get::<_, [u8; 8]>(0).map(u64::from_be_bytes)
            })?;
        for sequence in sequences {
            if ranges.len() == limit.min(256) {
                break;
            }
            let sequence = sequence?;
            if sequence > wanted {
                ranges.push(wanted..=sequence - 1);
            }
            let Some(next) = sequence.checked_add(1) else {
                break;
            };
            wanted = next;
        }
        Ok(ranges)
    }

    pub fn search_chat(&self, channel: Id, query: &str, limit: usize) -> Result<Vec<String>> {
        let mut statement = self.connection.prepare(
            "SELECT i.body FROM chat_search JOIN inbox i ON i.id = chat_search.rowid
             WHERE chat_search MATCH ?1 AND substr(i.stream, 1, 32) = ?2
             ORDER BY i.received DESC, i.id DESC LIMIT ?3",
        )?;
        Ok(statement
            .query_map(params![query, channel, limit.min(256) as u32], |row| {
                row.get(0)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn prune(&mut self, channel: Id, chat_before: u64, now: u64) -> Result<()> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let epoch: [u8; 8] = tx
            .query_row(
                "SELECT epoch FROM channels WHERE channel = ?1",
                [channel],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(Error::Epoch)?;
        let old_chat = chat_before.to_be_bytes();
        let now = now.to_be_bytes();
        tx.execute(
            "DELETE FROM chat_search WHERE rowid IN (
               SELECT id FROM inbox WHERE substr(stream, 1, 32) = ?1 AND kind = 1 AND received < ?2
             )",
            params![channel, old_chat],
        )?;
        tx.execute(
            "DELETE FROM conversation_turns WHERE reply_cursor IN (
                SELECT id FROM inbox WHERE substr(stream, 1, 32) = ?1 AND (received < ?2 OR epoch < ?3)
             )",
            params![channel, old_chat, epoch],
        )?;
        tx.execute(
            "UPDATE inbox SET body = NULL WHERE substr(stream, 1, 32) = ?1
             AND ((kind IN (1, 3, 4, ?5) AND received < ?2) OR (kind = 2 AND (epoch < ?3 OR expires <= ?4)))",
            params![channel, old_chat, epoch, now, crate::attachments::KIND],
        )?;
        tx.execute(
            "UPDATE inbox SET frame = NULL WHERE substr(stream, 1, 32) = ?1
             AND (epoch < ?2 OR (expires <> ?3 AND expires <= ?4) OR (kind = ?5 AND received < ?6))
             AND NOT EXISTS (SELECT 1 FROM conflicts WHERE inbox_id = inbox.id)",
            params![
                channel,
                epoch,
                ZERO_TIME,
                now,
                crate::attachments::KIND,
                old_chat
            ],
        )?;
        tx.execute(
            "UPDATE outbox SET frame = NULL WHERE substr(stream, 1, 32) = ?1
             AND (epoch < ?2 OR (expires <> ?3 AND expires <= ?4)
                  OR NOT EXISTS (SELECT 1 FROM recipients WHERE envelope = outbox.id AND acknowledged = 0))",
            params![channel, epoch, ZERO_TIME, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn backup(&mut self, destination: &Path, key: &Id) -> Result<()> {
        let schema: u32 = self
            .connection
            .pragma_query_value(None, "user_version", |row| row.get(0))?;
        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let staging = tempfile::Builder::new()
            .prefix(".howl-backup-")
            .tempfile_in(parent)?;
        let path = staging
            .path()
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid backup path"))?;
        let encoded_key = sqlcipher_key(key);
        self.connection.execute(
            "ATTACH DATABASE ?1 AS backup_store KEY ?2",
            params![path, as_text(&encoded_key)],
        )?;
        let exported = self
            .connection
            .query_row("SELECT sqlcipher_export('backup_store')", [], |_| Ok(()))
            .and_then(|()| {
                self.connection
                    .pragma_update(Some("backup_store"), "user_version", schema)
            });
        let detached = self.connection.execute("DETACH DATABASE backup_store", []);
        exported?;
        detached?;
        staging.as_file().sync_all()?;
        staging
            .persist_noclobber(destination)
            .map_err(|error| error.error)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

fn expired_wake(frame: Frame, now: u64) -> bool {
    now < frame.created_at.saturating_sub(30) || now >= frame.expires_at
}

fn approved_reply_cursor(
    connection: &Connection,
    frame: Frame,
    recipient: Device,
    approved: ApprovedAgentReply<&str>,
    now: u64,
) -> Result<i64> {
    let reply = approved.reply;
    let now = now.to_be_bytes();
    connection
        .query_row(
            "SELECT w.cursor FROM wake_queue w JOIN inbox i ON i.id = w.cursor
             JOIN wake_targets t ON t.channel = ?1 AND t.target = i.target AND t.generation = w.generation
             JOIN wake_authorizations a ON a.channel = t.channel AND a.target = t.target
                 AND a.generation = t.generation AND a.sender = ?2
             JOIN budget_wakes b ON b.execution = w.execution
             JOIN budget_turns v ON v.id = b.turn
             JOIN budget_roots r ON r.root = v.root
             WHERE substr(i.stream, 1, 32) = ?1 AND substr(i.stream, 33, 64) = ?2
                 AND i.message = ?3 AND i.target = ?4 AND i.epoch = ?5
                 AND i.kind = 2 AND w.state = 2 AND v.state = 1 AND v.agent = ?4
                 AND t.status = 1 AND r.paused = 0 AND i.expires > ?6 AND r.expires > ?6
                 AND w.execution = ?7
                 AND (SELECT clock <= ?6 FROM budget_policy WHERE singleton = 1)",
            params![
                frame.stream.channel,
                recipient.encode(),
                reply.in_reply_to,
                reply.agent,
                frame.epoch.to_be_bytes(),
                now,
                approved.execution,
            ],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(Error::WakeGrant)
}

fn finish_reply(connection: &Connection, cursor: i64, execution: Id) -> Result<()> {
    let wake = connection.execute(
        "UPDATE wake_queue SET state = 3 WHERE cursor = ?1 AND execution = ?2 AND state = 2",
        params![cursor, execution],
    )?;
    let turn = connection.execute(
        "UPDATE budget_turns SET state = 0 WHERE state = 1 AND id =
            (SELECT turn FROM budget_wakes WHERE execution = ?1)",
        [execution],
    )?;
    if wake != 1 || turn != 1 {
        return Err(Error::WakeGrant);
    }
    Ok(())
}

fn require_epoch(connection: &Connection, frame: Frame) -> Result<()> {
    let matching = connection
        .query_row(
            "SELECT epoch = ?2 FROM channels WHERE channel = ?1",
            params![frame.stream.channel, frame.epoch.to_be_bytes()],
            |row| row.get::<_, bool>(0),
        )
        .optional()?;
    if matching != Some(true) {
        return Err(Error::Epoch);
    }
    Ok(())
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    *bytes[offset..].first_chunk().expect("fixed record layout")
}

fn sqlcipher_key(key: &Id) -> Zeroizing<[u8; 67]> {
    let mut encoded = Zeroizing::new([0_u8; 67]);
    encoded[..2].copy_from_slice(b"x'");
    hex::encode_to_slice(key, &mut encoded[2..66]).expect("fixed SQLCipher key length");
    encoded[66] = b'\'';
    encoded
}

fn as_text(key: &[u8; 67]) -> &str {
    str::from_utf8(key).expect("ASCII SQLCipher key")
}
