use std::io;

use rusqlite::{Connection, OptionalExtension, params};

use super::{DeliveryStore, Id, Result};
use crate::interaction::{chat_reply, chat_without_skills};

const SETTING: &str = ":howl-channel-responder/v1 ";
const ROUTE: &str = ":howl-chat-responder/v1 ";

pub(crate) struct Responder {
    pub(crate) device: Id,
    revision: u64,
}

impl Responder {
    pub(crate) fn next(device: Id, previous: Option<Self>, now: u64) -> io::Result<Self> {
        let revision = (now.saturating_mul(1000))
            .max(previous.map_or(0, |setting| setting.revision))
            .saturating_add(1);
        if revision >= now.saturating_add(300).saturating_mul(1000) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Device clocks differ too much.",
            ));
        }
        Ok(Self { device, revision })
    }

    pub(crate) fn encode(&self) -> String {
        format!("{SETTING}{} {}", self.revision, hex::encode(self.device))
    }

    pub(super) fn decode(text: &str, now: u64) -> Option<Self> {
        let (revision, device) = text.strip_prefix(SETTING)?.split_once(' ')?;
        let revision = revision.parse().ok()?;
        (revision > 0 && revision < now.saturating_add(300).saturating_mul(1000)).then_some(Self {
            device: hex::decode(device).ok()?.try_into().ok()?,
            revision,
        })
    }
}

pub(crate) fn addressed(device: Id, text: &str) -> String {
    format!("{ROUTE}{}\n{text}", hex::encode(device))
}

pub(super) fn split(text: &str) -> (Option<Id>, &str) {
    if let Some((device, message)) = text
        .strip_prefix(ROUTE)
        .and_then(|rest| rest.split_once('\n'))
        && let Some(device) = hex::decode(device)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
        && device != [0; 32]
        && !message.trim().is_empty()
    {
        return (Some(device), message);
    }
    (None, text)
}

pub(super) fn mentions(text: &str) -> impl Iterator<Item = &str> {
    chat_without_skills(text)
        .split_whitespace()
        .filter_map(|word| {
            let name = word
                .strip_prefix('@')?
                .trim_end_matches([',', '.', ':', ';', '!', '?', ')', ']']);
            (!name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte)))
            .then_some(name)
        })
}

impl DeliveryStore {
    pub(crate) fn channel_responder(&self, channel: Id) -> Result<Option<Responder>> {
        Ok(self
            .connection
            .query_row(
                "SELECT responder, revision FROM channel_responders WHERE channel = ?1",
                [channel],
                |row| {
                    Ok(Responder {
                        device: row.get(0)?,
                        revision: u64::from_be_bytes(row.get(1)?),
                    })
                },
            )
            .optional()?)
    }

    pub(crate) fn channel_responder_updates(&self) -> Result<Vec<(Id, u64, Responder)>> {
        let mut query = self
            .connection
            .prepare("SELECT channel, epoch, responder, revision FROM channel_responders")?;
        Ok(query
            .query_map([], |row| {
                let responder = Responder {
                    device: row.get(2)?,
                    revision: u64::from_be_bytes(row.get(3)?),
                };
                Ok((row.get(0)?, u64::from_be_bytes(row.get(1)?), responder))
            })?
            .collect::<std::result::Result<_, _>>()?)
    }

    pub(crate) fn save_channel_responder(
        &self,
        channel: Id,
        epoch: u64,
        setting: &Responder,
    ) -> Result<()> {
        record(&self.connection, channel, epoch, setting)
    }

    pub(crate) fn responder_for_post(
        &self,
        channel: Id,
        epoch: u64,
        text: &str,
    ) -> Result<Option<Id>> {
        let reply = chat_reply(text);
        let instruction = reply.map_or(text, |(_, message)| message).trim();
        if instruction.split_whitespace().next() == Some(":ask")
            || mentions(instruction).next().is_some()
        {
            return Ok(None);
        }
        if let Some((parent, _)) = reply
            && let Some(parent) = hex::decode(parent)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
            && let Some(device) = self.thread_responder(channel, epoch, parent)?
        {
            return Ok(Some(device));
        }
        Ok(self
            .channel_responder(channel)?
            .map(|setting| setting.device)
            .filter(|device| *device != [0; 32]))
    }

    fn thread_responder(&self, channel: Id, epoch: u64, mut message: Id) -> Result<Option<Id>> {
        let epoch = epoch.to_be_bytes();
        let mut parent = self.connection.prepare(
            "SELECT i.target, i.body, CASE WHEN i.kind = 3 THEN substr(i.stream, 65, 32) END
             FROM inbox i JOIN channel_event_addresses e ON e.cursor = i.id
             WHERE substr(i.stream, 1, 32) = ?1 AND i.epoch = ?2 AND i.message = ?3
               AND e.recipient IS NULL AND i.kind IN (1, 3) ORDER BY i.id LIMIT 1",
        )?;
        for _ in 0..64 {
            let Some((target, text, agent)) = parent
                .query_row(params![channel, epoch, message], |row| {
                    Ok((
                        row.get::<_, Option<Id>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<Id>>(2)?,
                    ))
                })
                .optional()?
            else {
                return Ok(None);
            };
            if let Some(agent) = agent.or(target) {
                return Ok(Some(agent));
            }
            let Some(next) = text
                .as_deref()
                .and_then(chat_reply)
                .and_then(|(id, _)| hex::decode(id).ok())
                .and_then(|bytes| bytes.try_into().ok())
            else {
                return Ok(self.connection.query_row(
                    "SELECT substr(i.stream, 65, 32) FROM agent_replies a JOIN inbox i ON i.id = a.cursor
                     JOIN channel_event_addresses e ON e.cursor = i.id
                     WHERE a.in_reply_to = ?3 AND substr(i.stream, 1, 32) = ?1 AND i.epoch = ?2
                       AND e.recipient IS NULL ORDER BY i.id LIMIT 1",
                    params![channel, epoch, message], |row| row.get(0),
                ).optional()?);
            };
            message = next;
        }
        Ok(None)
    }
}

pub(super) fn record(
    connection: &Connection,
    channel: Id,
    epoch: u64,
    setting: &Responder,
) -> Result<()> {
    connection.execute(
        "INSERT INTO channel_responders (channel, responder, revision, epoch) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(channel) DO UPDATE SET responder = excluded.responder, revision = excluded.revision, epoch = excluded.epoch
         WHERE (excluded.revision, excluded.responder, excluded.epoch) > (channel_responders.revision, channel_responders.responder, channel_responders.epoch)",
        params![channel, setting.device, setting.revision.to_be_bytes(), epoch.to_be_bytes()],
    )?;
    Ok(())
}
