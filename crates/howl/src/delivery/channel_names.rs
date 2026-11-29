use std::io;

use rusqlite::{Connection, OptionalExtension, params};

use super::{DeliveryStore, Id, Result};

const PREFIX: &str = ":howl-channel-name/v1 ";
const TICKS_PER_SECOND: u64 = 1000;

pub(crate) struct ChannelName {
    pub(crate) revision: u64,
    pub(crate) name: String,
}

impl ChannelName {
    pub(crate) fn validate(name: &str) -> io::Result<&str> {
        let name = name.trim();
        let name = name.strip_prefix('#').unwrap_or(name);
        if name.is_empty()
            || name.chars().count() > 48
            || name
                .chars()
                .any(|c| c == '#' || c.is_whitespace() || c.is_control())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Use 1 to 48 characters with no spaces or # inside the name.",
            ));
        }
        Ok(name)
    }

    pub(crate) fn next(name: &str, previous: Option<Self>, now: u64) -> io::Result<Self> {
        let revision = (now.saturating_mul(TICKS_PER_SECOND))
            .max(previous.map_or(0, |current| current.revision))
            .saturating_add(1);
        let next = Self {
            revision,
            name: Self::validate(name)?.to_owned(),
        };
        if !next.valid_at(now) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Try renaming after the device clocks catch up.",
            ));
        }
        Ok(next)
    }

    pub(super) fn decode(body: &str, now: u64) -> Option<Self> {
        let (revision, name) = body.strip_prefix(PREFIX)?.split_once(' ')?;
        if Self::validate(name).ok()? != name {
            return None;
        }
        let change = Self {
            revision: revision.parse().ok()?,
            name: name.to_owned(),
        };
        change.valid_at(now).then_some(change)
    }

    fn valid_at(&self, now: u64) -> bool {
        self.revision > 0
            && self.revision < now.saturating_add(300).saturating_mul(TICKS_PER_SECOND)
    }

    pub(crate) fn encode(&self) -> String {
        format!("{PREFIX}{} {}", self.revision, self.name)
    }
}

impl DeliveryStore {
    pub(crate) fn channel_name(&self, channel: Id) -> Result<Option<ChannelName>> {
        Ok(self
            .connection
            .query_row(
                "SELECT revision, name FROM channel_names WHERE channel = ?1",
                [channel],
                |row| {
                    Ok(ChannelName {
                        revision: u64::from_be_bytes(row.get(0)?),
                        name: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    pub(crate) fn named_channels(&self) -> Result<Vec<(Id, u64, ChannelName)>> {
        let mut statement = self
            .connection
            .prepare("SELECT channel, epoch, revision, name FROM channel_names")?;
        Ok(statement
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    u64::from_be_bytes(row.get(1)?),
                    ChannelName {
                        revision: u64::from_be_bytes(row.get(2)?),
                        name: row.get(3)?,
                    },
                ))
            })?
            .collect::<std::result::Result<_, _>>()?)
    }

    pub(crate) fn record_channel_name(
        &self,
        channel: Id,
        epoch: u64,
        change: &ChannelName,
    ) -> Result<()> {
        record(&self.connection, channel, epoch, change)
    }
}

pub(super) fn record(
    connection: &Connection,
    channel: Id,
    epoch: u64,
    change: &ChannelName,
) -> Result<()> {
    connection.execute(
        "INSERT INTO channel_names (channel, name, revision, epoch) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(channel) DO UPDATE SET name = excluded.name, revision = excluded.revision, epoch = excluded.epoch
         WHERE (excluded.revision, excluded.name, excluded.epoch) > (channel_names.revision, channel_names.name, channel_names.epoch)",
        params![channel, change.name, change.revision.to_be_bytes(), epoch.to_be_bytes()],
    )?;
    Ok(())
}
