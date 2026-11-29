use std::{collections::BTreeMap, io};

use howl_envelope::{Body, Id};
use serde_json::{Value, json};

use crate::{delivery::DeliveryStore, interaction::chat_without_skills};

pub(crate) const MAX_BYTES: usize = 8 * 1024;

pub(crate) fn recent(
    store: &DeliveryStore,
    channel: Id,
    epoch: u64,
    omit: Option<Id>,
    names: &BTreeMap<String, String>,
    max_bytes: usize,
) -> io::Result<Vec<Value>> {
    let mut remaining = max_bytes.min(MAX_BYTES);
    if remaining < 256 {
        return Ok(Vec::new());
    }
    let messages = store
        .public_channel_messages(channel, epoch, omit)
        .map_err(io::Error::other)?;
    let mut context = Vec::new();
    for message in messages {
        let (text, reply_to) = match &message.body {
            Body::Chat(text) => (chat_without_skills(text), None),
            Body::AgentReply(reply) => (reply.text.as_str(), Some(hex::encode(reply.in_reply_to))),
            _ => continue,
        };
        let sender = hex::encode(message.sender.device);
        let prefix = &text[..text.floor_char_boundary(text.len().min(1536))];
        let excerpt = json!({
            "message": hex::encode(message.message),
            "sender": sender,
            "name": names.get(&sender),
            "in_reply_to": reply_to,
            "text": prefix,
        });
        let Some(rest) = remaining.checked_sub(excerpt.to_string().len() + 1) else {
            break;
        };
        remaining = rest;
        context.push(excerpt);
    }
    context.reverse();
    Ok(context)
}
