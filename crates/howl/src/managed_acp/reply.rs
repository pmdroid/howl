use std::{io, sync::Mutex};

use agent_client_protocol::{v1::schema as v1, v2::schema as v2};
use serde::Serialize;
use tokio::sync::{broadcast, oneshot};

use super::Event;

const MAX_REPLY: usize = 16 * 1024;

pub(super) struct TurnEvents {
    stream: broadcast::Sender<Event>,
    output: Mutex<Option<Capture>>,
}

impl TurnEvents {
    pub(super) fn new(stream: broadcast::Sender<Event>) -> Self {
        Self {
            stream,
            output: Mutex::new(None),
        }
    }

    pub(super) fn begin(&self, sender: Option<oneshot::Sender<io::Result<String>>>) {
        *self.output.lock().unwrap() = sender.map(|sender| Capture {
            buffer: ReplyBuffer::default(),
            sender,
        });
    }

    pub(super) fn send(&self, event: Event) {
        let mut output = self.output.lock().unwrap();
        if let Some(capture) = output.as_mut()
            && let Err(error) = capture.buffer.receive(&event)
            && let Some(capture) = output.take()
        {
            let _ = capture.sender.send(Err(error));
        }
        drop(output);
        let _ = self.stream.send(event);
    }

    pub(super) fn finish(&self) {
        if let Some(capture) = self.output.lock().unwrap().take() {
            let _ = capture.sender.send(capture.buffer.finish());
        }
    }
}

struct Capture {
    buffer: ReplyBuffer,
    sender: oneshot::Sender<io::Result<String>>,
}

#[derive(Default)]
struct ReplyBuffer {
    v1: String,
    last_tool: usize,
    has_attachments: bool,
    v2: Vec<(v2::MessageId, String)>,
}

impl ReplyBuffer {
    fn receive(&mut self, event: &Event) -> io::Result<()> {
        match event {
            Event::Update(update) => match &update.update {
                v1::SessionUpdate::ToolCall(_) => self.last_tool = self.v1.len(),
                v1::SessionUpdate::AgentMessageChunk(chunk) => match &chunk.content {
                    v1::ContentBlock::Text(text) => append(&mut self.v1, &text.text)?,
                    block => {
                        self.has_attachments = true;
                        append_attachment(&mut self.v1, block)?;
                    }
                },
                _ => {}
            },
            Event::UpdateV2(update) => match &update.update {
                v2::SessionUpdate::AgentMessageChunk(chunk) => {
                    append_v2(self.message(&chunk.message_id)?, &chunk.content)?;
                }
                v2::SessionUpdate::AgentMessage(message) if !message.content.is_undefined() => {
                    let current = self.message(&message.message_id)?;
                    current.clear();
                    for block in message.content.value().into_iter().flatten() {
                        append_v2(current, block)?;
                    }
                }
                _ => return Ok(()),
            },
            _ => return Ok(()),
        }
        if self.v2.iter().map(|(_, text)| text.len()).sum::<usize>()
            + self.v2.len().saturating_sub(1)
            > MAX_REPLY
        {
            return Err(invalid("agent reply exceeds the workflow limit"));
        }
        Ok(())
    }

    fn message(&mut self, id: &v2::MessageId) -> io::Result<&mut String> {
        let index = match self.v2.iter().position(|(known, _)| known == id) {
            Some(index) => index,
            None if self.v2.len() < 64 => {
                self.v2.push((id.clone(), String::new()));
                self.v2.len() - 1
            }
            None => return Err(invalid("agent reply contains too many messages")),
        };
        Ok(&mut self.v2[index].1)
    }

    fn finish(mut self) -> io::Result<String> {
        let text = if self.v2.is_empty() {
            if !self.has_attachments && !self.v1[self.last_tool..].trim().is_empty() {
                self.v1.drain(..self.last_tool);
            }
            self.v1
        } else {
            self.v2
                .into_iter()
                .map(|(_, text)| text)
                .collect::<Vec<_>>()
                .join("\n")
        };
        if text.trim().is_empty() {
            return Err(invalid("agent returned an empty reply"));
        }
        Ok(text)
    }
}

fn append_v2(output: &mut String, block: &v2::ContentBlock) -> io::Result<()> {
    match block {
        v2::ContentBlock::Text(text) => append(output, &text.text),
        _ => append_attachment(output, block),
    }
}

fn append_attachment(output: &mut String, block: &impl Serialize) -> io::Result<()> {
    let block = serde_json::to_value(block).map_err(io::Error::other)?;
    let kind = block["type"].as_str().unwrap_or("attachment");
    let resource = if kind == "resource" {
        &block["resource"]
    } else {
        &block
    };
    let mut entry = String::from("\n\n");
    let title = match kind {
        "resource" | "resource_link" => "File",
        "image" => "Image",
        "audio" => "Audio",
        _ => "Attachment",
    };
    entry.push_str(title);
    if let Some(name) = resource["name"]
        .as_str()
        .or_else(|| resource["uri"].as_str())
    {
        entry.push_str(": ");
        entry.extend(
            name.chars()
                .take(200)
                .map(|ch| if ch.is_control() { ' ' } else { ch }),
        );
    }
    if let Some(mime) = resource["mimeType"].as_str() {
        entry.push_str(" (");
        entry.extend(mime.chars().take(80).filter(|ch| !ch.is_control()));
        entry.push(')');
    }
    if let Some(uri) = resource["uri"].as_str()
        && resource["name"].as_str().is_some_and(|name| name != uri)
    {
        entry.push('\n');
        entry.extend(uri.chars().take(200).filter(|ch| !ch.is_control()));
    }
    if let Some(contents) = resource["text"].as_str() {
        entry.push('\n');
        for line in contents.lines() {
            entry.push_str("\n    ");
            entry.push_str(line);
        }
    }
    let budget = (MAX_REPLY / 2).saturating_sub(output.len());
    if budget >= 12 {
        let end = entry.floor_char_boundary(budget - 6);
        output.push_str(&entry[..end]);
        if end < entry.len() {
            output.push('…');
        }
        output.push_str("\n\n");
    }
    Ok(())
}

fn append(output: &mut String, text: &str) -> io::Result<()> {
    if output.len() + text.len() > MAX_REPLY {
        return Err(invalid("agent reply exceeds the workflow limit"));
    }
    output.push_str(text);
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_event(text: &str) -> Event {
        Event::Update(Box::new(v1::SessionNotification::new(
            "session",
            v1::SessionUpdate::AgentMessageChunk(v1::ContentChunk::new(text.into())),
        )))
    }

    #[test]
    fn v1_embedded_files_and_markdown_appear_without_agent_thoughts() {
        let mut reply = ReplyBuffer::default();
        reply
            .receive(&text_event("**Example**\n\n```rust\nfn main() {}\n```"))
            .unwrap();
        let file = serde_json::from_value(serde_json::json!({
            "type": "resource",
            "resource": { "uri": "file:///example.rs", "mimeType": "text/plain", "text": "first\nsecond\n" }
        })).unwrap();
        for event in [
            v1::SessionUpdate::AgentThoughtChunk(v1::ContentChunk::new("private reasoning".into())),
            v1::SessionUpdate::AgentMessageChunk(v1::ContentChunk::new(file)),
        ] {
            reply
                .receive(&Event::Update(Box::new(v1::SessionNotification::new(
                    "session", event,
                ))))
                .unwrap();
        }
        let text = reply.finish().unwrap();
        assert!(text.contains("```rust\nfn main() {}\n```"));
        assert!(text.contains("File: file:///example.rs (text/plain)"));
        assert!(text.contains("    first\n    second"));
        assert!(!text.contains("private reasoning"));
    }

    #[test]
    fn a_reply_after_tool_use_excludes_earlier_narration() {
        let mut reply = ReplyBuffer::default();
        reply.receive(&text_event("I’ll look up a tool.")).unwrap();
        reply
            .receive(&Event::Update(Box::new(v1::SessionNotification::new(
                "session",
                v1::SessionUpdate::ToolCall(v1::ToolCall::new("read", "Read a file")),
            ))))
            .unwrap();
        reply.receive(&text_event("The answer is ")).unwrap();
        reply.receive(&text_event("42.")).unwrap();
        assert_eq!(reply.finish().unwrap(), "The answer is 42.");
    }

    #[test]
    fn v2_final_content_replaces_streamed_text_and_keeps_file_links() {
        let mut reply = ReplyBuffer::default();
        let file = serde_json::from_value(serde_json::json!({
            "type": "resource_link",
            "name": "summary.md",
            "uri": "https://example.test/summary.md"
        }))
        .unwrap();
        for update in [
            v2::SessionUpdate::AgentMessageChunk(v2::ContentChunk::new("draft".into(), "reply")),
            v2::SessionUpdate::AgentMessage(
                v2::AgentMessage::new("reply").content(vec!["Final summary".into(), file]),
            ),
        ] {
            reply
                .receive(&Event::UpdateV2(Box::new(
                    v2::UpdateSessionNotification::new("session", update),
                )))
                .unwrap();
        }
        let text = reply.finish().unwrap();
        assert!(text.starts_with("Final summary"));
        assert!(text.contains("File: summary.md\nhttps://example.test/summary.md"));
        assert!(!text.contains("draft"));
    }

    #[test]
    fn a_stalled_reader_gets_all_chunks_and_an_oversized_reply_fails_before_turn_end() {
        let (stream, mut observer) = broadcast::channel(2);
        let events = TurnEvents::new(stream);
        let (sender, mut output) = oneshot::channel();
        events.begin(Some(sender));
        for chunk in ["a", "b", "c", "d"] {
            events.send(text_event(chunk));
        }
        assert!(matches!(
            observer.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(2))
        ));
        events.finish();
        assert_eq!(output.try_recv().unwrap().unwrap(), "abcd");

        let (sender, mut output) = oneshot::channel();
        events.begin(Some(sender));
        events.send(text_event(&"x".repeat(MAX_REPLY)));
        events.send(text_event("y"));
        assert_eq!(
            output.try_recv().unwrap().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        events.finish();
    }
}
