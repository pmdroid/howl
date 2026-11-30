use crate::delivery::Id;
use serde::Serialize;

const MARKER: &str = "\n:howl-plan/v1";
const MAX_UPDATE: usize = 768;
const MAX_MARKDOWN: usize = 12 * 1024;

pub(crate) const GUIDANCE: &str = " When you deliver a new or revised plan, start your final reply with a short update saying what changed. Then put :howl-plan/v1 on its own line, followed by the complete Markdown plan without an enclosing code fence. Keep the update under 768 bytes and the Markdown under 12 KiB. Use this format only when publishing a plan. Ordinary updates and requests for review should stay as normal replies.";

pub(crate) fn attachment(text: &str) -> Option<(&str, &str)> {
    let (update, document) = text.split_once(MARKER)?;
    let update = update.trim();
    let markdown = document
        .strip_prefix('\r')
        .unwrap_or(document)
        .strip_prefix('\n')?;
    (!update.is_empty()
        && update.len() <= MAX_UPDATE
        && !markdown.trim().is_empty()
        && markdown.len() <= MAX_MARKDOWN)
        .then_some((update, markdown))
}

#[derive(Default, Serialize)]
pub(crate) struct History {
    pub(crate) revisions: Vec<Revision>,
    pub(crate) document: Option<Document>,
}

#[derive(Serialize)]
pub(crate) struct Document {
    id: String,
    markdown: String,
}

#[derive(Serialize)]
pub(crate) struct Revision {
    pub(crate) id: String,
    pub(crate) sender: String,
    pub(crate) time: u64,
    pub(crate) update: String,
}

impl History {
    pub(crate) fn push(&mut self, id: Id, sender: Id, time: u64, body: &str, selected: Option<Id>) {
        let Some((update, markdown)) = attachment(body) else {
            return;
        };
        if selected.map_or(self.revisions.is_empty(), |selected| selected == id) {
            self.document = Some(Document {
                id: hex::encode(id),
                markdown: markdown.to_owned(),
            });
        }
        self.revisions.push(Revision {
            id: hex::encode(id),
            sender: hex::encode(sender),
            time,
            update: update.to_owned(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_attachment_keeps_markdown_and_requires_a_short_update() {
        let markdown = "# New plan\r\n\r\n```rust\r\nfn check() {}\r\n```\r\n";
        let body = format!("Added tests.\r\n:howl-plan/v1\r\n{markdown}");
        assert_eq!(attachment(&body), Some(("Added tests.", markdown)));
        for body in [
            "A normal reply".into(),
            "Update\n:howl-plan/v1-example\n# Markdown".into(),
            "Update\n:howl-plan/v1\n ".into(),
            "\n:howl-plan/v1\n# Untitled update".into(),
            format!("Update\n:howl-plan/v1\n{}", "é".repeat(MAX_MARKDOWN)),
            format!("{}\n:howl-plan/v1\n# Plan", "x".repeat(MAX_UPDATE + 1)),
        ] {
            assert_eq!(attachment(&body), None);
        }
    }
}
