use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::delivery::Id;

pub(crate) const LIMIT: usize = 25_000_000;
pub(crate) const CHUNK_SIZE: usize = 48_000;
pub(crate) const KIND: u8 = 10;
const DOCUMENT: &str = ":howl-attachment/v1 ";
const CHUNK: &str = ":howl-file-chunk/v1 ";

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Attachment {
    pub(crate) name: String,
    pub(crate) size: usize,
    pub(crate) file: String,
    digest: String,
}

impl Attachment {
    pub(crate) fn new(name: String, bytes: &[u8]) -> std::io::Result<Self> {
        let mut file = [0; 32];
        getrandom::fill(&mut file).map_err(std::io::Error::other)?;
        let attachment = Self {
            name,
            size: bytes.len(),
            file: hex::encode(file),
            digest: hex::encode(Sha256::digest(bytes)),
        };
        if !attachment.valid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Use a valid filename and a file between 1 byte and 25 MB.",
            ));
        }
        Ok(attachment)
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        let attachment: Self = serde_json::from_str(text.strip_prefix(DOCUMENT)?).ok()?;
        attachment.valid().then_some(attachment)
    }

    pub(crate) fn message(&self) -> serde_json::Result<String> {
        Ok(format!("{DOCUMENT}{}", serde_json::to_string(self)?))
    }

    pub(crate) fn id(&self) -> Id {
        read_id(&self.file).expect("validated attachment ID")
    }

    fn valid(&self) -> bool {
        (1..=LIMIT).contains(&self.size)
            && (1..=240).contains(&self.name.len())
            && !matches!(self.name.as_str(), "." | "..")
            && !self
                .name
                .chars()
                .any(|character| character.is_control() || matches!(character, '/' | '\\'))
            && read_id(&self.file).is_some()
            && read_id(&self.digest).is_some()
    }

    pub(crate) fn matches(&self, bytes: &[u8]) -> bool {
        self.size == bytes.len() && self.digest == hex::encode(Sha256::digest(bytes))
    }
}

pub(crate) fn is_notice(text: &str) -> bool {
    crate::interaction::chat_reply(text).is_some_and(|(_, body)| Attachment::parse(body).is_some())
}

pub(crate) fn encode_chunk(file: &str, index: usize, bytes: &[u8]) -> String {
    format!("{CHUNK}{file} {index}\n{}", STANDARD_NO_PAD.encode(bytes))
}

pub(crate) fn chunk(text: &str) -> Option<(Id, usize, &str)> {
    let (header, encoded) = text.strip_prefix(CHUNK)?.split_once('\n')?;
    let (file, index) = header.split_once(' ')?;
    let index = index.parse().ok()?;
    if index >= LIMIT.div_ceil(CHUNK_SIZE)
        || encoded.is_empty()
        || encoded.len() > CHUNK_SIZE.div_ceil(3) * 4
    {
        return None;
    }
    Some((read_id(file)?, index, encoded))
}

pub(crate) fn decode_chunk(encoded: &str) -> Option<Vec<u8>> {
    STANDARD_NO_PAD.decode(encoded).ok()
}

fn read_id(text: &str) -> Option<Id> {
    let mut id = [0; 32];
    hex::decode_to_slice(text, &mut id).ok()?;
    Some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_chunks_and_manifest_round_trip_with_bounded_and_verified_content() {
        let data = vec![0x80; CHUNK_SIZE + 1];
        let file = Attachment::new("image.png".to_owned(), &data).unwrap();
        let manifest = Attachment::parse(&file.message().unwrap()).unwrap();
        let mut rebuilt = Vec::new();
        for (index, bytes) in data.chunks(CHUNK_SIZE).enumerate() {
            let encoded = encode_chunk(&file.file, index, bytes);
            assert!(encoded.len() <= crate::node::CHAT_LIMIT);
            let (id, part, encoded) = chunk(&encoded).unwrap();
            assert_eq!(id, manifest.id());
            assert_eq!(part, index);
            rebuilt.extend(decode_chunk(encoded).unwrap());
        }
        assert!(manifest.matches(&rebuilt));
        rebuilt[0] ^= 1;
        assert!(!manifest.matches(&rebuilt));
        assert!(chunk(&encode_chunk(&file.file, LIMIT.div_ceil(CHUNK_SIZE), b"x")).is_none());
        assert!(Attachment::new("../unsafe".into(), &data).is_err());
    }
}
