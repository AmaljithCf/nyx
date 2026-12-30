//! Application-level plaintext chat message format.
//!
//! `magic "NYXM" | version u8 | msg_id (16) | timestamp_ms u64 | kind u8 | body_len u32 | body`

use crate::error::{NyxError, Result};
use crate::util::{random_array, Reader, Writer};

pub const CHAT_MAGIC: &[u8; 4] = b"NYXM";
pub const CHAT_VERSION: u8 = 1;
/// Maximum plaintext body size accepted from the network (64 KiB).
pub const MAX_BODY_LEN: usize = 64 * 1024;

pub const KIND_TEXT: u8 = 1;
pub const KIND_CONTROL: u8 = 2;

/// Plaintext chat message (encrypted inside the ratchet).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatMessage {
    pub msg_id: [u8; 16],
    pub timestamp_ms: u64,
    pub kind: u8,
    pub body: Vec<u8>,
}

impl ChatMessage {
    /// Build a text message with a fresh random id.
    pub fn text(text: &str, timestamp_ms: u64) -> Result<Self> {
        let msg_id: [u8; 16] = random_array()?;
        Ok(Self {
            msg_id,
            timestamp_ms,
            kind: KIND_TEXT,
            body: text.as_bytes().to_vec(),
        })
    }

    pub fn text_with_id(msg_id: [u8; 16], text: &str, timestamp_ms: u64) -> Self {
        Self {
            msg_id,
            timestamp_ms,
            kind: KIND_TEXT,
            body: text.as_bytes().to_vec(),
        }
    }

    pub fn as_text(&self) -> Option<String> {
        if self.kind == KIND_TEXT {
            String::from_utf8(self.body.clone()).ok()
        } else {
            None
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.body.len() > MAX_BODY_LEN {
            return Err(NyxError::InvalidInput("message body too large".into()));
        }
        let mut w = Writer::with_capacity(33 + self.body.len());
        w.bytes(CHAT_MAGIC)
            .u8(CHAT_VERSION)
            .bytes(&self.msg_id)
            .u64(self.timestamp_ms)
            .u8(self.kind)
            .long_bytes(&self.body);
        Ok(w.finish())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let magic = r.bytes(4)?;
        if magic != CHAT_MAGIC {
            return Err(NyxError::Decode("bad chat message magic"));
        }
        let version = r.u8()?;
        if version != CHAT_VERSION {
            return Err(NyxError::Decode("unsupported chat message version"));
        }
        let msg_id = r.array()?;
        let timestamp_ms = r.u64()?;
        let kind = r.u8()?;
        let body = r.long_bytes()?.to_vec();
        r.expect_end()?;
        if body.len() > MAX_BODY_LEN {
            return Err(NyxError::Decode("chat body too large"));
        }
        Ok(Self {
            msg_id,
            timestamp_ms,
            kind,
            body,
        })
    }
}

/// Short display preview of a text body (UTF-8 safe, max `max_chars` chars).
pub fn preview(body: &[u8], max_chars: usize) -> String {
    let s = String::from_utf8_lossy(body);
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            out.push('…');
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_roundtrip() {
        let m = ChatMessage::text("hello 🌍", 1234).unwrap();
        let bytes = m.encode().unwrap();
        let d = ChatMessage::decode(&bytes).unwrap();
        assert_eq!(m, d);
        assert_eq!(d.as_text().unwrap(), "hello 🌍");
        assert_eq!(d.timestamp_ms, 1234);
    }

    #[test]
    fn tampered_or_truncated_rejected() {
        let m = ChatMessage::text("hello", 1).unwrap();
        let bytes = m.encode().unwrap();
        assert!(ChatMessage::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut bad = bytes.clone();
        bad[0] = b'X';
        assert!(ChatMessage::decode(&bad).is_err());
    }

    #[test]
    fn oversized_body_rejected() {
        let mut m = ChatMessage::text("x", 1).unwrap();
        m.body = vec![b'a'; MAX_BODY_LEN + 1];
        assert!(m.encode().is_err());
    }

    #[test]
    fn preview_is_bounded_and_clean() {
        let p = preview(b"line1\nline2", 5);
        assert_eq!(p, "line1…");
    }
}
