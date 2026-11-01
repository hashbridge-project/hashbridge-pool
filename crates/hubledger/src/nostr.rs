//! Minimal NIP-01 events: id computation, BIP-340 signing, verification, tag access,
//! and the provisional HashBridge kinds (Reference schemas, "Nostr event schemas").

use crate::hash::sha256;
use crate::keys::{parse_pubkey, verify_digest, SigningKey};
use serde::{Deserialize, Serialize};

pub mod kinds {
    pub const PAYOUT_BINDING: u32 = 38380;
    pub const SNAPSHOT_HEADER: u32 = 38381;
    pub const HUB_ANNOUNCEMENT: u32 = 38382;
    pub const RESCALE: u32 = 1380;
    pub const EVIDENCE: u32 = 1381;
    pub const KEY_ROTATION: u32 = 1382;
    /// A hub's upstream terms, hash-chained by version (TDR 06 §5.6, U1).
    pub const UPSTREAM_TERMS: u32 = 1383;
    /// NIP-98 HTTP auth.
    pub const HTTP_AUTH: u32 = 27235;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u32,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

impl Event {
    pub fn compute_id(
        pubkey: &str,
        created_at: u64,
        kind: u32,
        tags: &[Vec<String>],
        content: &str,
    ) -> [u8; 32] {
        let ser = serde_json::to_string(&serde_json::json!([
            0, pubkey, created_at, kind, tags, content
        ]))
        .expect("json array always serializes");
        sha256(ser.as_bytes())
    }

    pub fn new_signed(
        key: &SigningKey,
        kind: u32,
        tags: Vec<Vec<String>>,
        content: String,
        created_at: u64,
    ) -> Self {
        let pubkey = key.pubkey().hex();
        let id = Self::compute_id(&pubkey, created_at, kind, &tags, &content);
        let sig = key.sign_digest(&id);
        Event {
            id: hex::encode(id),
            pubkey,
            created_at,
            kind,
            tags,
            content,
            sig: hex::encode(sig),
        }
    }

    /// Checks the id matches the content and the signature verifies against `pubkey`.
    pub fn verify(&self) -> bool {
        let Ok(pk) = parse_pubkey(&self.pubkey) else {
            return false;
        };
        let id = Self::compute_id(
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        );
        if hex::encode(id) != self.id {
            return false;
        }
        let mut sig = [0u8; 64];
        if hex::decode_to_slice(&self.sig, &mut sig).is_err() {
            return false;
        }
        verify_digest(&pk, &id, &sig)
    }

    pub fn tag(&self, name: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|t| t.first().map(|s| s.as_str()) == Some(name))
            .and_then(|t| t.get(1))
            .map(|s| s.as_str())
    }
}

pub fn tag(name: &str, value: impl Into<String>) -> Vec<String> {
    vec![name.to_string(), value.into()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let k = SigningKey::from_seed("nostr");
        let e = Event::new_signed(
            &k,
            1,
            vec![tag("p", "x")],
            "hi \"there\"\n".into(),
            1_700_000_000,
        );
        assert!(e.verify());
        assert_eq!(e.tag("p"), Some("x"));
        let mut bad = e.clone();
        bad.content.push('!');
        assert!(!bad.verify());
    }
}
