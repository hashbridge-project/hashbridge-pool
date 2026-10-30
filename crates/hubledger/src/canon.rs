//! Canonical JSON (RFC 8785 subset) and the signed API envelope.
//!
//! The hub API never emits floats or non-ASCII object keys, so sorted keys plus
//! serde_json's minimal escaping produce the RFC 8785 form.

use crate::hash::{tagged_hash, tags, Hash32};
use crate::keys::{verify_digest, SigningKey};
use crate::util::Key32;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub fn canonicalize(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                out.insert(k.clone(), canonicalize(&m[k]));
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

pub fn canonical_json(v: &Value) -> String {
    // serde_json's Map is a BTreeMap unless `preserve_order` is enabled; canonicalize
    // anyway so the output is right under either feature set.
    let c = canonicalize(v);
    let mut s = String::new();
    write_canonical(&c, &mut s);
    s
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap());
                out.push(':');
                write_canonical(&m[*k], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).unwrap()),
    }
}

pub const API_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub hub_npub: Key32,
    pub api_version: u32,
    pub signed_at_ms: u64,
    pub body: Value,
    pub sig: String,
}

pub fn envelope_digest(body: &Value, signed_at_ms: u64) -> Hash32 {
    let mut msg = canonical_json(body).into_bytes();
    msg.extend_from_slice(&signed_at_ms.to_le_bytes());
    tagged_hash(tags::API, &msg)
}

impl Envelope {
    pub fn sign(key: &SigningKey, body: Value, signed_at_ms: u64) -> Self {
        let d = envelope_digest(&body, signed_at_ms);
        Envelope {
            hub_npub: key.pubkey(),
            api_version: API_VERSION,
            signed_at_ms,
            sig: hex::encode(key.sign_digest(&d)),
            body,
        }
    }

    pub fn verify(&self) -> bool {
        let mut sig = [0u8; 64];
        if hex::decode_to_slice(&self.sig, &mut sig).is_err() {
            return false;
        }
        verify_digest(
            &self.hub_npub,
            &envelope_digest(&self.body, self.signed_at_ms),
            &sig,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorted_and_compact() {
        let v = json!({"b": 1, "a": {"z": [1, {"y": "q", "x": null}], "c": "s"}});
        assert_eq!(
            canonical_json(&v),
            r#"{"a":{"c":"s","z":[1,{"x":null,"y":"q"}]},"b":1}"#
        );
    }

    #[test]
    fn envelope_verifies() {
        let k = SigningKey::from_seed("api");
        let e = Envelope::sign(&k, json!({"x": "1"}), 5);
        assert!(e.verify());
        let mut bad = e.clone();
        bad.body = json!({"x": "2"});
        assert!(!bad.verify());
    }
}
