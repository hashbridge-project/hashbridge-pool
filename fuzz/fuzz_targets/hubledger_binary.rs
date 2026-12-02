//! The hub's binary formats and the Bitcoin bytes it reads from someone else's
//! node, plus the canonical JSON a verifier rebuilds signed API bodies from.
//! Every decoder must answer arbitrary bytes with an error, never a panic.
#![no_main]

use hubledger::btc;
use hubledger::canon::{canonical_json, Envelope};
use hubledger::types::{leaves_from_bytes, LedgerLeaf, Receipt, Rescale, SnapshotHeader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Receipt::from_bytes(data);
    let _ = SnapshotHeader::from_bytes(data);
    let _ = Rescale::from_bytes(data);
    let _ = LedgerLeaf::from_bytes(data, 1);
    let _ = LedgerLeaf::from_bytes(data, 2);
    let _ = leaves_from_bytes(data, 1);
    let _ = leaves_from_bytes(data, 2);
    // Any other version byte must be refused, not misread.
    if let Some(&v) = data.first() {
        let _ = LedgerLeaf::from_bytes(&data[1..], v);
    }

    if let Ok((_header, txs)) = btc::parse_block(data) {
        let _ = txs.len();
    }
    let _ = btc::parse_outputs(data);
    let _ = btc::parse_coinbase(data);
    let _ = btc::coinbase_script_sig(data);
    let _ = btc::coinbase_height(data);
    let _ = btc::parse_commitment(data);
    if data.len() >= 80 {
        let mut h = [0u8; 80];
        h.copy_from_slice(&data[..80]);
        let header = btc::Header::from_bytes(&h);
        assert_eq!(header.to_bytes(), h, "an 80-byte header round-trips");
    }

    // Canonical JSON: what a verifier parses back must canonicalize to the very
    // text the hub signed, or signatures over float-bearing bodies break.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = btc::prevhash_from_stratum(text);
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
            let c = canonical_json(&v);
            let back: serde_json::Value =
                serde_json::from_str(&c).expect("canonical JSON parses back");
            assert_eq!(canonical_json(&back), c, "canonical JSON is a fixed point");
        }
        if let Ok(env) = serde_json::from_str::<Envelope>(text) {
            let _ = env.verify();
        }
    }
});
