//! The hub's binary formats and the Bitcoin bytes it reads from someone else's
//! node, plus the canonical JSON a verifier rebuilds signed API bodies from.
//! Every decoder must answer arbitrary bytes with an error, never a panic.
#![no_main]

use hubledger::account::{
    is_bitcoin_address, pool_account_id, valid_pool_user, AccountReceipt, POOL_USER_MAX,
};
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
    // Arrangement 2 receipts (B#6): what decodes re-encodes to the same bytes,
    // and its JSON reads back to the same receipt.
    if let Ok(r) = AccountReceipt::from_bytes(data) {
        assert_eq!(&r.to_bytes()[..], data, "an account receipt round-trips");
        let _ = r.verify();
        let _ = r.meets_pool_target();
        let _ = r.share_weight();
        let json = serde_json::to_string(&r).expect("an account receipt serializes");
        let back: AccountReceipt =
            serde_json::from_str(&json).expect("an account receipt's JSON parses back");
        assert_eq!(back, r, "an account receipt's JSON round-trips");
    }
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
        if valid_pool_user(text) {
            assert!(text.len() <= POOL_USER_MAX, "a pool user fits");
            assert!(
                !text.is_empty() && text.as_bytes()[0].is_ascii_alphanumeric(),
                "a pool user starts alphanumeric"
            );
            assert!(
                !is_bitcoin_address(text.split('.').next().unwrap_or("")),
                "a pool user is no address with a worker"
            );
            assert!(
                text.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                "a pool user is in its charset"
            );
            assert!(
                btc::any_address_to_script(text).is_err(),
                "a pool user is no address"
            );
            let _ = pool_account_id("pool.example", text);
        }
        if let Ok(r) = serde_json::from_str::<AccountReceipt>(text) {
            let b = r.to_bytes();
            assert_eq!(
                AccountReceipt::from_bytes(&b).expect("a parsed receipt's bytes decode"),
                r,
                "an account receipt read from JSON round-trips through its bytes"
            );
            let _ = r.verify();
            let _ = r.meets_pool_target();
            let _ = r.share_weight();
        }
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
