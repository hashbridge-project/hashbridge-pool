//! Everything a hub or auditor decodes comes from someone else: miners, relays, its
//! node, the hub itself. Random bytes, and valid messages with bytes flipped or cut
//! short, must come back as an error, never a panic (phase plan 2.8; cargo-fuzz targets
//! can grow from these). The seed is fixed so a failure repeats.

use fed_sidecar::{ipc, node_ipc};
use hub_api::relay::parse_relay_msg;
use hubledger::btc;
use hubledger::keyrot::parse_rotation;
use hubledger::keys::{parse_miner_id, parse_pubkey};
use hubledger::nostr::Event;
use hubledger::types::{LedgerLeaf, Receipt, Rescale, SnapshotHeader};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const ROUNDS: usize = 3_000;

/// Random bytes, with lengths around the ones the decoders look for.
fn junk(rng: &mut StdRng) -> Vec<u8> {
    let len = match rng.gen_range(0..4) {
        0 => rng.gen_range(0..16),
        1 => rng.gen_range(0..300),
        2 => rng.gen_range(70..90),
        _ => rng.gen_range(0..4096),
    };
    let mut out = vec![0u8; len];
    rng.fill(&mut out[..]);
    out
}

/// `good` cut short, or with a few bytes changed.
fn damaged(rng: &mut StdRng, good: &[u8]) -> Vec<u8> {
    let mut out = good.to_vec();
    if out.is_empty() {
        return out;
    }
    if rng.gen_bool(0.3) {
        out.truncate(rng.gen_range(0..out.len()));
        return out;
    }
    for _ in 0..rng.gen_range(1..8) {
        let i = rng.gen_range(0..out.len());
        out[i] = rng.gen();
    }
    out
}

fn try_all_binary(b: &[u8]) {
    let _ = Receipt::from_bytes(b);
    let _ = SnapshotHeader::from_bytes(b);
    let _ = Rescale::from_bytes(b);
    let _ = LedgerLeaf::from_bytes(b, 1);
    let _ = LedgerLeaf::from_bytes(b, 2);
    let _ = btc::parse_block(b);
    let _ = btc::parse_outputs(b);
    let _ = btc::coinbase_script_sig(b);
    let _ = btc::coinbase_height(b);
    let _ = btc::parse_commitment(b);
    let _ = ipc::decode(b);
    let _ = node_ipc::decode_body(b);
    if b.len() >= 4 {
        let _ = node_ipc::frame_len([b[0], b[1], b[2], b[3]]);
    }
}

fn try_all_text(s: &str) {
    let _ = parse_relay_msg(s);
    let _ = parse_pubkey(s);
    let _ = parse_miner_id(s);
    let _ = btc::address_to_script(s, Some("signet"));
    let _ = btc::any_address_to_script(s);
    let _ = btc::from_display_hex(s);
    for port in ["federation", "upstream", "split"] {
        let serves = hub_api::split::Serves::parse(port).unwrap();
        let default = hub_api::split::Split::parse("auto").unwrap();
        let _ = hub_api::split::parse_password(s, serves, default);
    }
    if let Ok(ev) = serde_json::from_str::<Event>(s) {
        let _ = ev.verify();
        let _ = parse_rotation(&ev, &ev);
    }
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = StdRng::seed_from_u64(0x4842);
    for _ in 0..ROUNDS {
        let b = junk(&mut rng);
        try_all_binary(&b);
        try_all_text(&String::from_utf8_lossy(&b));
    }
}

#[test]
fn damaged_messages_never_panic() {
    let mut rng = StdRng::seed_from_u64(0x4843);
    let key = hubledger::SigningKey::from_seed("hostile-bytes");
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/v1");
    let fixture = |name: &str| std::fs::read_to_string(format!("{dir}/{name}")).unwrap();

    // Real bytes in each format, from the fixtures every implementation agrees on.
    let receipts: serde_json::Value = serde_json::from_str(&fixture("receipts.json")).unwrap();
    let snapshots: serde_json::Value = serde_json::from_str(&fixture("snapshots.json")).unwrap();
    let mut binary: Vec<Vec<u8>> = Vec::new();
    for r in receipts["receipts"].as_array().unwrap() {
        let signed = format!(
            "{}{}",
            r["body_hex"].as_str().unwrap(),
            r["sig"].as_str().unwrap()
        );
        binary.push(hex::decode(signed).unwrap());
    }
    for s in snapshots["snapshots"].as_array().unwrap() {
        binary.push(hex::decode(s["header_hex"].as_str().unwrap()).unwrap());
        for l in s["leaves"].as_array().unwrap() {
            binary.push(hex::decode(l["hex"].as_str().unwrap()).unwrap());
        }
    }
    assert!(
        binary.len() > 20,
        "the fixtures gave {} messages",
        binary.len()
    );

    // A real block, the one format that arrives whole from someone else's server.
    let (c1, c2) = btc::coinbase_parts(
        7,
        &[btc::TxOut {
            value: 5_000_000_000,
            script: vec![0x51],
        }],
    );
    let coinbase = btc::assemble_coinbase(&c1, &[0; 4], &[0; 4], &c2);
    let header = btc::Header {
        version: 0x2000_0000,
        prev_hash: [1; 32],
        merkle_root: btc::txid(&coinbase),
        time: 1_700_000_000,
        bits: 0x207f_ffff,
        nonce: 0,
    };
    let mut block = header.to_bytes().to_vec();
    block.push(1);
    block.extend_from_slice(&coinbase);
    assert!(btc::parse_block(&block).is_ok());
    binary.push(block);

    // Real text, as relays, peers and firmware send it.
    let event = Event::new_signed(
        &key,
        38380,
        vec![vec!["d".into(), "any".into()]],
        "{}".into(),
        1,
    );
    let event_json = serde_json::to_string(&event).unwrap();
    let text = vec![
        format!(r#"["EVENT","s",{event_json}]"#),
        format!(r#"["OK","{}",true,""]"#, event.id),
        r#"["EOSE","s"]"#.to_string(),
        r#"["NOTICE","x"]"#.to_string(),
        event_json,
        key.npub(),
        key.pubkey().hex(),
        "split=50,d=512".to_string(),
        "tb1qs54xa3df2l92h6ylr0dsz99vuwdnhcdx6htm9j".to_string(),
    ];
    for _ in 0..ROUNDS {
        let i = rng.gen_range(0..binary.len());
        let b = damaged(&mut rng, &binary[i]);
        try_all_binary(&b);
        let i = rng.gen_range(0..text.len());
        let t = damaged(&mut rng, text[i].as_bytes());
        try_all_text(&String::from_utf8_lossy(&t));
    }
}
