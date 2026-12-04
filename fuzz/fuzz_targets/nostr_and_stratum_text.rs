//! Text from relays, peers, miners and firmware: Nostr events (and the rotation
//! and upstream-terms events read from them), relay frames, keys, addresses,
//! display hashes and Stratum passwords.
#![no_main]

use base64::Engine as _;
use hub_api::nip98::{self, Named};
use hub_api::relay::parse_relay_msg;
use hub_api::split::{parse_password, Serves, Split};
use hubledger::btc;
use hubledger::fpps::{parse_terms_event, parse_terms_event_by};
use hubledger::keyrot::parse_rotation;
use hubledger::keys::{parse_miner_id, parse_pubkey};
use hubledger::nostr::Event;
use hubledger::Key32;
use libfuzzer_sys::fuzz_target;
use sv2_link::key::{parse_authority_pubkey, parse_authority_secret};

/// The NIP-98 checks a hub runs on an `Authorization` header, on the raw text
/// and on the text as the base64 event it should carry.
fn http_auth(s: &str) {
    let _ = nip98::path_and_query(s);
    if let Some(o) = nip98::origin(s) {
        let _ = nip98::is_loopback(&o);
    }
    let _ = nip98::is_loopback(s);
    let _ = nip98::named_hub(Some(s), |k| k.0[0] & 1 == 0);
    let _ = nip98::named_hub(None, |_| true);
    let b64 = base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
    for header in [s.to_string(), format!("Nostr {b64}")] {
        for named in [Named::None, Named::This, Named::Other] {
            let _ = nip98::verify(
                &header,
                &Key32([2; 32]),
                "GET",
                "https://hub.example",
                named,
                "/miner/x?hub=1",
                1_800_000_000,
            );
        }
    }
}

fn text(s: &str) {
    let _ = parse_relay_msg(s);
    let _ = parse_pubkey(s);
    let _ = parse_miner_id(s);
    for chain in [
        None,
        Some("mainnet"),
        Some("testnet"),
        Some("signet"),
        Some("regtest"),
    ] {
        let _ = btc::address_to_script(s, chain);
    }
    let _ = btc::any_address_to_script(s);
    let _ = btc::from_display_hex(s);
    let _ = parse_authority_pubkey(s);
    let _ = parse_authority_secret(s);
    http_auth(s);
    let _ = Split::parse(s);
    let _ = Serves::parse(s);
    for port in ["federation", "upstream", "split"] {
        let serves = Serves::parse(port).expect("a port kind");
        for default in [
            Split::Auto,
            Split::FEDERATION,
            Split::UPSTREAM,
            Split::Fixed(5_000),
        ] {
            if let Ok(route) = parse_password(s, serves, default) {
                if let Split::Fixed(bps) = route.split {
                    assert!(bps <= 10_000, "split of {bps} bps from {s:?}");
                }
            }
        }
    }
    if let Ok(ev) = serde_json::from_str::<Event>(s) {
        event(&ev);
    }
}

fn event(ev: &Event) {
    let _ = ev.verify();
    let _ = ev.tag("d");
    let _ = parse_rotation(ev, ev);
    let key = parse_pubkey(&ev.pubkey).unwrap_or(Key32([2; 32]));
    let _ = parse_terms_event(&key, ev);
    let _ = parse_terms_event_by(&[key, Key32([3; 32])], ev);
}

fuzz_target!(|data: &[u8]| {
    match std::str::from_utf8(data) {
        Ok(s) => text(s),
        Err(_) => text(&String::from_utf8_lossy(data)),
    }
    // A rotation and its confirmation are two events; the input may hold both,
    // one per line.
    if let Ok(s) = std::str::from_utf8(data) {
        if let Some((a, b)) = s.split_once('\n') {
            if let (Ok(r), Ok(c)) = (
                serde_json::from_str::<Event>(a),
                serde_json::from_str::<Event>(b),
            ) {
                let _ = parse_rotation(&r, &c);
            }
        }
    }
});
