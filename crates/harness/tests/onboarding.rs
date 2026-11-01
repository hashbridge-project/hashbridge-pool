//! ADR-006 §6: a bitcoin address is a complete identity. A stratum username
//! `<address>[.worker]` resolves to the address's miner id and binds the
//! address's script at authorize, with no event; npub and alias usernames
//! resolve as before. Mining as an address end to end, through the node IPC
//! and the auditor, is `tests/node.rs`; surviving a restart is
//! `tests/storage.rs`.

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, hub_config, hub_key, MIN_DIFFICULTY};
use hb_miner::{binding_event, BindingSpec};
use hub_api::Engine;
use hubledger::btc::script_to_address;
use hubledger::keys::address_miner_id;
use hubledger::types::Path;
use hubledger::util::now_ms;
use hubledger::SigningKey;
use std::sync::Arc;

#[test]
fn usernames_resolve_addresses_npubs_and_aliases() {
    let chain = Arc::new(SimChain::new(bits_for(MIN_DIFFICULTY), 10));
    let mut e = Engine::new(hub_config(None, "full", 30), hub_key(), chain, None, None).unwrap();
    let p2tr = [&[0x51, 0x20][..], &[5u8; 32]].concat();
    let addr = script_to_address(&p2tr, "regtest").unwrap();
    let id = address_miner_id(&p2tr);

    // An address resolves to its id and script; nothing is bound until it
    // authorizes. Upper case is the same address, and no worker is "default".
    let u = e.resolve_username(&format!("{addr}.rig")).unwrap();
    assert_eq!(u.miner, id);
    assert_eq!(u.worker, "rig");
    assert_eq!(u.address_script.as_deref(), Some(&p2tr[..]));
    assert!(e.state.bindings.is_empty());
    let u = e.resolve_username(&addr.to_uppercase()).unwrap();
    assert_eq!((u.miner, u.worker.as_str()), (id, "default"));

    // Authorize binds it at once to its own script at the hub's donation
    // rate, publicly, and a second worker changes nothing.
    assert_eq!(
        e.authorize(&format!("{addr}.rig")).unwrap(),
        (id, "rig".to_string())
    );
    e.authorize(&format!("{addr}.rig2")).unwrap();
    let st = e.state.bindings[&id].clone();
    let b = st.active.unwrap();
    assert!(st.pending.is_none());
    assert_eq!(b.payout_script, p2tr);
    assert!(b.raw_event.is_none() && b.public && b.donation_bps.is_none());
    assert!(e.is_public_miner(&id));
    assert_eq!(e.store().count("bindings").unwrap(), 1);
    let page = e.miner_body(Path::Federation, &id);
    assert_eq!(page["binding"]["addr"], addr.as_str());
    assert!(page["binding"]["event_id"].is_null());
    assert!(page["warning"].is_null());

    // npub, hex and alias usernames resolve as before, with no script.
    let k = SigningKey::from_seed("onboarding npub");
    let u = e.resolve_username(&format!("{}.rig", k.npub())).unwrap();
    assert_eq!((u.miner, u.address_script), (k.pubkey(), None));
    assert_eq!(
        e.resolve_username(&k.pubkey().hex()).unwrap().miner,
        k.pubkey()
    );
    let hub = e.hub_npub();
    let script = p2wpkh_for(b"onboarding npub");
    let bind = |alias: &str, at: u64| {
        binding_event(
            &k,
            &BindingSpec {
                hub: Some(hub),
                payout_script: &script,
                address: None,
                donation_bps: None,
                alias: Some(alias),
                chain: "regtest",
                public: false,
            },
            at,
        )
    };
    let now = now_ms() / 1000;
    e.apply_binding(&bind("rig-7", now)).unwrap();
    let u = e.authorize("rig-7.a").map(|x| x.0);
    assert_eq!(u, Ok(k.pubkey()));

    // A witness v1 address with a 2-byte program is 16 characters of
    // [a-z0-9]: a valid alias by shape. It is refused as an alias, so it can
    // never shadow an address, and refused as a username, since a payee list
    // cannot carry its script.
    let short = script_to_address(&[0x51, 0x02, 1, 2], "regtest").unwrap();
    assert!(short.len() <= 24, "{short}");
    let err = e.apply_binding(&bind(&short, now + 1)).unwrap_err();
    assert!(err.contains("look like an address"), "{err}");
    let err = e.authorize(&format!("{short}.rig")).unwrap_err();
    assert!(err.contains("non-standard"), "{err}");
    let v2 = script_to_address(&[&[0x52, 0x20][..], &[1u8; 32]].concat(), "regtest").unwrap();
    assert!(e.authorize(&v2).unwrap_err().contains("non-standard"));
    // An address for another network, and a name that is nothing.
    let signet = script_to_address(&p2tr, "signet").unwrap();
    let err = e.authorize(&format!("{signet}.rig")).unwrap_err();
    assert!(err.contains("expected bcrt"), "{err}");
    let err = e.authorize("nobody.rig").unwrap_err();
    assert!(err.contains("unknown user"), "{err}");
    // Nothing refused left a binding behind.
    assert_eq!(e.state.bindings.len(), 2);
    assert_eq!(e.store().count("bindings").unwrap(), 2);
}
