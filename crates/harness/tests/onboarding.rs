//! ADR-006 §6: a bitcoin address is a complete identity. A stratum username
//! `<address>[.worker]` resolves to the address's miner id and binds the
//! address's script, with no event: `Engine::authorize` at once, a Stratum
//! session with the address's first accepted share (`tests/stratum.rs`). npub
//! and alias usernames resolve as before. Mining as an address end to end,
//! through the node IPC and the auditor, is `tests/node.rs`; surviving a
//! restart is `tests/storage.rs`.

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, grind, hub_config, hub_key, MIN_DIFFICULTY};
use hb_miner::{binding_event, BindingSpec};
use hub_api::Engine;
use hubledger::btc::script_to_address;
use hubledger::keys::address_miner_id;
use hubledger::nostr::{kinds, tag, Event};
use hubledger::target::{normalize, target_from_difficulty};
use hubledger::types::Path;
use hubledger::util::{now_ms, Clock};
use hubledger::{Key32, SigningKey};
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

/// The time now, or in an hour's last two minutes the next hour: a test's bindings
/// then count in one hour.
fn hour_clock() -> Clock {
    let now = now_ms();
    let into = now % 3_600_000;
    Clock::starting_at(if into > 3_480_000 {
        now - into + 3_601_000
    } else {
        now
    })
}

fn spec<'a>(hub: Key32, script: &'a [u8], alias: Option<&'a str>) -> BindingSpec<'a> {
    BindingSpec {
        hub: Some(hub),
        payout_script: script,
        address: None,
        donation_bps: None,
        alias,
        chain: "regtest",
        public: false,
    }
}

/// A binding is anyone's to send, so the hub bounds it: its size, tags and content,
/// its date, a payout script the share chain's payee list and the wallets can carry,
/// and how often one key rebinds. Each rebinding replaces the one before in the store.
#[test]
fn bindings_are_bounded() {
    let chain = Arc::new(SimChain::new(bits_for(MIN_DIFFICULTY), 10));
    let clock = hour_clock();
    let mut e = Engine::with_clock(
        hub_config(None, "full", 30),
        hub_key(),
        chain,
        None,
        None,
        clock.clone(),
    )
    .unwrap();
    let hub = e.hub_npub();
    let k = SigningKey::from_seed("bounded binder");
    let script = p2wpkh_for(b"bounded binder");
    let now = clock.now_ms() / 1000;
    let signed = |tags: Vec<Vec<String>>, content: &str, at: u64| {
        Event::new_signed(&k, kinds::PAYOUT_BINDING, tags, content.into(), at)
    };
    let tags = |script: &[u8]| {
        vec![
            tag("d", hub.hex()),
            tag("script", hex::encode(script)),
            tag("chain", "regtest"),
        ]
    };
    let refused = |e: &mut Engine, ev: &Event, says: &str| {
        let err = e.apply_binding(ev).unwrap_err();
        assert!(err.contains(says), "{says}: {err}");
    };

    // Too big, too many tags, a content, dated ahead of the hub.
    let mut big = tags(&script);
    big.push(tag("note", "x".repeat(5_000)));
    refused(&mut e, &signed(big, "", now), "bytes");
    let mut many = tags(&script);
    many.extend((0..20).map(|i| tag("t", i.to_string())));
    refused(&mut e, &signed(many, "", now), "tags");
    refused(&mut e, &signed(tags(&script), "hello", now), "content");
    refused(&mut e, &signed(tags(&script), "", now + 3_600), "future");

    // Scripts a payee list cannot carry, or no wallet can pay.
    for bad in [
        vec![0xff],
        [&[0x52, 0x20][..], &[1u8; 32]].concat(),
        [&[0x51, 0x14][..], &[1u8; 20]].concat(),
        [&[0x00, 0x14][..], &[1u8; 40]].concat(),
    ] {
        refused(
            &mut e,
            &signed(tags(&bad), "", now),
            "standard payout script",
        );
    }
    // P2PKH and P2SH are standard, as the node takes them.
    let p2pkh = [&[0x76, 0xa9, 0x14][..], &[2u8; 20], &[0x88, 0xac]].concat();
    let p2sh = [&[0xa9, 0x14][..], &[3u8; 20], &[0x87]].concat();
    e.apply_binding(&signed(tags(&p2pkh), "", now - 10))
        .unwrap();
    e.apply_binding(&signed(tags(&p2sh), "", now - 9)).unwrap();
    // The first is active, the second waits out the change delay.
    assert_eq!(e.store().count("bindings").unwrap(), 2);

    // Six an hour for one key; the store keeps the active one and the pending one.
    for i in 0..4 {
        e.apply_binding(&signed(tags(&script), "", now - 8 + i))
            .unwrap();
    }
    refused(&mut e, &signed(tags(&script), "", now - 2), "an hour");
    assert_eq!(e.store().count("bindings").unwrap(), 2);
    clock.advance_ms(3_600_000);
    // After an hour the tip last read is stale, and a change waits for a fresh one.
    e.tick();
    e.apply_binding(&signed(tags(&script), "", now - 1))
        .unwrap();
    assert_eq!(e.store().count("bindings").unwrap(), 2);
}

/// Keys that bind and never mine are bounded: only so many hold a binding at once (a
/// new one takes the place of the one the hub bound longest ago), each for 30 days
/// from its last one, then it is dropped with its alias. A key that has mined keeps
/// its binding. An alias its miner gives up stays its own for 30 days.
#[test]
fn bindings_of_keys_that_never_mine_are_bounded_and_expire() {
    use hub_api::engine::bindings::{ALIAS_HOLD_MS, MAX_UNWORKED_BINDINGS, UNWORKED_BINDING_MS};
    let chain = Arc::new(SimChain::new(bits_for(MIN_DIFFICULTY), 10));
    let clock = hour_clock();
    let mut e = Engine::with_clock(
        hub_config(None, "full", 30),
        hub_key(),
        chain,
        None,
        None,
        clock.clone(),
    )
    .unwrap();
    let hub = e.hub_npub();
    let script = p2wpkh_for(b"never mines");
    let now = clock.now_ms() / 1000;

    // A miner binds an alias, then moves to another: the first stays its own.
    let miner = SigningKey::from_seed("miner who mines");
    e.apply_binding(&binding_event(
        &miner,
        &spec(hub, &script, Some("rig-a")),
        now,
    ))
    .unwrap();
    e.apply_binding(&binding_event(
        &miner,
        &spec(hub, &script, Some("rig-b")),
        now + 1,
    ))
    .unwrap();
    let squatter = SigningKey::from_seed("squatter");
    let err = e
        .apply_binding(&binding_event(
            &squatter,
            &spec(hub, &script, Some("rig-a")),
            now,
        ))
        .unwrap_err();
    assert!(err.contains("taken"), "{err}");
    assert_eq!(e.resolve_username("rig-a.x").unwrap().miner, miner.pubkey());
    assert_eq!(e.resolve_username("rig-b.x").unwrap().miner, miner.pubkey());

    // The miner mines: its work is credited, so its binding is kept for good.
    e.refresh().unwrap();
    let job = e.current_job().cloned().unwrap();
    let target = normalize(target_from_difficulty(MIN_DIFFICULTY));
    let p = grind(&job, [0, 0, 0, 1], 1, target);
    e.submit(miner.pubkey(), "rig", &p).unwrap();

    // Keys that only bind fill the room there is for them. (The miner, which bound
    // before it mined, is not counted once the room is short.)
    let leaver = |i: usize| SigningKey::from_seed(&format!("binds and leaves {i}"));
    for i in 0..MAX_UNWORKED_BINDINGS {
        clock.advance_ms(1);
        e.apply_binding(&binding_event(&leaver(i), &spec(hub, &script, None), now))
            .unwrap();
    }
    assert_eq!(e.unworked_bindings(), MAX_UNWORKED_BINDINGS);
    let bound = |e: &Engine, k: &SigningKey| e.state.bindings.contains_key(&k.pubkey());
    // One more takes the place of the key the hub bound longest ago, which goes,
    // store and all: a full room keeps no new miner out.
    let late = SigningKey::from_seed("one too many");
    let bindings_stored = e.store().count("bindings").unwrap();
    clock.advance_ms(1);
    e.apply_binding(&binding_event(&late, &spec(hub, &script, None), now))
        .unwrap();
    assert_eq!(e.unworked_bindings(), MAX_UNWORKED_BINDINGS);
    assert!(bound(&e, &late) && !bound(&e, &leaver(0)));
    assert_eq!(e.store().count("bindings").unwrap(), bindings_stored);
    // A key that rebinds is bound anew: the next to go is the one after it. The
    // binding's own date is the sender's, and counts for nothing: one dated an hour
    // back, bound now, is the newest.
    clock.advance_ms(1);
    e.apply_binding(&binding_event(
        &leaver(1),
        &spec(hub, &script, None),
        now + 1,
    ))
    .unwrap();
    let back = SigningKey::from_seed("dated back");
    clock.advance_ms(1);
    e.apply_binding(&binding_event(
        &back,
        &spec(hub, &script, None),
        now - 3_600,
    ))
    .unwrap();
    clock.advance_ms(1);
    e.apply_binding(&binding_event(
        &SigningKey::from_seed("one more"),
        &spec(hub, &script, None),
        now,
    ))
    .unwrap();
    assert!(bound(&e, &leaver(1)) && bound(&e, &back));
    assert!(!bound(&e, &leaver(2)) && !bound(&e, &leaver(3)));
    assert_eq!(e.unworked_bindings(), MAX_UNWORKED_BINDINGS);
    // One that has mined still rebinds.
    e.apply_binding(&binding_event(
        &miner,
        &spec(hub, &script, Some("rig-b")),
        now + 2,
    ))
    .unwrap();

    // 30 days on, the keys that never mined are gone, store and all, and so is the
    // alias given up; the miner keeps its binding and the alias it uses. A tick drops
    // a few at a time.
    clock.advance_ms(UNWORKED_BINDING_MS.max(ALIAS_HOLD_MS) as i64 + 3_600_000);
    e.tick();
    assert!(e.state.bindings.len() > 1, "all dropped in one tick");
    for _ in 0..MAX_UNWORKED_BINDINGS {
        if e.state.bindings.len() == 1 {
            break;
        }
        e.tick();
    }
    assert_eq!(e.state.bindings.len(), 1);
    assert!(e.state.bindings.contains_key(&miner.pubkey()));
    assert_eq!(e.store().count("bindings").unwrap(), 1);
    assert_eq!(e.store().count("binding_state").unwrap(), 1);
    assert_eq!(e.unworked_bindings(), 0);
    assert!(e.resolve_username("rig-a.x").is_err());
    assert_eq!(e.resolve_username("rig-b.x").unwrap().miner, miner.pubkey());
    // Now the late key binds, and the freed alias is anyone's.
    let now = clock.now_ms() / 1000;
    e.apply_binding(&binding_event(&late, &spec(hub, &script, None), now))
        .unwrap();
    e.apply_binding(&binding_event(
        &squatter,
        &spec(hub, &script, Some("rig-a")),
        now,
    ))
    .unwrap();
    assert_eq!(
        e.resolve_username("rig-a.x").unwrap().miner,
        squatter.pubkey()
    );
}

/// A binding dated ahead is refused, so a relay's cursor never runs ahead of the
/// hub's clock; one written before that rule is held to it, less a margin, and each
/// relay has its own.
#[test]
fn a_relay_cursor_never_runs_ahead() {
    let chain = Arc::new(SimChain::new(bits_for(MIN_DIFFICULTY), 10));
    let mut e = Engine::new(hub_config(None, "full", 30), hub_key(), chain, None, None).unwrap();
    let hub = e.hub_npub();
    let k = SigningKey::from_seed("relay binder");
    let script = p2wpkh_for(b"relay binder");
    let now = e.now() / 1000;
    let ahead = binding_event(&k, &spec(hub, &script, None), 4_000_000_000);
    assert!(e.apply_relay_binding("wss://a", &ahead).is_err());
    let since = |e: &Engine, url: &str| e.relay_binding_filter(url)["since"].as_u64().unwrap();
    assert!(since(&e, "wss://a") <= now);
    e.apply_relay_binding(
        "wss://a",
        &binding_event(&k, &spec(hub, &script, None), now),
    )
    .unwrap();
    let a = since(&e, "wss://a");
    assert!(a < now && a + 2 * 86_400 > now, "{a}");
    assert_eq!(since(&e, "wss://b"), 0, "another relay starts at the start");
}
