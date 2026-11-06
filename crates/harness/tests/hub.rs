//! Hub behaviour beyond the audit rules: sidecar outage fallback, NIP-98 on miner
//! pages, signed envelopes, binding over HTTP.

use harness::{Devnet, DevnetConfig};
use hubledger::canon::Envelope;
use std::time::Duration;

fn cfg() -> DevnetConfig {
    DevnetConfig {
        hubs: 1,
        miners_per_hub: 1,
        local_difficulty: 1.0 / 16384.0,
        federation_difficulty: 1.0 / 2048.0,
        bitcoin_difficulty: 1.0 / 64.0,
        external_block_secs: 0.5,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sidecar_outage_falls_back_and_recovers() {
    let net = Devnet::start(cfg()).await.unwrap();
    net.start_mining();
    let link = net.hubs[0].link.clone().unwrap();
    assert!(
        net.wait_for(Duration::from_secs(30), |n| n.miners[0]
            .stats
            .accepted
            .load(std::sync::atomic::Ordering::Relaxed)
            > 5)
            .await
    );

    link.set_down(true);
    assert!(
        net.wait_for(Duration::from_secs(20), |n| n.hubs[0]
            .engine
            .lock()
            .unwrap()
            .standalone_fallback)
            .await,
        "hub never fell back to standalone"
    );
    let before = net.miners[0]
        .stats
        .accepted
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        net.wait_for(Duration::from_secs(20), |n| n.miners[0]
            .stats
            .accepted
            .load(std::sync::atomic::Ordering::Relaxed)
            > before + 5)
            .await,
        "miners stopped getting work during the outage"
    );
    let job = net.hubs[0]
        .engine
        .lock()
        .unwrap()
        .current_job()
        .cloned()
        .unwrap();
    assert!(
        !job.federated,
        "standalone job still claims the federation coinbase"
    );

    link.set_down(false);
    assert!(
        net.wait_for(Duration::from_secs(20), |n| !n.hubs[0]
            .engine
            .lock()
            .unwrap()
            .standalone_fallback)
            .await,
        "hub never rejoined the federation"
    );
    assert!(
        net.hubs[0]
            .engine
            .lock()
            .unwrap()
            .current_job()
            .unwrap()
            .federated
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn miner_page_requires_nip98_and_responses_are_signed() {
    let net = Devnet::start(cfg()).await.unwrap();
    net.start_mining();
    assert!(
        net.wait_for(Duration::from_secs(30), |n| n.miners[0]
            .stats
            .accepted
            .load(std::sync::atomic::Ordering::Relaxed)
            > 3)
            .await
    );
    let api = net.hubs[0].api_url.clone();
    let miner = net.miners[0].key.clone();
    let other = hubledger::SigningKey::from_seed("someone else");
    let hub = net.hubs[0].key.pubkey();
    tokio::task::spawn_blocking(move || {
        let url = format!("{api}/miner/{}", miner.npub());
        match ureq::get(&url).call() {
            Err(ureq::Error::Status(401, _)) => {}
            other => panic!(
                "expected 401 without auth, got {:?}",
                other.map(|r| r.status())
            ),
        }
        let bad =
            hub_api::nip98::auth_header(&other, "GET", &url, hubledger::util::now_ms() / 1000);
        assert!(matches!(
            ureq::get(&url).set("Authorization", &bad).call(),
            Err(ureq::Error::Status(401, _))
        ));
        let good =
            hub_api::nip98::auth_header(&miner, "GET", &url, hubledger::util::now_ms() / 1000);
        let env: Envelope = ureq::get(&url)
            .set("Authorization", &good)
            .call()
            .unwrap()
            .into_json()
            .unwrap();
        assert!(env.verify());
        assert_eq!(env.hub_npub, hub);
        assert_eq!(env.body["workers"].as_array().unwrap().len(), 1);
        assert!(!env.body["receipts_recent"].as_array().unwrap().is_empty());

        let env: Envelope = ureq::get(&format!("{api}/hub"))
            .call()
            .unwrap()
            .into_json()
            .unwrap();
        assert!(env.verify());
        assert_eq!(env.body["mode"], "federated");
        assert!(matches!(
            ureq::get(&format!("{api}/ledger/999999")).call(),
            Err(ureq::Error::Status(404, _))
        ));
        assert!(matches!(
            ureq::post(&format!("{api}/ehash/blind")).send_json(serde_json::json!({})),
            Err(ureq::Error::Status(501, _))
        ));
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binding_over_http_with_alias_and_change_delay() {
    let net = Devnet::start(DevnetConfig {
        external_block_secs: 0.0,
        ..cfg()
    })
    .await
    .unwrap();
    let api = net.hubs[0].api_url.clone();
    let hub = net.hubs[0].key.pubkey();
    let k = hubledger::SigningKey::from_seed("http binder");
    let s1 = harness::devnet::p2wpkh_for(b"s1");
    let s2 = harness::devnet::p2wpkh_for(b"s2");
    let spec = |script: &'static [u8], alias: Option<&'static str>| hb_miner::BindingSpec {
        hub: Some(hub),
        payout_script: script,
        address: None,
        donation_bps: Some(0),
        alias,
        chain: "regtest",
        public: false,
    };
    let s1: &'static [u8] = Box::leak(s1.into_boxed_slice());
    let s2: &'static [u8] = Box::leak(s2.into_boxed_slice());
    let e1 = hb_miner::binding_event(&k, &spec(s1, Some("bitaxe-7")), 1000);
    let e2 = hb_miner::binding_event(&k, &spec(s2, Some("bitaxe-7")), 1001);
    let squatter = hb_miner::binding_event(
        &hubledger::SigningKey::from_seed("squat"),
        &spec(s1, Some("bitaxe-7")),
        1002,
    );
    let engine = net.hubs[0].engine.clone();
    tokio::task::spawn_blocking(move || {
        ureq::post(&format!("{api}/binding"))
            .send_json(serde_json::to_value(&e1).unwrap())
            .unwrap();
        assert!(
            ureq::post(&format!("{api}/binding"))
                .send_json(serde_json::to_value(&e1).unwrap())
                .is_err(),
            "replay accepted"
        );
        assert!(
            ureq::post(&format!("{api}/binding"))
                .send_json(serde_json::to_value(&squatter).unwrap())
                .is_err(),
            "alias squatted"
        );
        ureq::post(&format!("{api}/binding"))
            .send_json(serde_json::to_value(&e2).unwrap())
            .unwrap();
    })
    .await
    .unwrap();
    let e = engine.lock().unwrap();
    let b = &e.state.bindings[&k.pubkey()];
    assert_eq!(
        b.active.as_ref().unwrap().payout_script,
        s1,
        "script change applied before the delay"
    );
    assert_eq!(b.pending.as_ref().unwrap().payout_script, s2);
    assert_eq!(
        e.resolve_username("bitaxe-7.rig").unwrap().miner,
        k.pubkey()
    );
}

/// The API's public edges: a rate limit that counts the clients behind a trusted proxy
/// apart (and says when to come back), a miner's upstream days as private as its page,
/// a NIP-98 token good for this hub's origin only, small request bodies, and a UI that
/// is never framed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_apis_public_edges() {
    use harness::chain::SimChain;
    use harness::load::{bits_for, hub_config, hub_key, MIN_DIFFICULTY};
    use hub_api::Engine;
    use std::sync::{Arc, Mutex};

    let chain = Arc::new(SimChain::new(bits_for(MIN_DIFFICULTY), 10));
    let mut cfg = hub_config(None, "normal", 30);
    cfg.api.rate_limit_rps = 3;
    cfg.api.trusted_proxies = vec!["127.0.0.1".into()];
    let engine = Arc::new(Mutex::new(
        Engine::new(cfg, hub_key(), chain, None, None).unwrap(),
    ));
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", al.local_addr().unwrap());
    engine.lock().unwrap().cfg.api.public_base_url = "https://hub.example".into();
    let hub = engine.lock().unwrap().hub_npub();
    tokio::spawn(hub_api::api::serve(engine.clone(), al));
    tokio::task::spawn_blocking(move || {
        // One client behind the proxy runs out; another, behind the same proxy, does not.
        let from = |client: &str| {
            ureq::get(&format!("{api}/hub"))
                .set("X-Forwarded-For", &format!("1.1.1.1, {client}"))
                .call()
        };
        let limited = (0..30)
            .map(|_| from("203.0.113.1"))
            .find_map(|r| match r {
                Err(ureq::Error::Status(429, r)) => Some(r),
                _ => None,
            })
            .expect("one client was never limited");
        assert_eq!(limited.header("Retry-After"), Some("1"));
        from("203.0.113.2").expect("another client behind the proxy was limited");
        std::thread::sleep(Duration::from_millis(1100));

        // A miner's upstream days are private, as its page is.
        let miner = hubledger::SigningKey::from_seed("private miner");
        let days = format!("/upstream/days/{}", miner.pubkey().hex());
        assert!(matches!(
            ureq::get(&format!("{api}{days}")).call(),
            Err(ureq::Error::Status(401, _))
        ));
        // A token for another hub's origin opens nothing here; one for this hub's does.
        let page = format!("/miner/{}", miner.npub());
        let now = hubledger::util::now_ms() / 1000;
        let token = |origin: &str| {
            hub_api::nip98::auth_header(&miner, "GET", &format!("{origin}{page}"), now)
        };
        match ureq::get(&format!("{api}{page}"))
            .set("Authorization", &token("https://other.example"))
            .call()
        {
            Err(ureq::Error::Status(401, r)) => {
                let msg = r.into_string().unwrap();
                assert!(msg.contains("this hub is https://hub.example"), "{msg}");
            }
            other => panic!("another hub's token: {:?}", other.map(|r| r.status())),
        }
        ureq::get(&format!("{api}{page}"))
            .set("Authorization", &token("https://hub.example"))
            .call()
            .unwrap();
        std::thread::sleep(Duration::from_millis(1100));

        // A query naming this hub's key, as the auditor's and the web UI's do: taken
        // whatever address the client signed for. Naming another hub's: refused,
        // though signed where this hub would take it.
        let named = |key: &hubledger::Key32| format!("{page}?hub={}", key.hex());
        let signed_at = |origin: &str, path: &str| {
            hub_api::nip98::auth_header(&miner, "GET", &format!("{origin}{path}"), now)
        };
        ureq::get(&format!("{api}{}", named(&hub)))
            .set(
                "Authorization",
                &signed_at("http://192.168.1.5:8080", &named(&hub)),
            )
            .call()
            .unwrap();
        let other_hub = hubledger::SigningKey::from_seed("another hub").pubkey();
        match ureq::get(&format!("{api}{}", named(&other_hub)))
            .set(
                "Authorization",
                &signed_at("https://hub.example", &named(&other_hub)),
            )
            .call()
        {
            Err(ureq::Error::Status(401, _)) => {}
            other => panic!(
                "a token naming another hub: {:?}",
                other.map(|r| r.status())
            ),
        }
        // `/hub` says which origin a token without `hub=` must name.
        let env: Envelope = ureq::get(&format!("{api}/hub"))
            .call()
            .unwrap()
            .into_json()
            .unwrap();
        assert_eq!(env.body["public_base_url"], "https://hub.example");
        std::thread::sleep(Duration::from_millis(1100));

        // A binding is under 1 KB: a body of 20 KB is refused unread.
        let big = format!("{{\"pad\":\"{}\"}}", "x".repeat(20_000));
        match ureq::post(&format!("{api}/binding"))
            .set("Content-Type", "application/json")
            .send_string(&big)
        {
            Err(ureq::Error::Status(413, _)) => {}
            other => panic!("a big binding: {other:?}"),
        }
        // The UI, where an nsec may be typed, is never framed.
        let ui = ureq::get(&format!("{api}/ui/")).call().unwrap();
        let csp = ui
            .header("Content-Security-Policy")
            .unwrap_or("")
            .to_string();
        assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
        assert_eq!(ui.header("X-Frame-Options"), Some("DENY"));
    })
    .await
    .unwrap();
}

/// A rejected share is counted by why, in `hb_share_rejections_total`, and against its
/// worker, a stale one apart from the rest.
#[test]
fn rejected_shares_are_counted_by_reason() {
    use harness::chain::SimChain;
    use harness::load::{bits_for, grind, hub_config, hub_key, MIN_DIFFICULTY};
    use hub_api::engine::{DuplicateBy, SubmitError};
    use hub_api::Engine;
    use hubledger::target::{normalize, target_from_difficulty};
    use std::sync::Arc;

    let chain = Arc::new(SimChain::new(bits_for(MIN_DIFFICULTY * 1e6), 100));
    let mut e = Engine::new(hub_config(None, "normal", 30), hub_key(), chain, None, None).unwrap();
    let script = harness::devnet::p2wpkh_for(b"rejecting miner");
    let addr = hubledger::btc::script_to_address(&script, "regtest").unwrap();
    let (miner, _) = e.authorize(&format!("{addr}.rig")).unwrap();
    e.refresh().unwrap();
    let job = e.current_job().cloned().unwrap();
    let target = normalize(target_from_difficulty(MIN_DIFFICULTY));

    let p = grind(&job, [0, 0, 0, 1], 1, target);
    e.submit(miner, "rig", &p).unwrap();
    let refused =
        |e: &mut Engine, p: &hub_api::engine::SubmitParams| e.submit(miner, "rig", p).unwrap_err();
    // The same submission again, known by its job, which names when it came.
    match refused(&mut e, &p) {
        SubmitError::Duplicate(of) => {
            assert_eq!((of.by, of.job), (DuplicateBy::Submission, Some(job.job_id)));
            assert!(of.accepted_ms > 0);
        }
        other => panic!("{other:?}"),
    }
    let mut hard = grind(&job, [0, 0, 0, 1], 2, target);
    hard.target = target_from_difficulty(1e12);
    assert_eq!(refused(&mut e, &hard), SubmitError::LowDifficulty);
    let mut early = grind(&job, [0, 0, 0, 1], 3, target);
    early.ntime = 0;
    assert!(matches!(refused(&mut e, &early), SubmitError::Invalid(_)));
    let mut gone = p.clone();
    gone.job_id = u64::MAX;
    assert_eq!(refused(&mut e, &gone), SubmitError::JobNotFound);

    assert_eq!(e.metrics.shares_rejected, 4);
    let text = e.metrics_text();
    for reason in ["duplicate", "low_difficulty", "invalid", "job_not_found"] {
        let line = format!("hb_share_rejections_total{{reason=\"{reason}\"}} 1\n");
        assert!(text.contains(&line), "no {line} in\n{text}");
    }
    assert!(text.contains("hb_shares_rejected_total 4\n"));
    let stale: u64 = e.state.workers.values().map(|w| w.stale).sum();
    let rejected: u64 = e.state.workers.values().map(|w| w.rejected).sum();
    assert_eq!((stale, rejected), (1, 3));
}
