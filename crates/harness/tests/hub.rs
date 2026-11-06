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

/// A rejected share is counted by why, in `hb_share_rejections_total`, and against its
/// worker, a stale one apart from the rest.
#[test]
fn rejected_shares_are_counted_by_reason() {
    use harness::chain::SimChain;
    use harness::load::{bits_for, grind, hub_config, hub_key, MIN_DIFFICULTY};
    use hub_api::engine::SubmitError;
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
    assert_eq!(refused(&mut e, &p), SubmitError::Duplicate);
    let mut hard = grind(&job, [0, 0, 0, 1], 2, target);
    hard.targets = vec![target_from_difficulty(1e12)];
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
