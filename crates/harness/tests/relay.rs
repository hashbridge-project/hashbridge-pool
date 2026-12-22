//! A hub on a NIP-01 relay (Reference schemas, "Relay policy"): it publishes its
//! announcement and its snapshot headers, takes payout bindings from the relay as it
//! does from `POST /binding`, and catches up after falling behind. The auditor
//! compares what the hub serves against what it published there (rule 3), and a hub
//! that signed a different header for relays fails, with the evidence on the relay.

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, hub_config};
use harness::relay_sim::SimRelay;
use hub_api::config::StratumCfg;
use hub_api::relay::{self, Published, RelayConn};
use hub_api::{api, stratum, Engine};
use hubledger::keys::address_miner_id;
use hubledger::nostr::kinds;
use hubledger::types::{Path, SnapshotHeader};
use hubledger::SigningKey;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DIFF: f64 = 1.0 / 65536.0;

struct Hub {
    engine: Arc<Mutex<Engine>>,
    api_url: String,
    hub: hubledger::Key32,
    chain: Arc<SimChain>,
    stratum: String,
}

/// A standalone hub with an upstream port (solo jobs paying the hub), whose only
/// record of a snapshot is its own signature.
async fn hub(relay_url: &str, equivocate: bool) -> Hub {
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 256.0), 2));
    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stratum_addr = sl.local_addr().unwrap().to_string();
    cfg.stratum = vec![StratumCfg {
        listen: stratum_addr.clone(),
        path: "upstream".into(),
        start_difficulty: DIFF,
        min_difficulty: DIFF,
        max_difficulty: DIFF,
        ..Default::default()
    }];
    cfg.identity.relays = vec![relay_url.to_string()];
    cfg.cheats.equivocate_header = equivocate;
    cfg.validate().unwrap();
    let key = cfg.hub_key().unwrap();
    let hub = key.pubkey();
    let engine = Arc::new(Mutex::new(
        Engine::new(cfg.clone(), key, chain.clone(), None, None).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(stratum::run_driver(engine.clone(), tx, 100));
    tokio::spawn(stratum::run_upstream_driver(engine.clone(), up_tx, 100));
    let feeds = stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx);
    tokio::spawn(stratum::serve(
        engine.clone(),
        sl,
        cfg.stratum[0].clone(),
        feeds,
    ));
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", al.local_addr().unwrap());
    tokio::spawn(api::serve(engine.clone(), al));
    {
        let (engine, url) = (engine.clone(), relay_url.to_string());
        std::thread::spawn(move || relay::run(engine, url));
    }
    Hub {
        engine,
        api_url,
        hub,
        chain,
        stratum: stratum_addr,
    }
}

fn mine(url: &str, user: String, stop: &Arc<AtomicBool>) -> Arc<hb_miner::client::MinerStats> {
    let s = Arc::new(hb_miner::client::MinerStats::default());
    let cfg = hb_miner::client::MinerConfig {
        url: url.into(),
        user,
        password: "x".into(),
        threads: 1,
    };
    let (stop, stats) = (stop.clone(), s.clone());
    std::thread::spawn(move || hb_miner::client::mine_forever(&cfg, stop, stats));
    s
}

async fn wait_for(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !ok() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn audit(h: &Hub, relay_url: &str, script: Vec<u8>) -> auditor::Report {
    let (chain, api_url, hub, relay_url) = (
        h.chain.clone(),
        h.api_url.clone(),
        h.hub,
        relay_url.to_string(),
    );
    tokio::task::spawn_blocking(move || {
        let src = auditor::NodeSources::new(api_url, chain, Some(script.clone()), 0)
            .with_relays(vec![relay_url], true);
        auditor::audit(
            &auditor::AuditConfig {
                miner_npub: address_miner_id(&script),
                // An address miner's key only signs evidence.
                miner_key: Some(SigningKey::from_seed("relay-evidence-key")),
                hub_npub: hub,
                expected_script: Some(script),
                donation_bps: None,
                accepted_mode: Default::default(),
                accepted_shares: None,
                grace_blocks: 0,
                credit_tolerance_ppm: 0,
                chain: "regtest".into(),
                path: Path::Upstream,
                known_terms: vec![],
                federation_id: None,
                limits: None,
                split: None,
                account: None,
                pool_days_file: None,
                account_since_ms: None,
                max_unpaid_sats: None,
                max_interval_days: None,
                max_settle_days: None,
                max_outage_secs_per_day: None,
                genesis_share_hash: None,
                ehash_wallet_file: None,
                max_ehash_hold_days: None,
                clock: Default::default(),
            },
            &src,
        )
        .unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_publishes_to_its_relay_and_takes_bindings_from_it() {
    let sim = SimRelay::start();
    let h = hub(&sim.url, false).await;

    // The announcement names the hub's API and relay.
    wait_for("the announcement", 20, || {
        !sim.events_of_kind(kinds::HUB_ANNOUNCEMENT).is_empty()
    })
    .await;
    let ann = sim.events_of_kind(kinds::HUB_ANNOUNCEMENT).remove(0);
    assert_eq!(ann.pubkey, h.hub.hex());
    assert_eq!(ann.tag("d"), Some("hub"));
    assert_eq!(ann.tag("chain"), Some("regtest"));
    assert_eq!(ann.tag("relay"), Some(sim.url.as_str()));
    assert!(ann.verify());

    // A miner binds through the relay alone; the hub never hears from it directly.
    let miner = SigningKey::from_seed("relay-miner");
    let script = p2wpkh_for(b"relay-miner");
    let binding = hb_miner::binding_event(
        &miner,
        &hb_miner::BindingSpec {
            hub: Some(h.hub),
            payout_script: &script,
            address: None,
            donation_bps: None,
            alias: None,
            chain: "regtest",
            public: false,
        },
        hubledger::util::now_ms() / 1000,
    );
    {
        let (url, ev) = (sim.url.clone(), binding.clone());
        let took = tokio::task::spawn_blocking(move || {
            let mut c = RelayConn::connect(&url).unwrap();
            c.publish(&ev).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(took, Published::Accepted);
    }
    let npub = miner.pubkey();
    wait_for("the relay's binding to reach the hub", 20, || {
        let body = h.engine.lock().unwrap().miner_body(Path::Federation, &npub);
        !body["binding"].is_null()
    })
    .await;
    let metrics = h.engine.lock().unwrap().metrics_text();
    assert!(metrics.contains("hb_relay_bindings_total 1"), "{metrics}");
    assert!(metrics.contains("hb_relays_connected 1"), "{metrics}");

    // A worker mines: its upstream snapshots reach the relay as the API serves them.
    let stop = Arc::new(AtomicBool::new(false));
    let addr_script = p2wpkh_for(b"relay-address-miner");
    let addr = harness::pool_sim::address_for(&addr_script);
    let stats = mine(&h.stratum, format!("{addr}.cpu0"), &stop);
    wait_for("shares", 60, || {
        stats.accepted.load(Ordering::Relaxed) >= 20
    })
    .await;
    wait_for("snapshot headers on the relay", 30, || {
        sim.events_of_kind(kinds::SNAPSHOT_HEADER).len() >= 3
    })
    .await;
    for ev in sim.events_of_kind(kinds::SNAPSHOT_HEADER) {
        assert!(ev.verify());
        let header = SnapshotHeader::from_bytes(&hex::decode(&ev.content).unwrap()).unwrap();
        assert_eq!(header.path, Path::Upstream);
        assert_eq!(
            ev.tag("d"),
            Some(format!("upstream:{}", header.snapshot_seq).as_str())
        );
    }

    // The honest hub's audit compares headers against the relay and passes.
    let r = audit(&h, &sim.url, addr_script.clone()).await;
    stop.store(true, Ordering::Relaxed);
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    assert!(r.snapshots_checked > 0, "no snapshots checked");
    assert!(
        r.relay_headers_checked > 0,
        "no header compared against the relay"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_catches_up_from_its_cursor_without_repeats() {
    let sim = SimRelay::start();
    let h = hub(&sim.url, false).await;
    let stop = Arc::new(AtomicBool::new(false));
    let script = p2wpkh_for(b"cursor-miner");
    let addr = harness::pool_sim::address_for(&script);
    let stats = mine(&h.stratum, format!("{addr}.cpu0"), &stop);
    wait_for("shares", 60, || {
        stats.accepted.load(Ordering::Relaxed) >= 10
    })
    .await;
    stop.store(true, Ordering::Relaxed);

    // A second relay, never connected, starts from nothing and is given everything
    // in order, batch by batch; once its cursor has advanced, nothing is repeated.
    let e = h.engine.clone();
    let url = "ws://other.invalid";
    let mut seqs = Vec::new();
    loop {
        let batch = e.lock().unwrap().relay_batch(url, 5);
        let new_headers: Vec<u32> = batch
            .events
            .iter()
            .filter(|ev| ev.kind == kinds::SNAPSHOT_HEADER)
            .map(|ev| {
                SnapshotHeader::from_bytes(&hex::decode(&ev.content).unwrap())
                    .unwrap()
                    .snapshot_seq
            })
            .collect();
        let done = batch.events.is_empty();
        e.lock().unwrap().relay_advance(url, &batch.next);
        if done {
            break;
        }
        seqs.extend(new_headers);
    }
    assert!(!seqs.is_empty());
    assert!(
        seqs.windows(2).all(|w| w[0] < w[1]),
        "headers out of order or repeated: {seqs:?}"
    );
    // The cursor survives in the store: asking again gives nothing new.
    let again = e.lock().unwrap().store().relay_cursor(url).unwrap();
    assert_eq!(again.upstream_seq, *seqs.last().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_tells_relays_another_ledger_fails_rule_3() {
    let sim = SimRelay::start();
    let h = hub(&sim.url, true).await;
    let stop = Arc::new(AtomicBool::new(false));
    let script = p2wpkh_for(b"equivocation-miner");
    let addr = harness::pool_sim::address_for(&script);
    let stats = mine(&h.stratum, format!("{addr}.cpu0"), &stop);
    wait_for("shares", 60, || {
        stats.accepted.load(Ordering::Relaxed) >= 20
    })
    .await;
    wait_for("snapshot headers on the relay", 30, || {
        sim.events_of_kind(kinds::SNAPSHOT_HEADER).len() >= 3
    })
    .await;
    let r = audit(&h, &sim.url, script).await;
    stop.store(true, Ordering::Relaxed);
    let on_rule_3: Vec<_> = r.failures.iter().filter(|f| f.rule == 3).collect();
    assert!(!on_rule_3.is_empty(), "rule 3 passed: {:?}", r.failures);
    assert!(
        on_rule_3[0].detail.contains("another header"),
        "{:?}",
        on_rule_3[0]
    );
    assert!(
        r.failures.iter().all(|f| f.rule == 3),
        "only rule 3 should fail: {:?}",
        r.failures
    );
    // The evidence is on the relay for anyone to re-check.
    assert!(!sim.events_of_kind(kinds::EVIDENCE).is_empty());
}
