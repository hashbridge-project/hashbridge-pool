//! TDR 06 build step 6: `split=auto` and audit rule 10 (U3), on a hub whose
//! federation path is a HashBridge node (`harness::pool_sim`, its share chain
//! and read API) and whose upstream path mines for the mock SV2 pool
//! (`harness::sv2_sim`), over a simulated UTC day boundary: the hub, its
//! chain, the node's shares and the auditor follow one [`Clock`] that starts
//! two and a half minutes before midnight.
//!
//! The node's shares are an eighth of a Bitcoin block each (share chain at
//! difficulty 1/2048, Bitcoin at 1/256), so with 10-second shares the
//! federation expects 32,400 blocks a month, and the hub's
//! `auto_target_blocks_per_month = 81,000` puts `f` at 40%: an auto worker
//! mines 60% upstream. The day before the clock starts has no shares, so the
//! first day takes the floor (10%: 90% upstream); once the share chain's
//! median time past passes midnight, the hub reads the first day's shares
//! from the node's API and routes the second day at 60%.
//!
//! - `an_honest_hub_passes_rules_1_to_10_for_split_and_auto_miners`: the day's
//!   value at `/split/auto` and `/hub`, each worker's work on the second day
//!   at its split, then (the clock moved a day on, both days settled and paid
//!   as the pool) federation audits passing rules 1 to 7 and 10, rule 10
//!   recomputing `f` from the share chain and the terms, and upstream audits
//!   passing rules 1 to 5, 8 and 9, for a `split=50` and a `split=auto` miner.
//! - `skew_split_is_caught_by_rule_10`: a hub that routes every split worker
//!   3 percentage points more to the federation than its split fails rule 10
//!   alone, for both miners, on each day it judges; the other rules pass
//!   (audited before any due is past its grace, since nobody pays this hub
//!   as the pool: rule 5 has nothing to count).

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use harness::sv2_sim::{self, Sim, SimConfig};
use hub_api::config::{CheatFlags, StratumCfg};
use hub_api::split::Split;
use hub_api::{api, fedwatch, node_link, stratum, sv2_upstream, Engine, SharedEngine};
use hubledger::canon::Envelope;
use hubledger::keys::address_miner_id;
use hubledger::target::share_weight;
use hubledger::types::Path;
use hubledger::util::Clock;
use hubledger::Key32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOKEN: &str = "test-token";
const DIFF: f64 = 1.0 / 65536.0;
const POOL_DIFF: f64 = 1.0 / 8192.0;
const DAY_MS: u64 = 86_400_000;
/// Receipts each miner has on the second day before its split is measured:
/// its session gets a job event every fraction of a second, so its error is
/// a few shares in this many.
const DAY_RECEIPTS: i64 = 1_200;

fn port(listen: String) -> StratumCfg {
    StratumCfg {
        listen,
        path: "split".into(),
        start_difficulty: DIFF,
        min_difficulty: DIFF,
        max_difficulty: DIFF,
        ..Default::default()
    }
}

struct Hub {
    engine: SharedEngine,
    chain: Arc<SimChain>,
    _sim: Arc<Sim>,
    clock: Clock,
    api_url: String,
    node_api: String,
    split_port: String,
    hub_npub: Key32,
    hub_script: Vec<u8>,
    node: Arc<Mutex<PoolStats>>,
    stop: Arc<AtomicBool>,
}

struct Miner {
    id: Key32,
    script: Vec<u8>,
    split: Split,
    stats: Arc<hb_miner::client::MinerStats>,
}

async fn start(cheats: CheatFlags, at_ms: u64) -> Hub {
    let clock = Clock::starting_at(at_ms);
    let chain = Arc::new(SimChain::with_clock(
        bits_for(1.0 / 256.0),
        2,
        clock.clone(),
    ));
    let sim = sv2_sim::start(
        &chain,
        SimConfig {
            channel_target: Some(sv2_sim::target_for(POOL_DIFF)),
            share_batch_size: 5,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let node = Arc::new(Mutex::new(PoolStats::default()));
    let sharechain = pool_sim::Sharechain::new(p2wpkh_for(b"split auto node"), 3);
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_addr = pl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_ipc(
        pl,
        chain.clone(),
        sharechain.clone(),
        1.0 / 2048.0,
        node.clone(),
        TOKEN.into(),
    ));
    let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_api = nl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_api(nl, sharechain));

    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let split_port = sl.local_addr().unwrap().to_string();
    cfg.stratum = vec![port(split_port.clone())];
    cfg.wallet.coinbase_maturity = 2;
    cfg.sidecar.node_url = Some(node_addr.clone());
    cfg.sidecar.node_token = Some(TOKEN.into());
    cfg.sidecar.api_url = Some(node_api.clone());
    // The split's terms: auto by default, f = 32,400 / 81,000 = 40%.
    cfg.split.auto_target_blocks_per_month = 81_000;
    cfg.split.auto_floor_bps = 1_000;
    cfg.split.auto_share_interval_secs = 10;
    let mut u = sv2_sim::upstream_cfg(&sim, "hub1");
    u.pool_fee_bps = 200;
    u.settle_days = 0;
    cfg.upstream = Some(u);
    cfg.cheats = cheats;
    cfg.validate().unwrap();
    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
    let hub_script = cfg.payout_script().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
    ));
    assert!(engine.lock().unwrap().auto_available());
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(node_link::run(
        engine.clone(),
        tx.clone(),
        node_link::NodeLinkCfg {
            url: node_addr,
            token: TOKEN.into(),
            payout_address: pool_sim::address_for(&hub_script),
        },
    ));
    tokio::spawn(fedwatch::run(
        engine.clone(),
        fedwatch::FedWatchCfg {
            api_url: node_api.clone(),
            api_user: None,
            api_password: None,
            params: pool_sim::SIM_PARAMS,
            poll_ms: 200,
        },
    ));
    tokio::spawn(stratum::run_driver(engine.clone(), tx, 100));
    tokio::spawn(stratum::run_upstream_driver(
        engine.clone(),
        up_tx.clone(),
        100,
    ));
    tokio::spawn(sv2_upstream::run(engine.clone(), up_tx));
    tokio::spawn(hub_api::engine::fpps::run(engine.clone(), 100));
    // The day's federation fraction, read from the node's share chain.
    tokio::spawn(hub_api::engine::split_auto::run(engine.clone(), 100));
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
        // The rest of the network: a block every 2 s.
        let chain = chain.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                chain.advance_with_fees(1, 25_000);
            }
        });
    }
    Hub {
        engine,
        chain,
        _sim: sim,
        clock,
        api_url,
        node_api,
        split_port,
        hub_npub,
        hub_script,
        node,
        stop: Arc::new(AtomicBool::new(false)),
    }
}

impl Hub {
    fn miner(&self, seed: &[u8], password: &str, split: Split) -> Miner {
        let script = p2wpkh_for(seed);
        let stats = Arc::new(hb_miner::client::MinerStats::default());
        let cfg = hb_miner::client::MinerConfig {
            url: self.split_port.clone(),
            user: format!("{}.cpu0", pool_sim::address_for(&script)),
            password: password.into(),
            threads: 2,
        };
        let (stop, s) = (self.stop.clone(), stats.clone());
        std::thread::spawn(move || hb_miner::client::mine_forever(&cfg, stop, s));
        Miner {
            id: address_miner_id(&script),
            script,
            split,
            stats,
        }
    }

    async fn wait(&self, secs: u64, what: &str, mut f: impl FnMut(&Hub) -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        while !f(self) {
            assert!(
                std::time::Instant::now() < deadline,
                "{what}: not within {secs} s; alerts {:?}",
                self.engine.lock().unwrap().alerts
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// The miner's receipted work per path signed in `[from_ms, to_ms)`, and
    /// how many receipts.
    fn work(&self, m: &Miner, from_ms: u64, to_ms: u64) -> ([u128; 2], i64) {
        let e = self.engine.lock().unwrap();
        let mut q = e
            .store()
            .conn()
            .prepare(
                "SELECT path, local_target FROM receipts WHERE npub = ?1
                   AND unix_ms >= ?2 AND unix_ms < ?3",
            )
            .unwrap();
        let rows = q
            .query_map((&m.id.0[..], from_ms as i64, to_ms as i64), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
            })
            .unwrap();
        let (mut w, mut n) = ([0u128; 2], 0);
        for row in rows {
            let (path, target) = row.unwrap();
            w[Path::parse(&path).unwrap().byte() as usize] += share_weight(target) as u128;
            n += 1;
        }
        (w, n)
    }

    async fn get(&self, path: &str) -> Envelope {
        let (url, hub) = (format!("{}{path}", self.api_url), self.hub_npub);
        tokio::task::spawn_blocking(move || {
            let env: Envelope = ureq::get(&url)
                .call()
                .unwrap_or_else(|e| panic!("{url}: {e}"))
                .into_json()
                .unwrap();
            assert!(env.verify() && env.hub_npub == hub, "{url}");
            env
        })
        .await
        .unwrap()
    }

    async fn audit(&self, path: Path, m: &Miner, grace_blocks: u32) -> auditor::Report {
        self.audit_at(path, m, grace_blocks, self.clock.clone())
            .await
    }

    /// [`Hub::audit`] by an auditor whose clock is `clock`.
    async fn audit_at(
        &self,
        path: Path,
        m: &Miner,
        grace_blocks: u32,
        clock: Clock,
    ) -> auditor::Report {
        let (chain, api_url, node_api, hub_npub) = (
            self.chain.clone(),
            self.api_url.clone(),
            self.node_api.clone(),
            self.hub_npub,
        );
        let (id, script, split, accepted) = (
            m.id,
            m.script.clone(),
            m.split,
            m.stats.accepted.load(Ordering::Relaxed),
        );
        tokio::task::spawn_blocking(move || {
            let mut src = auditor::NodeSources::new(api_url, chain, Some(script.clone()), 0);
            if path == Path::Federation {
                src = src.with_p2pool(
                    hub_api::p2pool_api::NodeApi::new(&node_api, None, None, "regtest"),
                    pool_sim::SIM_PARAMS,
                );
            }
            auditor::audit(
                &auditor::AuditConfig {
                    miner_npub: id,
                    miner_key: None,
                    hub_npub,
                    expected_script: Some(script),
                    donation_bps: None,
                    accepted_shares: Some(accepted),
                    grace_blocks,
                    credit_tolerance_ppm: 0,
                    chain: "regtest".into(),
                    path,
                    known_terms: vec![],
                    federation_id: None,
                    split: Some(split),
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
                    // The hub's clock, which these tests move across UTC days,
                    // unless a test audits from a later one.
                    clock,
                },
                &src,
            )
            .unwrap()
        })
        .await
        .unwrap()
    }
}

/// The upstream share of `work`, in percent.
fn upstream_pct(w: [u128; 2]) -> f64 {
    w[1] as f64 * 100.0 / (w[0] + w[1]) as f64
}

/// A hub that starts 150 s before midnight, a `split=50` and a
/// `split=auto` miner on its split port, mining until the second day's
/// fraction is computed and both miners have [`DAY_RECEIPTS`] receipts on
/// it. Returns the hub, the miners and the second day.
async fn mine_into_the_second_day(cheats: CheatFlags) -> (Hub, Miner, Miner, u64) {
    let d0 = hubledger::util::now_ms() / DAY_MS + 1;
    let hub = start(cheats, d0 * DAY_MS - 150_000).await;
    let half = hub.miner(b"auto-test-split-miner", "split=50", Split::Fixed(5_000));
    let auto = hub.miner(b"auto-test-auto-miner", "split=auto", Split::Auto);
    // The first day takes the floor: the day before it has no shares.
    hub.wait(140, "the first day's value (the floor)", |h| {
        let e = h.engine.lock().unwrap();
        e.store()
            .split_auto_latest()
            .unwrap()
            .is_some_and(|r| r.auto.day == d0 - 1 && r.auto.f_bps == 1_000)
    })
    .await;
    // Past midnight, the share chain finalises the first day and the hub
    // reads its shares: 40%.
    hub.wait(240, "the second day's value", |h| {
        let e = h.engine.lock().unwrap();
        e.store()
            .split_auto_latest()
            .unwrap()
            .is_some_and(|r| r.auto.day == d0)
    })
    .await;
    let since = hub.clock.now_ms();
    hub.wait(600, "receipts on the second day", |h| {
        [&half, &auto]
            .iter()
            .all(|m| h.work(m, since, u64::MAX / 2).1 >= DAY_RECEIPTS)
    })
    .await;
    (hub, half, auto, d0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_hub_passes_rules_1_to_10_for_split_and_auto_miners() {
    let (hub, half, auto, d0) = mine_into_the_second_day(CheatFlags::default()).await;

    // The day's value as served: the node's shares of the first day, an
    // eighth of a block each, f = 40%.
    let sa = hub
        .get(&format!("/split/auto?from={}", (d0 - 1) * DAY_MS))
        .await;
    let days = sa.body["days"].as_array().unwrap();
    assert_eq!(days.len(), 2, "{}", sa.body);
    assert_eq!(
        (
            days[0]["day"].as_u64(),
            days[0]["f_bps"].as_u64(),
            days[0]["shares"].as_u64()
        ),
        (Some(d0 - 1), Some(1_000), Some(0))
    );
    let today = &days[1];
    assert_eq!(
        (
            today["day"].as_u64(),
            today["from_day"].as_u64(),
            today["terms_seq"].as_u64()
        ),
        (Some(d0), Some(d0 - 1), Some(1))
    );
    assert!(today["shares"].as_u64().unwrap() > 0, "{today}");
    assert_eq!(today["mean_q64"], (1u128 << 61).to_string());
    assert_eq!(
        (today["f_bps"].as_u64(), today["upstream_bps"].as_u64()),
        (Some(4_000), Some(6_000))
    );
    assert_eq!(sa.body["today"]["status"], "computed");
    let hubv = hub.get("/hub").await;
    assert_eq!(hubv.body["split"]["default"], "auto");
    assert_eq!(hubv.body["split"]["auto"]["today"]["f_bps"], 4_000);
    // The terms publish the parameters.
    let terms = hub.get("/upstream/terms").await;
    let split = &terms.body["terms"][0]["terms"]["split"];
    assert_eq!(
        (
            split["default"].as_str(),
            split["target_blocks_per_month"].as_u64(),
            split["floor_bps"].as_u64(),
            split["share_interval_s"].as_u64()
        ),
        (Some("auto"), Some(81_000), Some(1_000), Some(10))
    );
    // Each worker's work on the second day is at its split; the auto
    // worker shows 60% while connected.
    let page = hub
        .get(&format!("/miner/{}", pool_sim::address_for(&auto.script)))
        .await;
    let w = &page.body["workers"][0];
    assert_eq!(
        (&w["split"], w["split_upstream_bps"].as_u64()),
        (&serde_json::json!("auto"), Some(6_000))
    );
    for (who, m, pct) in [("split=50", &half, 50.0), ("split=auto", &auto, 60.0)] {
        let (w, n) = hub.work(m, d0 * DAY_MS, u64::MAX / 2);
        let got = upstream_pct(w);
        eprintln!("{who}: {got:.3}% upstream of {n} receipts on the second day");
        assert!((got - pct).abs() <= 1.0, "{who}: {got}% of {n} receipts");
    }
    assert!(hub
        .engine
        .lock()
        .unwrap()
        .metrics_text()
        .contains("hb_split_auto_upstream_bps 6000"));
    assert!(hub.node.lock().unwrap().accepted.len() > 20);

    // Close both days: the clock a day on, the chain past it; the hub settles
    // them, and the test pays the hub as the pool; the hub pays its miners.
    hub.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    hub.clock.advance_ms(DAY_MS as i64);
    hub.chain.advance_with_fees(12, 25_000);
    hub.wait(60, "the days settled", |h| {
        h.engine.lock().unwrap().store().last_settled_day().unwrap() == Some(d0)
    })
    .await;
    let st = hub.get("/upstream/statements").await;
    let owed: u64 = st.body["days"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["settled"] == true)
        .map(|d| d["obligation"]["value_sats"].as_u64().unwrap())
        .sum();
    assert!(owed > 0);
    hub.chain.pay_external(&hub.hub_script, owed);
    hub.chain.advance(1);
    hub.wait(60, "the pool's payment read and the miners paid", |h| {
        let e = h.engine.lock().unwrap();
        let paid: u64 = e
            .store()
            .upstream_payments(0, u64::MAX / 2)
            .unwrap()
            .iter()
            .map(|p| p.sats)
            .sum();
        paid == owed && [&half, &auto].iter().all(|m| e.state.balance(&m.id) == 0)
    })
    .await;

    for (who, m) in [("split=50", &half), ("split=auto", &auto)] {
        let r = hub.audit(Path::Federation, m, 0).await;
        assert!(r.ok(), "{who} federation audit: {:?}", r.failures);
        for rule in [1u8, 2, 3, 4, 5, 6, 10] {
            assert_eq!(r.rules[&rule], auditor::Status::Pass, "{who}: rule {rule}");
        }
        assert_ne!(r.rules[&7], auditor::Status::Fail, "{who}: rule 7");
        let sp = r.split.as_ref().unwrap();
        let second = sp.days.iter().find(|d| d.day == d0).unwrap();
        assert_eq!(second.fails, Some(false), "{who}: {second:?}");
        let want = if m.split == Split::Auto { 6_000 } else { 5_000 };
        assert_eq!(second.target_bps, Some(want), "{who}");
        if m.split == Split::Auto {
            assert_eq!(second.f_bps, Some(4_000));
        }
        assert!(sp.outages.is_empty());
        let r = hub.audit(Path::Upstream, m, 0).await;
        assert!(r.ok(), "{who} upstream audit: {:?}", r.failures);
        for rule in [1u8, 2, 3, 4, 5, 8, 9] {
            assert_eq!(r.rules[&rule], auditor::Status::Pass, "{who}: rule {rule}");
        }
        assert_eq!(r.rules[&10], auditor::Status::NotApplicable, "{who}");
        assert_eq!(m.stats.rejected.load(Ordering::Relaxed), 0, "{who}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn skew_split_is_caught_by_rule_10() {
    let cheats = CheatFlags {
        skew_split: true,
        ..Default::default()
    };
    let (hub, half, auto, d0) = mine_into_the_second_day(cheats).await;
    for (who, m, pct) in [("split=50", &half, 47.0), ("split=auto", &auto, 57.0)] {
        let (w, n) = hub.work(m, d0 * DAY_MS, u64::MAX / 2);
        let got = upstream_pct(w);
        eprintln!("{who} skewed: {got:.3}% upstream of {n} receipts on the second day");
        assert!((got - pct).abs() <= 1.0, "{who}: {got}%");
    }
    hub.stop.store(true, Ordering::SeqCst);
    // Nobody pays this hub as the pool, so the audits look before any due is
    // past its grace (as `fpps_short`'s first check does): rule 5 has
    // nothing to count, and rule 10 alone fails. Rule 10 judges the second
    // day once it is over: the auditor's clock reads a day on.
    const FAR: u32 = 1_000_000;
    let next_day = Clock::starting_at(hub.clock.now_ms() + DAY_MS);
    for (who, m) in [("split=50", &half), ("split=auto", &auto)] {
        let r = hub
            .audit_at(Path::Federation, m, FAR, next_day.clone())
            .await;
        assert_eq!(r.failed_rules(), vec![10], "{who}: {:?}", r.failures);
        for rule in [1u8, 2, 3, 4, 6] {
            assert_eq!(r.rules[&rule], auditor::Status::Pass, "{who}: rule {rule}");
        }
        let second = r
            .split
            .as_ref()
            .unwrap()
            .days
            .iter()
            .find(|d| d.day == d0)
            .cloned()
            .unwrap();
        assert_eq!(second.fails, Some(true), "{who}");
        let r = hub.audit(Path::Upstream, m, FAR).await;
        assert!(r.ok(), "{who} upstream audit: {:?}", r.failures);
        assert_eq!(r.rules[&8], auditor::Status::Pass, "{who}");
    }
}

/// Across 00:00 UTC, while day `t`'s sharechain window is still Pending,
/// `split=auto` carries yesterday's `1 − f_{t-1}` (60% upstream) instead of
/// dropping to `1 − floor_bps` (90%), switches to `1 − f_t` once finalized,
/// falls back to `1 − floor_bps` only when no prior day exists, and passes
/// Audit Rules 1-10.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn midnight_carry_carries_prior_fraction_while_pending_and_passes_rule_10() {
    use hub_api::engine::split_auto::AutoToday;

    let d0 = hubledger::util::now_ms() / DAY_MS + 1;
    let hub = start(CheatFlags::default(), d0 * DAY_MS - 300_000).await;
    // Day 1 (d0 - 1) before any prior day exists: falls back to 1 - floor_bps (90%).
    assert_eq!(
        hub.engine.lock().unwrap().auto_today(),
        AutoToday::Pending {
            upstream_bps: 9_000
        }
    );

    let _half = hub.miner(b"carry-split-miner", "split=50", Split::Fixed(5_000));
    let auto = hub.miner(b"carry-auto-miner", "split=auto", Split::Auto);
    hub.wait(480, "d0 - 1 floor computed", |h| {
        h.engine
            .lock()
            .unwrap()
            .store()
            .split_auto_latest()
            .unwrap()
            .is_some_and(|r| r.auto.day == d0 - 1 && r.auto.f_bps == 1_000)
    })
    .await;
    if hub.clock.now_ms() < d0 * DAY_MS {
        let delta = (d0 * DAY_MS + 1_000 - hub.clock.now_ms()) as i64;
        hub.clock.advance_ms(delta);
    }
    hub.wait(480, "d0 computed (f = 40%)", |h| {
        h.engine
            .lock()
            .unwrap()
            .store()
            .split_auto_latest()
            .unwrap()
            .is_some_and(|r| r.auto.day == d0 && r.auto.f_bps == 4_000)
    })
    .await;
    hub.wait(300, "receipts on d0", |h| {
        h.work(&auto, d0 * DAY_MS, (d0 + 1) * DAY_MS).1 >= DAY_RECEIPTS
    })
    .await;

    // Cross midnight into d0 + 1: d0 is not final yet, so auto_today() must
    // be Pending carrying 1 - f_{d0} = 6_000 (not 9_000!).
    let d1 = d0 + 1;
    hub.clock.advance_ms(DAY_MS as i64);
    tokio::time::sleep(Duration::from_millis(400)).await;
    {
        let e = hub.engine.lock().unwrap();
        assert_eq!(
            e.auto_today(),
            AutoToday::Pending {
                upstream_bps: 6_000
            },
            "must carry 1 - f_{{t-1}} while d0+1 is pending"
        );
    }
    let hubv = hub.get("/hub").await;
    assert_eq!(hubv.body["split"]["auto"]["today"]["status"], "pending");
    assert_eq!(
        hubv.body["split"]["auto"]["today"]["f_bps"],
        serde_json::Value::Null
    );
    assert_eq!(hubv.body["split"]["auto"]["today"]["upstream_bps"], 6_000);

    // Mine receipts while d0 + 1 is Pending (NOT_FINAL_RETRY_MS is 10 s).
    hub.wait(90, "receipts on d0 + 1 while pending", |h| {
        h.work(&auto, d1 * DAY_MS, (d1 + 1) * DAY_MS).1 >= 40
    })
    .await;
    {
        let (w, n) = hub.work(&auto, d1 * DAY_MS, (d1 + 1) * DAY_MS);
        let pct = upstream_pct(w);
        assert!(
            (pct - 60.0).abs() <= 15.0,
            "pending day routed at carried 60%, got {pct:.2}% over {n} receipts"
        );
    }

    // Once d0 finalizes on the sharechain, d0 + 1 computes f_t = 40% and
    // finishes the day at 60% upstream.
    hub.wait(480, "d0 + 1 finalized and computed", |h| {
        h.engine
            .lock()
            .unwrap()
            .store()
            .split_auto_latest()
            .unwrap()
            .is_some_and(|r| r.auto.day == d1 && r.auto.f_bps == 4_000)
    })
    .await;
    assert_eq!(
        hub.engine.lock().unwrap().auto_today(),
        AutoToday::Computed {
            f_bps: 4_000,
            upstream_bps: 6_000
        }
    );
    hub.wait(300, "full receipts on d0 + 1", |h| {
        h.work(&auto, d1 * DAY_MS, u64::MAX / 2).1 >= DAY_RECEIPTS
    })
    .await;

    // Close d0 + 1, settle FPPS, pay hub, and pass Rules 1-10.
    hub.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    hub.clock.advance_ms(DAY_MS as i64);
    hub.chain.advance_with_fees(12, 25_000);
    hub.wait(60, "days settled through d0 + 1", |h| {
        h.engine.lock().unwrap().store().last_settled_day().unwrap() == Some(d1)
    })
    .await;
    let st = hub.get("/upstream/statements").await;
    let owed: u64 = st.body["days"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["settled"] == true)
        .map(|d| d["obligation"]["value_sats"].as_u64().unwrap())
        .sum();
    assert!(owed > 0);
    hub.chain.pay_external(&hub.hub_script, owed);
    hub.chain.advance(1);
    hub.wait(60, "pool payment read and miner paid", |h| {
        let e = h.engine.lock().unwrap();
        let paid: u64 = e
            .store()
            .upstream_payments(0, u64::MAX / 2)
            .unwrap()
            .iter()
            .map(|p| p.sats)
            .sum();
        paid == owed && e.state.balance(&auto.id) == 0
    })
    .await;

    let r_fed = hub.audit(Path::Federation, &auto, 0).await;
    assert!(r_fed.ok(), "federation audit: {:?}", r_fed.failures);
    for rule in [1u8, 2, 3, 4, 5, 6, 10] {
        assert_eq!(r_fed.rules[&rule], auditor::Status::Pass, "rule {rule}");
    }
    assert_ne!(r_fed.rules[&7], auditor::Status::Fail);
    let sp = r_fed.split.as_ref().unwrap();
    for day in [d0, d1] {
        let row = sp.days.iter().find(|d| d.day == day).unwrap();
        assert_eq!(row.fails, Some(false), "day {day}: {row:?}");
        assert_eq!(row.target_bps, Some(6_000), "day {day}");
        assert_eq!(row.f_bps, Some(4_000), "day {day}");
    }
    let r_up = hub.audit(Path::Upstream, &auto, 0).await;
    assert!(r_up.ok(), "upstream audit: {:?}", r_up.failures);
    for rule in [1u8, 2, 3, 4, 5, 8, 9] {
        assert_eq!(r_up.rules[&rule], auditor::Status::Pass, "rule {rule}");
    }
}
