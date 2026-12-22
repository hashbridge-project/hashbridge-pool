//! TDR 06 build step 5: arrangement 1, the hub's own FPPS account at an SV2
//! pool (`harness::sv2_sim`), over simulated UTC days. The hub, its chain and
//! the auditor follow one [`Clock`] that starts just before a UTC midnight,
//! so CPU miners on a split port (`split=50` and `path=upstream`) mine
//! upstream work on two days; then the clock moves a day on, the rest of the
//! network mines past the second day's end, and the hub (`settle_days = 0`)
//! settles both days at the chain's rate. The test plays the FPPS pool: it
//! pays the hub's payout address what the hub's statements say it owes, and
//! the hub reads the payment from the chain and pays its miners.
//!
//! - `an_honest_hub_passes_rules_1_to_9_over_two_days`: the terms, the days,
//!   the statements and the payment as served; upstream audits pass rules 1
//!   to 5, 8 and 9 for both miners, and the split miner's federation audit
//!   passes with the upstream dues in rule 5.
//! - `fpps_short_is_caught_by_rule_9`: a hub that credits 90% of each
//!   obligation fails rule 9 alone while the dues are not yet past due
//!   (`grace_blocks` far away), and rules 5 and 9 once they are.
//! - `late_terms_is_caught_by_rule_8`: a hub that applies a terms change an
//!   hour after publishing it (a higher pool fee) fails rule 8 alone: the
//!   obligations follow the terms it published (rule 9) and are paid (rule 5).
//! - `a_failover_mid_day_passes_rules_8_and_9` (TDR 06b): the primary pool
//!   stops on the first day and the hub fails over to its backup; a second
//!   backup is added while it runs, a terms version in force a day later.
//!   What the miners are owed does not depend on the pool: rules 1 to 5, 8
//!   and 9 pass.

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, hub_config};
use harness::pool_sim;
use harness::sv2_sim::{self, Sim, SimConfig};
use hub_api::config::{CheatFlags, SplitSetting, StratumCfg};
use hub_api::{api, stratum, sv2_upstream, Engine, SharedEngine};
use hubledger::canon::Envelope;
use hubledger::keys::address_miner_id;
use hubledger::nostr::Event;
use hubledger::types::Path;
use hubledger::util::Clock;
use hubledger::Key32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DIFF: f64 = 1.0 / 65536.0;
const POOL_DIFF: f64 = 1.0 / 8192.0;
const DAY_MS: u64 = 86_400_000;

fn port(listen: String, path: &str) -> StratumCfg {
    StratumCfg {
        listen,
        path: path.into(),
        start_difficulty: DIFF,
        min_difficulty: DIFF,
        max_difficulty: DIFF,
        ..Default::default()
    }
}

struct Hub {
    engine: SharedEngine,
    chain: Arc<SimChain>,
    /// The primary pool, then the backups (`b1`, ...).
    sims: Vec<Arc<Sim>>,
    clock: Clock,
    api_url: String,
    split_port: String,
    hub_npub: Key32,
    hub_script: Vec<u8>,
    /// Stops the miners.
    stop: Arc<AtomicBool>,
}

struct Miner {
    id: Key32,
    script: Vec<u8>,
    stats: Arc<hb_miner::client::MinerStats>,
}

/// A hub with a split port and an upstream port mining for the mock pool
/// (pool fee 200 bps, days settled as soon as they are final), its
/// federation path standalone, on a chain where the rest of the network finds
/// a block every 2 s, everything on a clock that reads `at_ms` now.
async fn start(cheats: CheatFlags, at_ms: u64) -> Hub {
    start_with(cheats, at_ms, 0).await
}

/// [`start`], with `backups` backup pools (`b1`, ...) that the hub fails over
/// to after 2 s.
async fn start_with(cheats: CheatFlags, at_ms: u64, backups: usize) -> Hub {
    start_cfg(cheats, at_ms, backups, |_| {}).await
}

async fn start_cfg(
    cheats: CheatFlags,
    at_ms: u64,
    backups: usize,
    set: impl FnOnce(&mut hub_api::config::HubConfig),
) -> Hub {
    let clock = Clock::starting_at(at_ms);
    let chain = Arc::new(SimChain::with_clock(bits_for(1.0), 2, clock.clone()));
    chain.advance(12);
    let mut sims = Vec::new();
    for _ in 0..=backups {
        sims.push(
            sv2_sim::start(
                &chain,
                SimConfig {
                    channel_target: Some(sv2_sim::target_for(POOL_DIFF)),
                    share_batch_size: 5,
                    ..Default::default()
                },
            )
            .await
            .unwrap(),
        );
    }
    let sim = sims[0].clone();
    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let split_port = sl.local_addr().unwrap().to_string();
    let up_port = ul.local_addr().unwrap().to_string();
    cfg.stratum = vec![port(split_port.clone(), "split"), port(up_port, "upstream")];
    // Without the node's read API a split port's default cannot be auto
    // (TDR 06 §5.4); these workers name their split.
    cfg.split.default = SplitSetting::Percent(0);
    cfg.wallet.coinbase_maturity = 2;
    let mut u = sv2_sim::upstream_cfg(&sim, "hub1");
    u.pool_fee_bps = 200;
    u.settle_days = 0;
    u.failover_secs = 2;
    for (i, s) in sims.iter().enumerate().skip(1) {
        u.backup
            .push(sv2_sim::backup_cfg(s, &format!("b{i}"), "hub1"));
    }
    cfg.upstream = Some(u);
    cfg.cheats = cheats;
    set(&mut cfg);
    cfg.validate().unwrap();
    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
    let hub_script = cfg.payout_script().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(stratum::run_driver(engine.clone(), tx, 100));
    tokio::spawn(stratum::run_upstream_driver(
        engine.clone(),
        up_tx.clone(),
        100,
    ));
    tokio::spawn(sv2_upstream::run(engine.clone(), up_tx));
    // The accounting loop: the chain reads of settlement and the payment
    // scan, outside the engine lock.
    tokio::spawn(hub_api::engine::fpps::run(engine.clone(), 100));
    for (l, s) in [(sl, &cfg.stratum[0]), (ul, &cfg.stratum[1])] {
        let feeds = stratum::Feeds::for_listener(s, &rx, &up_rx);
        tokio::spawn(stratum::serve(engine.clone(), l, s.clone(), feeds));
    }
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", al.local_addr().unwrap());
    tokio::spawn(api::serve(engine.clone(), al));
    {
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
        sims,
        clock,
        api_url,
        split_port,
        hub_npub,
        hub_script,
        stop: Arc::new(AtomicBool::new(false)),
    }
}

impl Hub {
    fn miner(&self, seed: &[u8], password: &str) -> Miner {
        let script = p2wpkh_for(seed);
        let stats = Arc::new(hb_miner::client::MinerStats::default());
        let cfg = hb_miner::client::MinerConfig {
            url: self.split_port.clone(),
            user: format!("{}.cpu0", pool_sim::address_for(&script)),
            password: password.into(),
            threads: 1,
        };
        let (stop, s) = (self.stop.clone(), stats.clone());
        std::thread::spawn(move || hb_miner::client::mine_forever(&cfg, stop, s));
        Miner {
            id: address_miner_id(&script),
            script,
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
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The miner's upstream receipts signed in `[from_ms, to_ms)`.
    fn upstream_receipts(&self, m: &Miner, from_ms: u64, to_ms: u64) -> i64 {
        self.engine
            .lock()
            .unwrap()
            .store()
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM receipts WHERE npub = ?1 AND path = 'upstream'
                   AND unix_ms >= ?2 AND unix_ms < ?3",
                (&m.id.0[..], from_ms as i64, to_ms as i64),
                |r| r.get(0),
            )
            .unwrap()
    }

    fn settled(&self) -> Option<u64> {
        self.engine
            .lock()
            .unwrap()
            .store()
            .last_settled_day()
            .unwrap()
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

    /// Stop the miners, move the clock a day on and mine past the day's end,
    /// so the days mined are final; wait until the hub settled `day`.
    async fn close_days(&self, day: u64) {
        self.stop.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(1)).await;
        self.clock.advance_ms(DAY_MS as i64);
        self.chain.advance_with_fees(12, 25_000);
        self.wait(60, "the days settled", |h| h.settled() == Some(day))
            .await;
    }

    /// Play the pool: pay the hub what its statements say it owes for the
    /// settled days, in a block; wait until the hub read the payment and
    /// paid `miners` their balances.
    async fn pool_pays(&self, miners: &[&Miner]) -> u64 {
        let st = self.get("/upstream/statements").await;
        let owed: u64 = st.body["days"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["settled"] == true)
            .map(|d| d["obligation"]["value_sats"].as_u64().unwrap())
            .sum();
        assert!(owed > 0, "{}", st.body);
        self.chain.pay_external(&self.hub_script, owed);
        self.chain.advance(1);
        self.wait(60, "the pool's payment read and the miners paid", |h| {
            let e = h.engine.lock().unwrap();
            let paid: u64 = e
                .store()
                .upstream_payments(0, u64::MAX / 2)
                .unwrap()
                .iter()
                .map(|p| p.sats)
                .sum();
            paid == owed && miners.iter().all(|m| e.state.balance(&m.id) == 0)
        })
        .await;
        owed
    }

    async fn audit(&self, path: Path, m: &Miner, grace_blocks: u32) -> auditor::Report {
        let accepted = m.stats.accepted.load(Ordering::Relaxed);
        self.audit_counting(path, m, grace_blocks, Some(accepted))
            .await
    }

    /// The federation path's audit with the split the miner declared (rule 10).
    async fn audit_split(&self, m: &Miner, split: hub_api::split::Split) -> auditor::Report {
        self.audit_as(Path::Federation, m, 0, None, Some(split))
            .await
    }

    /// [`Self::audit`], with the miner's count of accepted shares for receipt parity,
    /// if any.
    async fn audit_counting(
        &self,
        path: Path,
        m: &Miner,
        grace_blocks: u32,
        accepted: Option<u64>,
    ) -> auditor::Report {
        self.audit_as(path, m, grace_blocks, accepted, None).await
    }

    async fn audit_as(
        &self,
        path: Path,
        m: &Miner,
        grace_blocks: u32,
        accepted: Option<u64>,
        split: Option<hub_api::split::Split>,
    ) -> auditor::Report {
        let (chain, api_url, hub_npub) = (self.chain.clone(), self.api_url.clone(), self.hub_npub);
        let (id, script, clock) = (m.id, m.script.clone(), self.clock.clone());
        tokio::task::spawn_blocking(move || {
            let src = auditor::NodeSources::new(api_url, chain, Some(script.clone()), 0);
            auditor::audit(
                &auditor::AuditConfig {
                    miner_npub: id,
                    miner_key: None,
                    hub_npub,
                    expected_script: Some(script),
                    donation_bps: None,
                    accepted_mode: Default::default(),
                    accepted_shares: accepted,
                    grace_blocks,
                    credit_tolerance_ppm: 0,
                    chain: "regtest".into(),
                    path,
                    known_terms: vec![],
                    federation_id: None,
                    limits: None,
                    split,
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
                    // The hub's clock, which these tests move across UTC days.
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

/// The next UTC midnight of the system clock, as days since the epoch.
fn next_day() -> u64 {
    hubledger::util::now_ms() / DAY_MS + 1
}

/// Start a hub 20 s before midnight starts day `d0`, and mine with a
/// `split=50` and a `path=upstream` worker until both have upstream
/// receipts on both days. The hub's node prunes, keeping its newest 16
/// blocks: when the days settle it no longer has their blocks, and the
/// rewards are those the payment scan recorded. The auditor's node has them.
async fn two_days(cheats: CheatFlags) -> (Hub, Miner, Miner, u64) {
    let d0 = next_day();
    let hub = start(cheats, d0 * DAY_MS - 20_000).await;
    hub.chain.prune_keeping(16);
    let half = hub.miner(b"fpps-split-miner", "split=50");
    let up = hub.miner(b"fpps-upstream-miner", "path=upstream");
    hub.wait(120, "upstream receipts on both days", |h| {
        h.clock.now_ms() >= d0 * DAY_MS + 15_000
            && [&half, &up].iter().all(|m| {
                h.upstream_receipts(m, 0, d0 * DAY_MS) > 0
                    && h.upstream_receipts(m, d0 * DAY_MS, u64::MAX / 2) > 0
            })
    })
    .await;
    hub.close_days(d0).await;
    (hub, half, up, d0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_hub_passes_rules_1_to_9_over_two_days() {
    let (hub, half, up, d0) = two_days(CheatFlags::default()).await;
    assert!(
        hub_api::chain::ChainBackend::reward_at(&*hub.chain, 1).is_err(),
        "the hub's node still has the first day's blocks: the test proves nothing"
    );
    let owed = hub.pool_pays(&[&half, &up]).await;

    // The terms: one version, in force since the hub started.
    let terms = hub.get("/upstream/terms").await;
    let list = terms.body["terms"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(terms.body["in_force"], 1);
    let ev: Event = serde_json::from_value(list[0]["event"].clone()).unwrap();
    assert!(ev.verify() && ev.kind == hubledger::nostr::kinds::UPSTREAM_TERMS);
    assert_eq!(list[0]["terms"]["pools"][0]["pool_fee_bps"], 200);
    assert_eq!(list[0]["terms"]["fpps_method"], "hb-fpps-1");

    // Each miner's two days: one obligation each under version 1, at its
    // committed donation rate, credited in full.
    for m in [&half, &up] {
        let days = hub.get(&format!("/upstream/days/{}", m.id.hex())).await;
        let list = days.body["days"].as_array().unwrap();
        assert_eq!(
            list.iter()
                .map(|d| d["day"].as_u64().unwrap())
                .collect::<Vec<_>>(),
            vec![d0 - 1, d0]
        );
        for d in list {
            let ob = d["obligations"].as_array().unwrap();
            assert_eq!(ob.len(), 1);
            assert_eq!(
                (ob[0]["terms_seq"].as_u64(), ob[0]["donation_bps"].as_u64()),
                (Some(1), Some(100))
            );
            assert!(ob[0]["value_sats"].as_u64().unwrap() > 0);
            assert_eq!(d["credited_sats"].as_i64(), ob[0]["net_sats"].as_i64());
            assert_eq!(d["rate"]["source"], "day");
            assert_eq!(d["rate"]["bits"].as_u64(), Some(bits_for(1.0) as u64));
        }
    }
    // The statements: both days settled, the pool's payment on the day of
    // its block, nothing carried after it.
    let st = hub.get("/upstream/statements").await;
    let days = st.body["days"].as_array().unwrap();
    let by_day = |d: u64| {
        days.iter()
            .find(|x| x["day"] == sv2_upstream::day_label(d).as_str())
            .unwrap_or_else(|| panic!("no statement for {d}: {}", st.body))
    };
    for d in [d0 - 1, d0] {
        let s = by_day(d);
        assert_eq!(s["settled"], true);
        assert_eq!(s["obligation"]["miners"], 2);
        assert!(s["pool_value_sats"].as_u64().unwrap() > 0, "{d}: {s}");
    }
    let pay_day = by_day(d0 + 1);
    assert_eq!(pay_day["payments_sats"], owed);
    assert_eq!(pay_day["cumulative"]["carried_sats"], 0);
    assert_eq!(
        st.body["settled_through"],
        sv2_upstream::day_label(d0).as_str()
    );
    let hubv = hub.get("/hub").await;
    assert_eq!(hubv.body["upstream"]["terms_seq"], 1);
    assert_eq!(hubv.body["upstream"]["pool_fee_bps"], 200);
    {
        let e = hub.engine.lock().unwrap();
        assert_eq!(e.metrics.upstream_days_settled, 2);
        assert_eq!(e.metrics.upstream_payments_sats, owed);
        assert!(e
            .metrics_text()
            .contains("hb_upstream_days_settled_total 2"));
        for m in [&half, &up] {
            assert_eq!(e.state.balance(&m.id), 0);
            assert!(e
                .state
                .distributions
                .iter()
                .any(|d| d.outputs.iter().any(|o| o.npub == m.id)));
        }
    }

    // The auditors: every rule passes on the upstream path, and the split
    // miner's federation audit counts the upstream dues in rule 5.
    for (who, m) in [("split=50", &half), ("path=upstream", &up)] {
        let r = hub.audit(Path::Upstream, m, 0).await;
        assert!(
            r.ok(),
            "{who} upstream audit: failures={:?} rules={:?} notes={:?}",
            r.failures,
            r.rules,
            r.notes
        );
        for rule in [1u8, 2, 3, 4, 5, 8, 9] {
            assert_eq!(r.rules[&rule], auditor::Status::Pass, "{who}: rule {rule}");
        }
        assert_eq!(r.upstream_days_checked, 2, "{who}");
        assert!(r.upstream_due_sats > 0 && r.received_sats >= r.upstream_due_sats);
        assert_eq!(r.terms.len(), 1);
        assert_eq!(m.stats.rejected.load(Ordering::Relaxed), 0, "{who}");
    }
    let r = hub.audit(Path::Federation, &half, 0).await;
    assert!(
        r.ok(),
        "split=50 federation audit: failures={:?} rules={:?} notes={:?}",
        r.failures,
        r.rules,
        r.notes
    );
    assert_eq!(r.rules[&5], auditor::Status::Pass);
    assert!(r.upstream_due_sats > 0);
    assert_eq!(r.rules[&8], auditor::Status::NotApplicable);
}

/// TDR 06b §4.4, §4.7: the primary stops on the first day and the hub mines
/// for its backup; a second backup added meanwhile is a terms version in
/// force a day later. The days settle under version 1 whatever pool the work
/// went to, and every upstream rule passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failover_mid_day_passes_rules_8_and_9() {
    let d0 = next_day();
    let hub = start_with(CheatFlags::default(), d0 * DAY_MS - 20_000, 1).await;
    let half = hub.miner(b"failover-split-miner", "split=50");
    let up = hub.miner(b"failover-upstream-miner", "path=upstream");
    hub.wait(60, "upstream receipts on the first day", |h| {
        [&half, &up]
            .iter()
            .all(|m| h.upstream_receipts(m, 0, d0 * DAY_MS) > 0)
    })
    .await;
    hub.sims[0].update_faults(|f| f.refuse_setup = Some((sv2_link::Conn::Pool, "down".into())));
    hub.sims[0].disconnect(sv2_link::Conn::Pool);
    hub.wait(30, "the hub on its backup", |h| {
        let e = h.engine.lock().unwrap();
        e.upstream_active_pool().0 == 1
            && e.current_job_on(Path::Upstream)
                .is_some_and(|j| j.sv2.is_some())
    })
    .await;
    {
        let mut e = hub.engine.lock().unwrap();
        let mut b2 = sv2_sim::backup_cfg(&hub.sims[1], "b2", "hub1");
        b2.pool = "b2.example:3333".into();
        b2.jds = "b2.example:3334".into();
        e.cfg.upstream.as_mut().unwrap().backup.push(b2);
        assert_eq!(e.sync_terms().unwrap(), Some(2));
    }
    let failed_over = hub.clock.now_ms();
    hub.wait(120, "upstream receipts on the backup, on both days", |h| {
        h.clock.now_ms() >= d0 * DAY_MS + 15_000
            && [&half, &up].iter().all(|m| {
                h.upstream_receipts(m, failed_over, u64::MAX / 2) > 0
                    && h.upstream_receipts(m, d0 * DAY_MS, u64::MAX / 2) > 0
            })
    })
    .await;
    hub.close_days(d0).await;
    hub.pool_pays(&[&half, &up]).await;
    assert!(hub
        .engine
        .lock()
        .unwrap()
        .store()
        .pool_shares(0, u64::MAX, 1_000_000)
        .unwrap()
        .iter()
        .any(|r| r.pool.as_deref() == Some("b1")));
    for (who, m) in [("split=50", &half), ("path=upstream", &up)] {
        let r = hub.audit(Path::Upstream, m, 0).await;
        assert!(
            r.ok(),
            "{who} upstream audit: failures={:?} rules={:?} notes={:?}",
            r.failures,
            r.rules,
            r.notes
        );
        for rule in [1u8, 2, 3, 4, 5, 8, 9] {
            assert_eq!(r.rules[&rule], auditor::Status::Pass, "{who}: rule {rule}");
        }
        assert_eq!(r.upstream_days_checked, 2, "{who}");
        assert_eq!(r.terms.len(), 2, "{who}");
        assert_eq!(
            r.upstream_pools
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()[1..],
            ["b1", "b2"]
        );
    }
}

/// The hub's retention deletes a settled day's upstream receipts once
/// `receipts_days_after_maturity` have passed. Its credits for that day stay, and the
/// audit, which can no longer recompute the day, does not hold them against it: no
/// rule 8 failure for a credit with no receipt left, no rule 2 failure for the first
/// receipt left being more than one credit above nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_audit_after_the_hub_pruned_a_days_receipts_passes() {
    let (hub, half, up, d0) = two_days(CheatFlags::default()).await;
    hub.pool_pays(&[&half, &up]).await;
    // Kept three days, three days after d0 starts: day d0 - 1's receipts go, and d0's
    // stay. (The retention's daily job last ran as the clock passed d0's end, so it
    // runs again only a day after that.)
    {
        let mut e = hub.engine.lock().unwrap();
        e.cfg.storage.receipts_days_after_maturity = 3;
        e.run_retention_to_end((d0 + 3) * DAY_MS);
    }
    for (who, m) in [("split=50", &half), ("path=upstream", &up)] {
        assert_eq!(hub.upstream_receipts(m, 0, d0 * DAY_MS), 0, "{who}");
        assert!(
            hub.upstream_receipts(m, d0 * DAY_MS, u64::MAX / 2) > 0,
            "{who}"
        );
        // The miner's own count of accepted shares still holds the pruned ones.
        let r = hub.audit_counting(Path::Upstream, m, 0, None).await;
        assert!(
            r.ok(),
            "{who}: failures={:?} rules={:?} notes={:?}",
            r.failures,
            r.rules,
            r.notes
        );
        for rule in [2u8, 5, 8, 9] {
            assert_eq!(r.rules[&rule], auditor::Status::Pass, "{who}: rule {rule}");
        }
        assert_eq!(r.upstream_days_checked, 1, "{who}: day d0 alone");
        assert!(
            r.notes.iter().any(|n| n.contains("retention")),
            "{who}: {:?}",
            r.notes
        );
    }
}

/// B11: with `max_unsettled_sats` the hub signs no upstream receipt its wallet cannot pay.
/// Its miners mine the federation meanwhile, the stop is an outage to rule 10, and the days it
/// did owe for settle as always.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b11_a_hub_that_cannot_pay_stops_upstream_work_and_starts_again() {
    use hub_api::split::Split;
    let d0 = next_day();
    let hub = start_cfg(CheatFlags::default(), d0 * DAY_MS + 60_000, 0, |c| {
        c.upstream.as_mut().unwrap().max_unsettled_sats = 1 << 50;
    })
    .await;
    // Mined for no receipt of the path's: the wallet was never read.
    let m = hub.miner(b"b11-miner", "path=upstream");
    let stopped = |h: &Hub| h.engine.lock().unwrap().upstream_routes_federation();
    let fed = |h: &Hub| {
        h.engine
            .lock()
            .unwrap()
            .state
            .workers
            .iter()
            .any(|(w, s)| w.npub == m.id && w.path == Path::Federation && s.accepted >= 5)
    };
    hub.wait(60, "federation work while the wallet is unread", |h| {
        stopped(h) && fed(h)
    })
    .await;
    assert_eq!(hub.upstream_receipts(&m, 0, u64::MAX / 2), 0);

    // Funded, the pool's next job takes the miner back.
    hub.chain.set_wallet(1 << 50);
    hub.wait(60, "upstream receipts", |h| {
        h.upstream_receipts(&m, 0, u64::MAX / 2) >= 20
    })
    .await;
    assert!(!stopped(&hub));

    // What it owes is over what it holds: no receipt more.
    hub.chain.set_wallet(1);
    hub.wait(60, "the stop", stopped).await;
    let held = hub.upstream_receipts(&m, 0, u64::MAX / 2);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(hub.upstream_receipts(&m, 0, u64::MAX / 2), held);
    let url = format!("{}/health", hub.api_url);
    let health: serde_json::Value =
        tokio::task::spawn_blocking(move || ureq::get(&url).call().unwrap().into_json().unwrap())
            .await
            .unwrap();
    assert!(
        health["alerts"]
            .to_string()
            .contains("upstream work is stopped"),
        "{}",
        health
    );
    hub.chain.set_wallet(1 << 50);
    hub.wait(60, "upstream receipts again", |h| {
        h.upstream_receipts(&m, 0, u64::MAX / 2) >= held + 200
    })
    .await;
    let outages = hub.get("/upstream/outages").await;
    let ours = outages.body["outages"].to_string();
    assert!(ours.contains("exposure: "), "{ours}");

    hub.close_days(d0).await;
    hub.pool_pays(&[&m]).await;
    let e = hub.engine.lock().unwrap().fpps_open_reserve_sats().unwrap();
    assert_eq!(e, 0);
    let r = hub.audit(Path::Upstream, &m, 0).await;
    assert!(r.ok(), "{:?} {:?}", r.failures, r.notes);
    let r = hub.audit_split(&m, Split::Fixed(10_000)).await;
    assert!(
        !r.failures.iter().any(|f| f.rule == 10),
        "{:?} {:?}",
        r.failures,
        r.split
    );
    let sp = r.split.as_ref().expect("rule 10 ran");
    assert!(sp.days.iter().any(|d| d.left_out > 0), "{sp:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fpps_short_is_caught_by_rule_9() {
    let cheats = CheatFlags {
        fpps_short: true,
        ..Default::default()
    };
    let (hub, half, up, _) = two_days(cheats).await;
    hub.pool_pays(&[&half, &up]).await;
    for (who, m) in [("split=50", &half), ("path=upstream", &up)] {
        // Before the dues are past due: rule 9 alone.
        let r = hub.audit(Path::Upstream, m, 1_000_000).await;
        assert_eq!(r.failed_rules(), vec![9], "{who}: {:?}", r.failures);
        assert_eq!(r.rules[&8], auditor::Status::Pass);
        // Once they are, the chain shows 90% paid: rule 5 too.
        let r = hub.audit(Path::Upstream, m, 0).await;
        assert_eq!(r.failed_rules(), vec![5, 9], "{who}: {:?}", r.failures);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_terms_is_caught_by_rule_8() {
    let cheats = CheatFlags {
        late_terms: true,
        ..Default::default()
    };
    let d0 = next_day();
    let hub = start(cheats, d0 * DAY_MS + 3_600_000).await;
    let up = hub.miner(b"late-terms-miner", "path=upstream");
    hub.wait(120, "upstream receipts", |h| {
        h.upstream_receipts(&up, 0, u64::MAX / 2) >= 20
    })
    .await;
    // A higher pool fee: version 2, which this hub applies an hour later.
    let v2 = {
        let mut e = hub.engine.lock().unwrap();
        e.cfg.upstream.as_mut().unwrap().pool_fee_bps = 400;
        assert_eq!(e.sync_terms().unwrap(), Some(2));
        e.terms_chain()[1].clone()
    };
    assert_eq!(v2.terms.effective_from, v2.event.created_at + 3_600);
    hub.clock.advance_ms(3_700_000);
    hub.wait(60, "receipts under version 2", |h| {
        h.upstream_receipts(&up, v2.effective_ms(), u64::MAX / 2) >= 20
    })
    .await;
    hub.close_days(d0).await;
    hub.pool_pays(&[&up]).await;
    let days = hub.get(&format!("/upstream/days/{}", up.id.hex())).await;
    let seqs: Vec<u64> = days.body["days"][0]["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["terms_seq"].as_u64().unwrap())
        .collect();
    assert_eq!(seqs, vec![1, 2]);
    let r = hub.audit(Path::Upstream, &up, 0).await;
    assert_eq!(r.failed_rules(), vec![8], "{:?}", r.failures);
    for rule in [5u8, 9] {
        assert_eq!(r.rules[&rule], auditor::Status::Pass, "rule {rule}");
    }
    assert!(r
        .failures
        .iter()
        .any(|f| f.detail.contains("3600 s after it was published")));
}
