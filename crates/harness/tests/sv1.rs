//! Amendment 50: the upstream path mines for Stratum V1 pools (`[upstream]`
//! / `[[upstream.backup]]` `protocol = "sv1"`, `hub_api::sv1_upstream`),
//! plain Stratum V1 or `btcpool`'s `btcagent` (`0x7F` binary) mode, against
//! the mock pool of `harness::sv1_sim` (`sv1_link::sim::MockSv1Pool`) whose
//! jobs follow the chain. Nothing in `hb-fpps-1` or `hb-auto-1` changes: the
//! hub owes its miners what their receipts say, whatever the pool speaks.
//!
//! - `btcagent_auto_detected_passes_fpps_and_rules_1_to_10`: `agent = "auto"`
//!   finds `btcagent` mode; downstream sessions are registered as `w-<id>`
//!   only, and unregistered when they close; a version-rolled, ntime-rolled
//!   share reaches the pool (`0x13`); a reconnect re-registers; a
//!   `0x05` per-session difficulty binds that session; a block-level share
//!   goes to the pool, never to the hub's node; the password is never served;
//!   then across a UTC midnight with a HashBridge node, `split=50` and
//!   `split=auto` miners, the days settle, the test pays as the pool, and
//!   federation (rules 1 to 7 and 10) and upstream (rules 1 to 5, 8 and 9)
//!   audits pass.
//! - `auto_falls_back_to_standard_sv1_on_error_timeout_and_drop`: a pool that
//!   answers `agent.get_capabilities` with an error, never answers it, or
//!   drops the connection on it is mined over plain SV1 (`extranonce2_size`
//!   8 or 12); a pool rolling fewer version bits has the hub tell its miners
//!   (`mining.set_version_mask`) and refuse bits outside them.
//! - `mixed_sv2_and_sv1_failover_make_before_break_failback_and_full_outage`:
//!   an SV1 primary wedged on an old tip fails over to an SV1 backup, fails
//!   back make-before-break with no outage, then both down routes every port
//!   to the federation until the primary is back; an SV2 primary fails over
//!   to an SV1 `btcagent` backup and back to SV2, and the audits pass.
//! - `sv1_cheats_caught_by_rules_8_9_and_10`: `fpps_short` (rule 9, and 5
//!   once due), `late_terms` (rule 8) and `skew_split` (rule 10) on an SV1 pool.

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use harness::sv1_sim::{self, Sv1Sim};
use harness::sv2_sim;
use hub_api::config::{CheatFlags, HubConfig, SplitSetting, StratumCfg};
use hub_api::split::Split;
use hub_api::state::{PoolShareRow, PoolVerdict};
use hub_api::{api, fedwatch, node_link, stratum, sv2_upstream, Engine, SharedEngine};
use hubledger::canon::Envelope;
use hubledger::keys::address_miner_id;
use hubledger::target::{meets, share_weight, target_from_difficulty};
use hubledger::types::Path;
use hubledger::util::Clock;
use hubledger::Key32;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const TOKEN: &str = "test-token";
/// Session difficulty on both ports.
const DIFF: f64 = 1.0 / 65536.0;
/// The pool's difficulty: one share in eight goes to the pool.
const POOL_DIFF: f64 = 1.0 / 8192.0;
const DAY_MS: u64 = 86_400_000;
const USER: &str = "acct.hub1";
/// The SV1 primary's password: never served, published or logged.
const SECRET: &str = "secret-not-leaked";
/// Receipts each miner has on the second day before its split is measured.
const DAY_RECEIPTS: i64 = 2_400;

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

/// A mock SV1 pool config at the test's pool difficulty.
fn sv1_cfg(mut c: sv1_sim::SimConfig) -> sv1_sim::SimConfig {
    c.initial_difficulty = POOL_DIFF;
    c
}

enum Spec {
    Sv1(sv1_sim::SimConfig, &'static str),
    Sv2,
}

enum Pool {
    Sv1(Arc<Sv1Sim>),
    Sv2(Arc<sv2_sim::Sim>),
}

impl Pool {
    fn sv1(&self) -> &Sv1Sim {
        match self {
            Pool::Sv1(s) => s,
            Pool::Sv2(_) => panic!("an SV2 pool"),
        }
    }
    fn sv2(&self) -> &sv2_sim::Sim {
        match self {
            Pool::Sv2(s) => s,
            Pool::Sv1(_) => panic!("an SV1 pool"),
        }
    }
}

struct Setup {
    pools: Vec<Spec>,
    /// The federation path on a HashBridge node, `split=auto` offered.
    node: bool,
    cheats: CheatFlags,
    at_ms: Option<u64>,
    bits: u32,
    /// The rest of the network finds a block every 2 s.
    blocks: bool,
}

impl Setup {
    fn new(pools: Vec<Spec>) -> Self {
        Setup {
            pools,
            node: false,
            cheats: CheatFlags::default(),
            at_ms: None,
            bits: bits_for(1.0),
            blocks: true,
        }
    }
}

struct Hub {
    engine: SharedEngine,
    chain: Arc<SimChain>,
    pools: Vec<Pool>,
    clock: Clock,
    api_url: String,
    node_api: Option<String>,
    node: Option<Arc<Mutex<PoolStats>>>,
    split_port: String,
    up_port: String,
    hub_npub: Key32,
    hub_script: Vec<u8>,
    stop: Arc<AtomicBool>,
}

struct Miner {
    id: Key32,
    script: Vec<u8>,
    split: Split,
    stats: Arc<hb_miner::client::MinerStats>,
}

/// A hub with a split port and an upstream port mining for `s.pools` (the
/// first the primary, the others backups `b1`, ...), on a chain where the
/// rest of the network finds a block every 2 s; `tweak` adjusts its config last.
async fn start(s: Setup, tweak: impl FnOnce(&mut HubConfig)) -> Hub {
    let clock = s.at_ms.map(Clock::starting_at).unwrap_or_default();
    let chain = Arc::new(SimChain::with_clock(s.bits, 2, clock.clone()));
    if !s.node {
        chain.advance(12);
    }
    let mut pools = Vec::new();
    for spec in &s.pools {
        pools.push(match spec {
            Spec::Sv1(c, _) => Pool::Sv1(
                sv1_sim::start(&chain, clock.clone(), c.clone())
                    .await
                    .unwrap(),
            ),
            Spec::Sv2 => Pool::Sv2(
                sv2_sim::start(
                    &chain,
                    sv2_sim::SimConfig {
                        channel_target: Some(sv2_sim::target_for(POOL_DIFF)),
                        share_batch_size: 5,
                        ..Default::default()
                    },
                )
                .await
                .unwrap(),
            ),
        });
    }
    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let split_port = sl.local_addr().unwrap().to_string();
    let up_port = ul.local_addr().unwrap().to_string();
    cfg.stratum = vec![
        port(split_port.clone(), "split"),
        port(up_port.clone(), "upstream"),
    ];
    cfg.wallet.coinbase_maturity = 2;
    let mut u = match (&s.pools[0], &pools[0]) {
        (Spec::Sv1(_, agent), Pool::Sv1(sim)) => {
            let mut u = sv1_sim::upstream_cfg(sim, USER, SECRET);
            u.agent = agent.to_string();
            u
        }
        (_, Pool::Sv2(sim)) => sv2_sim::upstream_cfg(sim, USER),
        _ => unreachable!(),
    };
    u.pool_fee_bps = 200;
    u.settle_days = 0;
    for (i, (spec, p)) in s.pools.iter().zip(&pools).enumerate().skip(1) {
        u.backup.push(match (spec, p) {
            (Spec::Sv1(_, agent), Pool::Sv1(sim)) => {
                sv1_sim::backup_cfg(sim, &format!("b{i}"), USER, agent)
            }
            (_, Pool::Sv2(sim)) => sv2_sim::backup_cfg(sim, &format!("b{i}"), USER),
            _ => unreachable!(),
        });
    }
    cfg.upstream = Some(u);
    let mut node_api = None;
    let mut node_stats = None;
    let mut node_addr = None;
    if s.node {
        let stats = Arc::new(Mutex::new(PoolStats::default()));
        let sharechain = pool_sim::Sharechain::new(p2wpkh_for(b"sv1 test node"), 3);
        // Give the next UTC day a finalized t-2 source at the normal 1:8 ratio.
        {
            let mut sc = sharechain.lock().unwrap();
            let midnight = (clock.now_ms() / DAY_MS) as u32 * 86_400;
            for n in 0..40 {
                sc.extend_with_targets(n, midnight - 200 + n * 10, 0x1f00_ffff, 0x1e1f_ffe0);
            }
        }
        let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = pl.local_addr().unwrap().to_string();
        tokio::spawn(pool_sim::serve_ipc(
            pl,
            chain.clone(),
            sharechain.clone(),
            1.0 / 2048.0,
            stats.clone(),
            TOKEN.into(),
        ));
        let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = nl.local_addr().unwrap().to_string();
        tokio::spawn(pool_sim::serve_api(nl, sharechain));
        cfg.sidecar.node_url = Some(addr.clone());
        cfg.sidecar.node_token = Some(TOKEN.into());
        cfg.sidecar.api_url = Some(api.clone());
        // The split's terms: auto by default, f = 32,400 / 81,000 = 40%.
        cfg.split.auto_target_blocks_per_month = 81_000;
        cfg.split.auto_floor_bps = 1_000;
        cfg.split.auto_share_interval_secs = 10;
        node_api = Some(api);
        node_stats = Some(stats);
        node_addr = Some(addr);
    } else {
        // Without the node's read API a split port's default cannot be auto.
        cfg.split.default = SplitSetting::Percent(0);
    }
    cfg.cheats = s.cheats;
    tweak(&mut cfg);
    cfg.validate().unwrap();
    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
    let hub_script = cfg.payout_script().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
    ));
    engine.lock().unwrap().sv2.probe.interval_ms = 1_000;
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    if let (Some(addr), Some(api)) = (&node_addr, &node_api) {
        tokio::spawn(node_link::run(
            engine.clone(),
            tx.clone(),
            node_link::NodeLinkCfg {
                url: addr.clone(),
                token: TOKEN.into(),
                payout_address: pool_sim::address_for(&hub_script),
            },
        ));
        tokio::spawn(fedwatch::run(
            engine.clone(),
            fedwatch::FedWatchCfg {
                api_url: api.clone(),
                api_user: None,
                api_password: None,
                params: pool_sim::SIM_PARAMS,
                poll_ms: 200,
            },
        ));
        tokio::spawn(hub_api::engine::split_auto::run(engine.clone(), 100));
    }
    tokio::spawn(stratum::run_driver(engine.clone(), tx, 100));
    tokio::spawn(stratum::run_upstream_driver(
        engine.clone(),
        up_tx.clone(),
        100,
    ));
    tokio::spawn(sv2_upstream::run(engine.clone(), up_tx));
    tokio::spawn(hub_api::engine::fpps::run(engine.clone(), 100));
    for (l, sc) in [(sl, &cfg.stratum[0]), (ul, &cfg.stratum[1])] {
        let feeds = stratum::Feeds::for_listener(sc, &rx, &up_rx);
        tokio::spawn(stratum::serve(engine.clone(), l, sc.clone(), feeds));
    }
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", al.local_addr().unwrap());
    tokio::spawn(api::serve(engine.clone(), al));
    if s.blocks {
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
        pools,
        clock,
        api_url,
        node_api,
        node: node_stats,
        split_port,
        up_port,
        hub_npub,
        hub_script,
        stop: Arc::new(AtomicBool::new(false)),
    }
}

impl Hub {
    fn miner(
        &self,
        port: &str,
        seed: &[u8],
        password: &str,
        split: Split,
        threads: usize,
    ) -> Miner {
        let script = p2wpkh_for(seed);
        let stats = Arc::new(hb_miner::client::MinerStats::default());
        let cfg = hb_miner::client::MinerConfig {
            url: port.into(),
            user: format!("{}.cpu0", pool_sim::address_for(&script)),
            password: password.into(),
            threads,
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
            if std::time::Instant::now() >= deadline {
                let alerts = self.engine.lock().unwrap().alerts.clone();
                let mut verdicts = std::collections::BTreeMap::new();
                for r in self.rows() {
                    *verdicts
                        .entry((r.pool.clone(), r.verdict.as_str(), r.code.clone()))
                        .or_insert(0) += 1;
                }
                panic!("{what}: not within {secs} s; alerts {alerts:?}; pool shares {verdicts:?}");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn rows(&self) -> Vec<PoolShareRow> {
        self.engine
            .lock()
            .unwrap()
            .store()
            .pool_shares(0, u64::MAX, 1_000_000)
            .unwrap()
    }

    fn accepted_rows(&self, pool: &str) -> usize {
        self.rows()
            .iter()
            .filter(|r| r.verdict == PoolVerdict::Accepted && r.pool.as_deref() == Some(pool))
            .count()
    }

    fn active(&self) -> usize {
        self.engine.lock().unwrap().upstream_active_pool().0
    }

    /// The newest upstream job is the pool's: `"sv1"`, `"sv2"` or `"solo"`.
    fn jobs(&self) -> &'static str {
        let e = self.engine.lock().unwrap();
        match e.current_job_on(Path::Upstream) {
            Some(j) if j.sv1.is_some() => "sv1",
            Some(j) if j.sv2.is_some() => "sv2",
            Some(_) => "solo",
            None => "none",
        }
    }

    /// `(federation, upstream)` receipts of `miner` signed in `[from_ms, to_ms)`.
    fn receipts(&self, miner: &Key32, from_ms: u64, to_ms: u64) -> (i64, i64) {
        let e = self.engine.lock().unwrap();
        let n = |path: &str| -> i64 {
            e.store()
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM receipts WHERE npub = ?1 AND path = ?2
                       AND unix_ms >= ?3 AND unix_ms < ?4",
                    (&miner.0[..], path, from_ms as i64, to_ms as i64),
                    |r| r.get(0),
                )
                .unwrap()
        };
        (n("federation"), n("upstream"))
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

    async fn get_text(&self, path: &str) -> String {
        let url = format!("{}{path}", self.api_url);
        tokio::task::spawn_blocking(move || ureq::get(&url).call().unwrap().into_string().unwrap())
            .await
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

    /// Stop the miners, move the clock a day on and mine past the day's end;
    /// wait until the hub settled `day`.
    async fn close_days(&self, day: u64) {
        self.stop.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(1)).await;
        self.clock.advance_ms(DAY_MS as i64);
        self.chain.advance_with_fees(12, 25_000);
        self.wait(60, "the days settled", |h| h.settled() == Some(day))
            .await;
    }

    /// Play the pool: pay the hub what its statements say it owes, in a
    /// block; wait until the hub read it and paid `miners` their balances.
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
        self.audit_with(path, m, grace_blocks, self.clock.clone(), |_| {})
            .await
    }

    async fn audit_with(
        &self,
        path: Path,
        m: &Miner,
        grace_blocks: u32,
        clock: Clock,
        tweak: impl FnOnce(&mut auditor::AuditConfig) + Send + 'static,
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
            if let (Path::Federation, Some(node)) = (path, &node_api) {
                src = src.with_p2pool(
                    hub_api::p2pool_api::NodeApi::new(node, None, None, "regtest"),
                    pool_sim::SIM_PARAMS,
                );
            }
            let mut cfg = auditor::AuditConfig {
                miner_npub: id,
                miner_key: None,
                hub_npub,
                expected_script: Some(script),
                donation_bps: None,
                accepted_mode: Default::default(),
                accepted_shares: Some(accepted),
                grace_blocks,
                credit_tolerance_ppm: 0,
                chain: "regtest".into(),
                path,
                known_terms: vec![],
                federation_id: None,
                limits: None,
                split: node_api.as_ref().map(|_| split),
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
                clock,
            };
            tweak(&mut cfg);
            auditor::audit(&cfg, &src).unwrap()
        })
        .await
        .unwrap()
    }
}

/// The upstream share of `work`, in percent.
fn upstream_pct(w: [u128; 2]) -> f64 {
    w[1] as f64 * 100.0 / (w[0] + w[1]) as f64
}

/// A pool's refusals that are the hub's fault: anything but a share on a
/// job the pool cleaned at a new block while the share was on its way
/// (`job-not-found-or-stale`), which any pool refuses as stale.
fn hub_faults<'a>(codes: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    codes
        .into_iter()
        .filter(|c| !c.contains("stale") && !c.contains("not-found"))
        .collect()
}

/// The next UTC midnight of the system clock, as days since the epoch.
fn next_day() -> u64 {
    hubledger::util::now_ms() / DAY_MS + 1
}

/// A raw Stratum V1 miner for what hb-miner does not do: BIP 310 version
/// rolling, ntime rolling, and reading every line the hub sends.
struct Raw {
    lines: tokio::io::Lines<BufReader<tokio::net::tcp::OwnedReadHalf>>,
    w: tokio::net::tcp::OwnedWriteHalf,
    en1: Vec<u8>,
    user: String,
    next_id: u64,
    /// Lines read while waiting for a reply, not yet looked at.
    queued: std::collections::VecDeque<Value>,
    /// Every `mining.set_version_mask` the hub sent, in order.
    masks: Vec<String>,
    /// The newest `mining.notify`'s params, and whether a mask came before it.
    last_notify: Option<Value>,
    /// Each share's extranonce2 is new, so no two of them are one share.
    en2_seq: u16,
}

impl Raw {
    async fn connect(port: &str, user: &str, password: &str, mask: Option<u32>) -> (Raw, Value) {
        let s = tokio::net::TcpStream::connect(port).await.unwrap();
        let (r, w) = s.into_split();
        let mut raw = Raw {
            lines: BufReader::new(r).lines(),
            w,
            en1: vec![],
            user: user.into(),
            next_id: 1,
            queued: Default::default(),
            masks: vec![],
            last_notify: None,
            en2_seq: 0,
        };
        let configured = match mask {
            Some(m) => {
                raw.call(
                    "mining.configure",
                    json!([["version-rolling"], {"version-rolling.mask": format!("{m:08x}")}]),
                )
                .await
            }
            None => Value::Null,
        };
        let sub = raw.call("mining.subscribe", json!(["raw-test/1.0"])).await;
        raw.en1 = hex::decode(sub["result"][1].as_str().unwrap()).unwrap();
        let auth = raw.call("mining.authorize", json!([user, password])).await;
        assert_eq!(auth["result"], true, "{auth}");
        (raw, configured)
    }

    async fn read(&mut self) -> Value {
        let l = tokio::time::timeout(Duration::from_secs(30), self.lines.next_line())
            .await
            .expect("a line from the hub within 30 s")
            .unwrap()
            .expect("the hub closed the connection");
        serde_json::from_str(&l).unwrap()
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let mut line = json!({"id": id, "method": method, "params": params}).to_string();
        line.push('\n');
        self.w.write_all(line.as_bytes()).await.unwrap();
        loop {
            let v = self.read().await;
            if v.get("method").is_none() && v["id"] == id {
                return v;
            }
            self.queued.push_back(v);
        }
    }

    fn note(&mut self, v: &Value) -> bool {
        match v["method"].as_str() {
            Some("mining.set_version_mask") => {
                self.masks
                    .push(v["params"][0].as_str().unwrap().to_string());
                false
            }
            Some("mining.notify") => {
                self.last_notify = Some(v["params"].clone());
                true
            }
            _ => false,
        }
    }

    /// The newest job: every line queued or waiting looked at, and at least
    /// one notify seen.
    async fn newest_job(&mut self) -> Value {
        while let Some(v) = self.queued.pop_front() {
            self.note(&v);
        }
        loop {
            match tokio::time::timeout(Duration::from_millis(300), self.lines.next_line()).await {
                Ok(l) => {
                    let v: Value = serde_json::from_str(&l.unwrap().unwrap()).unwrap();
                    self.note(&v);
                }
                Err(_) if self.last_notify.is_some() => break,
                Err(_) => {}
            }
        }
        self.last_notify.clone().unwrap()
    }

    /// Grind and submit, on the newest job, a share meeting the pool's
    /// difficulty with `roll` XORed into the version and the ntime one past
    /// the job's; retried on a newer job if a tip staled it. Returns the
    /// share's `(version, ntime, nonce)` and the hub's answer.
    async fn submit_rolled(&mut self, roll: u32) -> (u32, u32, u32, Value) {
        for _ in 0..10 {
            let n = self.newest_job().await;
            let (version, ntime, nonce, res) = self.submit_on(&n, roll).await;
            // Stale (a new tip): again on the newer job.
            if res["error"][0] == 21 {
                continue;
            }
            return (version, ntime, nonce, res);
        }
        panic!("every rolled share went stale");
    }

    /// Grind and submit on job `n` a share meeting the pool's difficulty, with
    /// `roll` XORed into the version and the ntime one past the job's.
    async fn submit_on(&mut self, n: &Value, roll: u32) -> (u32, u32, u32, Value) {
        let hexu = |i: usize| u32::from_str_radix(n[i].as_str().unwrap(), 16).unwrap();
        let (job_version, nbits, job_ntime) = (hexu(5), hexu(6), hexu(7));
        let version = job_version ^ roll;
        let ntime = job_ntime + 1;
        let coinb1 = hex::decode(n[2].as_str().unwrap()).unwrap();
        let coinb2 = hex::decode(n[3].as_str().unwrap()).unwrap();
        let branch: Vec<[u8; 32]> = n[4]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                hex::decode(h.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .collect();
        let prev = sv1_link::coinbase::prevhash_from_stratum(n[1].as_str().unwrap()).unwrap();
        self.en2_seq += 1;
        let [hi, lo] = self.en2_seq.to_be_bytes();
        let en2 = [0xab, 0xcd, hi, lo];
        let cb = hubledger::btc::assemble_coinbase(&coinb1, &self.en1, &en2, &coinb2);
        let root = hubledger::btc::merkle_root_from_branch(&hubledger::btc::txid(&cb), &branch);
        let target = target_from_difficulty(POOL_DIFF);
        let nonce = (0u32..)
            .find(|&nonce| {
                let h = hubledger::btc::Header {
                    version,
                    prev_hash: prev,
                    merkle_root: root,
                    time: ntime,
                    bits: nbits,
                    nonce,
                }
                .hash();
                meets(&h, target)
            })
            .unwrap();
        let res = self
            .call(
                "mining.submit",
                json!([
                    self.user.clone(),
                    n[0],
                    hex::encode(en2),
                    format!("{ntime:08x}"),
                    format!("{nonce:08x}"),
                    format!("{version:08x}"),
                ]),
            )
            .await;
        (version, ntime, nonce, res)
    }

    /// A rolled share the hub takes and the pool accepts: a share the pool
    /// lost to a new tip on its way is sent again on the newer job.
    async fn rolled_share_reaches_pool(&mut self, hub: &Hub, roll: u32) -> (u32, u32) {
        for _ in 0..8 {
            let (version, ntime, nonce, res) = self.submit_rolled(roll).await;
            assert_eq!(res["result"], true, "{res}");
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while std::time::Instant::now() < deadline {
                let stats = hub.pools[0].sv1().pool.stats();
                if stats
                    .accepted_shares
                    .iter()
                    .any(|s| s.version == version && s.ntime == ntime && s.nonce == nonce)
                {
                    return (version, ntime);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        panic!("no rolled share reached the pool");
    }
}

fn pool_name(hub: &Hub, i: usize) -> String {
    hub.engine.lock().unwrap().upstream_pools()[i].name.clone()
}

fn agent(hub: &Hub) -> Option<bool> {
    hub.engine.lock().unwrap().sv2.sv1.as_ref().map(|l| l.agent)
}

/// Amendment 50 end to end on a `btcpool` `btcagent` pool found by
/// `agent = "auto"`, then rules 1 to 10 over a UTC midnight.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn btcagent_auto_detected_passes_fpps_and_rules_1_to_10() {
    let d0 = next_day();
    let mut pc = sv1_cfg(sv1_sim::SimConfig::btc_agent());
    pc.expected_user = Some(USER.into());
    pc.expected_password = Some(SECRET.into());
    let hub = start(
        Setup {
            node: true,
            at_ms: Some(d0 * DAY_MS - 150_000),
            bits: bits_for(1.0 / 256.0),
            ..Setup::new(vec![Spec::Sv1(pc, "auto")])
        },
        |_| {},
    )
    .await;
    let primary = pool_name(&hub, 0);
    let half = hub.miner(
        &hub.split_port,
        b"sv1-split-miner",
        "split=50",
        Split::Fixed(5_000),
        2,
    );
    let auto = hub.miner(
        &hub.split_port,
        b"sv1-auto-miner",
        "split=auto",
        Split::Auto,
        2,
    );
    hub.wait(90, "btcagent jobs and accepted pool shares", |h| {
        agent(h) == Some(true) && h.jobs() == "sv1" && h.accepted_rows(&primary) >= 5
    })
    .await;
    let pool = hub.pools[0].sv1();

    // What the hub serves: the pool's protocol and mode, never its password.
    let hubv = hub.get("/hub").await;
    let u = &hubv.body["upstream"];
    assert_eq!(
        (
            u["protocol"].as_str(),
            u["agent"].as_str(),
            u["jobs"].as_str(),
            u["link"].as_str(),
            u["mode"].as_str(),
            u["commit_root"].as_bool()
        ),
        (
            Some("sv1"),
            Some("btcagent"),
            Some("sv1"),
            Some("up"),
            Some("pool_template"),
            Some(false)
        ),
        "{u}"
    );
    assert_eq!(u["pools"][0]["protocol"], "sv1");
    for path in [
        "/hub",
        "/upstream/pools",
        "/upstream/terms",
        "/health",
        "/metrics",
    ] {
        let text = hub.get_text(path).await;
        assert!(!text.contains(SECRET), "{path} serves the password");
    }
    let terms = hub.get("/upstream/terms").await;
    let p0 = &terms.body["terms"][0]["terms"]["pools"][0];
    assert_eq!(
        (
            p0["protocol"].as_str(),
            p0["jds_url"].as_str(),
            p0["authority_pubkey"].as_str()
        ),
        (Some("sv1"), Some(""), Some("")),
        "{p0}"
    );
    assert!(!format!("{:?}", hub.engine.lock().unwrap().cfg).contains(SECRET));

    // Privacy: every downstream session is registered as `w-<id>` alone.
    let stats = pool.pool.stats();
    assert!(stats
        .subscribed_user_agents
        .iter()
        .all(|ua| ua.starts_with("btccom-agent/")));
    assert!(stats.subres_enabled_count >= 1);
    assert!(!stats.registered_workers.is_empty());
    let addrs: Vec<String> = [&half, &auto]
        .iter()
        .map(|m| pool_sim::address_for(&m.script))
        .collect();
    for (sid, (client, name)) in &stats.registered_workers {
        assert_eq!(
            (client.as_str(), name.clone()),
            ("hb", format!("w-{sid:04x}"))
        );
        assert!(addrs.iter().all(|a| !name.contains(a.as_str())));
    }
    {
        let e = hub.engine.lock().unwrap();
        assert!(!e.sv2.downstream.is_empty());
        assert!(e
            .sv2
            .downstream
            .iter()
            .all(|sid| stats.registered_workers.contains_key(sid)));
    }

    // BIP 310 and ntime rolling on the binary path (`0x13`): a share whose
    // version and ntime the miner rolled reaches the pool, which rebuilds
    // the header from the session id, the XOR mask and the ntime.
    let raw_user = format!(
        "{}.rig",
        pool_sim::address_for(&p2wpkh_for(b"sv1-raw-roller"))
    );
    let (mut raw, configured) = Raw::connect(&hub.up_port, &raw_user, "x", Some(0x1fff_e000)).await;
    assert_eq!(configured["result"]["version-rolling.mask"], "1fffe000");
    assert_eq!(&raw.en1[..2], &[0, 0], "a recycled 16-bit slot");
    let sid = u16::from_be_bytes([raw.en1[2], raw.en1[3]]);
    let (version, ntime) = raw.rolled_share_reaches_pool(&hub, 0x0800_0000).await;
    assert!(pool
        .pool
        .stats()
        .accepted_shares
        .iter()
        .any(|s| s.version == version && s.ntime == ntime && s.session_id == Some(sid)));
    assert!(pool.pool.stats().registered_workers.contains_key(&sid));
    drop(raw);
    hub.wait(30, "the closed session unregistered", |h| {
        h.pools[0]
            .sv1()
            .pool
            .stats()
            .unregistered_workers
            .contains(&sid)
    })
    .await;
    assert!(!hub.engine.lock().unwrap().sv2.downstream.contains(&sid));

    // A reconnect: a new session, every live downstream session registered.
    let sessions = hub.engine.lock().unwrap().metrics.upstream_sessions;
    let connections = pool.pool.stats().connections;
    pool.pool.disconnect_client();
    hub.wait(30, "a new SV1 session issuing jobs", |h| {
        let e = h.engine.lock().unwrap();
        e.metrics.upstream_sessions > sessions && e.sv2.sv1.is_some() && e.sv2.outage.is_none()
    })
    .await;
    assert!(pool.pool.stats().connections > connections);
    {
        let e = hub.engine.lock().unwrap();
        let reg = pool.pool.stats().registered_workers;
        assert!(e.sv2.downstream.iter().all(|s| reg.contains_key(s)));
    }

    // `0x05` `MINING_SET_DIFF` for one session: its jobs take it, and no
    // share sent after is refused as low.
    let target_sid = *hub
        .engine
        .lock()
        .unwrap()
        .sv2
        .downstream
        .iter()
        .next()
        .unwrap();
    pool.pool.send_mining_set_diff(0, vec![target_sid]);
    hub.wait(30, "the session's difficulty bound to its jobs", |h| {
        let e = h.engine.lock().unwrap();
        e.current_job_on(Path::Upstream)
            .and_then(|j| j.sv1.as_ref())
            .is_some_and(|s| s.session_targets.contains_key(&target_sid))
    })
    .await;
    let bound = hub.clock.now_ms();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let late: Vec<PoolShareRow> = hub
        .rows()
        .into_iter()
        .filter(|r| r.created_ms > bound + 500)
        .collect();
    let refused: Vec<&str> = late
        .iter()
        .filter(|r| r.verdict == PoolVerdict::Rejected)
        .map(|r| r.code.as_deref().unwrap_or(""))
        .collect();
    assert!(hub_faults(refused.clone()).is_empty(), "{refused:?}");
    let diff1 = hubledger::target::to_compact(target_from_difficulty(1.0));
    assert!(late
        .iter()
        .filter(|r| r.channel_id == u32::from(target_sid))
        .all(|r| r.target == diff1));

    // A block-level share on the pool's job goes to the pool, which holds
    // the transactions: the hub counts it and never submits it.
    // Re-push the easy job if a concurrent federation block's `on_tip` overwrote it
    // with a normal-difficulty job before the upstream miner submitted a block share.
    pool.push_easy_job(&hub.chain);
    let mut last_push = std::time::Instant::now();
    hub.wait(60, "a block-level share accepted by the pool", |h| {
        let done = h
            .rows()
            .iter()
            .any(|r| r.block && r.verdict == PoolVerdict::Accepted)
            && h.pools[0]
                .sv1()
                .pool
                .stats()
                .accepted_shares
                .iter()
                .any(|s| s.is_block);
        if !done && last_push.elapsed() >= Duration::from_secs(5) {
            pool.push_easy_job(&h.chain);
            last_push = std::time::Instant::now();
        }
        done
    })
    .await;
    {
        let e = hub.engine.lock().unwrap();
        assert!(e.metrics.blocks_found >= 1 && e.metrics.path_blocks[1] >= 1);
    }

    // Into the second day: the first day takes the floor, the second 40%.
    hub.wait(240, "the first day's value (the floor)", |h| {
        let e = h.engine.lock().unwrap();
        e.store()
            .split_auto_latest()
            .unwrap()
            .is_some_and(|r| r.auto.day == d0 - 1 && r.auto.f_bps == 1_000)
    })
    .await;
    hub.wait(300, "the second day's value", |h| {
        let e = h.engine.lock().unwrap();
        e.store()
            .split_auto_latest()
            .unwrap()
            .is_some_and(|r| r.auto.day == d0)
    })
    .await;
    let since = hub.clock.now_ms();
    hub.wait(600, "receipts on the second day", |h| {
        h.work(&half, since, u64::MAX / 2).1 >= DAY_RECEIPTS
            && h.work(&auto, since, u64::MAX / 2).1 >= DAY_RECEIPTS
    })
    .await;
    for (who, m, pct) in [("split=50", &half, 50.0), ("split=auto", &auto, 60.0)] {
        let (w, n) = hub.work(m, d0 * DAY_MS, u64::MAX / 2);
        let got = upstream_pct(w);
        eprintln!("{who}: {got:.3}% upstream of {n} receipts on the second day");
        assert!((got - pct).abs() <= 1.5, "{who}: {got}% of {n} receipts");
    }
    assert!(hub.node.as_ref().unwrap().lock().unwrap().accepted.len() > 20);

    // Close both days, settle them, pay as the pool, audit.
    hub.close_days(d0).await;
    hub.pool_pays(&[&half, &auto]).await;
    for (who, m) in [("split=50", &half), ("split=auto", &auto)] {
        let r = hub.audit(Path::Federation, m, 0).await;
        assert!(
            r.ok(),
            "{who} federation audit: failures={:?} rules={:?} notes={:?}",
            r.failures,
            r.rules,
            r.notes
        );
        for rule in [1u8, 2, 3, 4, 5, 6, 10] {
            assert_eq!(r.rules[&rule], auditor::Status::Pass, "{who}: rule {rule}");
        }
        assert_ne!(r.rules[&7], auditor::Status::Fail, "{who}: rule 7");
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
        assert_eq!(r.upstream_pools[0].label, "custom");
        assert_eq!(m.stats.rejected.load(Ordering::Relaxed), 0, "{who}");
    }
}

/// Mine for a plain SV1 pool found by `agent = "auto"`: shares accepted,
/// the standard user agent, no `btcagent` session ids.
async fn mines_plain_sv1(c: sv1_sim::SimConfig, what: &str, seed: &[u8]) {
    let hub = start(Setup::new(vec![Spec::Sv1(sv1_cfg(c), "auto")]), |_| {}).await;
    let primary = pool_name(&hub, 0);
    let _m = hub.miner(&hub.up_port, seed, "x", Split::Fixed(10_000), 1);
    hub.wait(60, what, |h| {
        agent(h) == Some(false) && h.jobs() == "sv1" && h.accepted_rows(&primary) >= 3
    })
    .await;
    let stats = hub.pools[0].sv1().pool.stats();
    assert!(
        stats
            .subscribed_user_agents
            .last()
            .unwrap()
            .starts_with("hashbridge-hub/"),
        "{what}: {:?}",
        stats.subscribed_user_agents
    );
    assert!(
        hub_faults(stats.rejected_shares.iter().map(|(_, c)| c.as_str())).is_empty(),
        "{what}: {:?}",
        stats.rejected_shares
    );
    assert!(stats.accepted_shares.iter().all(|s| s.session_id.is_none()));
    assert!(stats.registered_workers.is_empty(), "{what}");
    let hubv = hub.get("/hub").await;
    assert_eq!(hubv.body["upstream"]["agent"], "sv1", "{what}");
    hub.stop.store(true, Ordering::SeqCst);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auto_falls_back_to_standard_sv1_on_error_timeout_and_drop() {
    use sv1_sim::SimConfig;
    mines_plain_sv1(
        SimConfig::standard_sv1(8, false),
        "an error reply to agent.get_capabilities",
        b"sv1-fallback-error",
    )
    .await;
    mines_plain_sv1(
        SimConfig::silent_ignore_capabilities(8),
        "no reply to agent.get_capabilities",
        b"sv1-fallback-timeout",
    )
    .await;
    mines_plain_sv1(
        SimConfig::standard_sv1(8, true),
        "a dropped connection on agent.get_capabilities",
        b"sv1-fallback-drop",
    )
    .await;
    // A 12-byte extranonce2: the miners' 8 bytes, then 4 zeros.
    mines_plain_sv1(
        SimConfig::standard_sv1(12, false),
        "an extranonce2 of 12 bytes",
        b"sv1-fallback-en2-12",
    )
    .await;

    // A pool rolling fewer version bits than the hub negotiated with its
    // miner: `mining.set_version_mask` before the job, bits inside it go to
    // the pool, bits outside are refused.
    let mut c = sv1_cfg(SimConfig::standard_sv1(8, false));
    c.version_mask = 0x1800_0000;
    // No blocks: the jobs stay until the pool sends new ones, so a share can
    // be sent on an earlier one.
    let hub = start(
        Setup {
            blocks: false,
            ..Setup::new(vec![Spec::Sv1(c, "auto")])
        },
        |_| {},
    )
    .await;
    let primary = pool_name(&hub, 0);
    hub.wait(60, "SV1 jobs", |h| h.jobs() == "sv1").await;
    let user = format!(
        "{}.rig",
        pool_sim::address_for(&p2wpkh_for(b"sv1-mask-roller"))
    );
    let (mut raw, configured) = Raw::connect(&hub.up_port, &user, "x", Some(0x1fff_e000)).await;
    assert_eq!(configured["result"]["version-rolling.mask"], "1fffe000");
    let (version, _) = raw.rolled_share_reaches_pool(&hub, 0x0800_0000).await;
    assert_eq!(version & 0x0800_0000, 0x0800_0000);
    assert_eq!(raw.masks.first().map(String::as_str), Some("18000000"));
    hub.wait(30, "the rolled share's row accepted", |h| {
        h.accepted_rows(&primary) >= 1
    })
    .await;
    let (_, _, _, res) = raw.submit_rolled(0x0000_2000).await;
    assert!(
        res["error"][1]
            .as_str()
            .is_some_and(|m| m.contains("outside the negotiated mask")),
        "{res}"
    );
    let stats = hub.pools[0].sv1().pool.stats();
    assert!(
        hub_faults(stats.rejected_shares.iter().map(|(_, c)| c.as_str())).is_empty(),
        "{:?}",
        stats.rejected_shares
    );

    // Review HIGH-1: the pool narrows its mask mid-session, with no new job.
    // The hub sends its newest job again under the narrower mask, telling
    // the miner first; a share on the earlier job, rolling a bit that job
    // allowed, is still credited and sent to the pool (whose verdict it is),
    // never dropped by the client; the new job refuses that bit.
    let earlier = raw.newest_job().await;
    let rows_before = hub.rows().len();
    hub.pools[0].sv1().pool.set_version_mask(0x0800_0000);
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while raw.masks.last().map(String::as_str) != Some("08000000") {
        assert!(
            std::time::Instant::now() < deadline,
            "the narrower mask was not announced: {:?}",
            raw.masks
        );
        raw.newest_job().await;
    }
    let newer = raw.newest_job().await;
    assert_ne!(
        newer[0], earlier[0],
        "the job went out again under a new id"
    );
    let (_, _, _, res) = raw.submit_on(&earlier, 0x1000_0000).await;
    assert_eq!(res["result"], true, "{res}");
    hub.wait(30, "the earlier job's share judged by the pool", |h| {
        h.rows()[rows_before..]
            .iter()
            .any(|r| matches!(r.verdict, PoolVerdict::Accepted | PoolVerdict::Rejected))
    })
    .await;
    assert!(
        hub.rows()
            .iter()
            .all(|r| r.code.as_deref() != Some("version-mask-violation")),
        "a credited share was dropped by the client"
    );
    let (_, _, _, res) = raw.submit_on(&newer, 0x1000_0000).await;
    assert!(
        res["error"][1]
            .as_str()
            .is_some_and(|m| m.contains("outside the negotiated mask")),
        "{res}"
    );
    let (_, _, _, res) = raw.submit_on(&newer, 0x0800_0000).await;
    assert_eq!(res["result"], true, "{res}");
}

fn periods(hub: &Hub) -> Vec<hub_api::state::PoolPeriodRow> {
    hub.engine
        .lock()
        .unwrap()
        .store()
        .pool_periods(0, u64::MAX)
        .unwrap()
}

fn outages(hub: &Hub) -> Vec<hub_api::state::OutageRow> {
    hub.engine
        .lock()
        .unwrap()
        .store()
        .outages(0, u64::MAX)
        .unwrap()
}

/// The backup's period ends as the primary's starts, and the failback opened
/// no outage.
fn failed_back_with_no_gap(hub: &Hub, primary: &str) {
    let p = periods(hub);
    assert_eq!(
        p.iter().map(|p| p.pool.as_str()).collect::<Vec<_>>()[..3],
        [primary, "b1", primary],
        "{p:?}"
    );
    assert_eq!(
        p[1].end_reason.as_deref(),
        Some(format!("failing back to {primary}").as_str())
    );
    assert_eq!(p[1].end_ms, Some(p[2].start_ms));
    let o = outages(hub);
    assert_eq!(o.len(), 1, "only the failover's outage: {o:?}");
    assert!(!o[0].reason.starts_with("failing back to "));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_sv2_and_sv1_failover_make_before_break_failback_and_full_outage() {
    use sv1_sim::SimConfig;
    let tweak = |c: &mut HubConfig| {
        let u = c.upstream.as_mut().unwrap();
        u.failover_secs = 2;
        u.failback_secs = 3;
        u.outage_solo_secs = 10;
    };

    // Case A: an SV1 btcagent primary wedged on an old tip, a plain SV1 backup.
    let hub = start(
        Setup::new(vec![
            Spec::Sv1(sv1_cfg(SimConfig::btc_agent()), "auto"),
            Spec::Sv1(sv1_cfg(SimConfig::standard_sv1(8, false)), "off"),
        ]),
        tweak,
    )
    .await;
    let primary = pool_name(&hub, 0);
    let m = hub.miner(
        &hub.up_port,
        b"sv1-failover-miner",
        "x",
        Split::Fixed(10_000),
        1,
    );
    hub.wait(60, "jobs on the primary", |h| {
        h.active() == 0 && h.jobs() == "sv1" && h.accepted_rows(&primary) >= 3
    })
    .await;
    hub.pools[0].sv1().set_follow(false);
    hub.wait(90, "the hub on its backup", |h| {
        h.active() == 1 && h.jobs() == "sv1" && h.accepted_rows("b1") >= 3
    })
    .await;
    assert_eq!(agent(&hub), Some(false));
    let o = outages(&hub);
    assert!(
        o.len() == 1 && o[0].reason.contains("behind the hub's tip"),
        "a wedged primary: {o:?}"
    );
    // The primary catches up: probes pass, and at the next tip the hub fails
    // back make-before-break.
    hub.pools[0].sv1().set_follow(true);
    hub.pools[0].sv1().catch_up(&hub.chain);
    hub.wait(90, "the hub back on the primary", |h| {
        h.active() == 0 && h.jobs() == "sv1" && agent(h) == Some(true)
    })
    .await;
    let before = hub.accepted_rows(&primary);
    hub.wait(30, "pool shares on the primary after failback", |h| {
        h.accepted_rows(&primary) > before
    })
    .await;
    failed_back_with_no_gap(&hub, &primary);
    {
        let e = hub.engine.lock().unwrap();
        assert_eq!(
            (e.metrics.upstream_failovers, e.metrics.upstream_failbacks),
            (1, 1)
        );
    }
    // Both pools down past the solo window: every port mines the federation,
    // until the primary takes the hub again.
    for p in &hub.pools {
        p.sv1().pool.set_allow_authorize(false);
        p.sv1().pool.disconnect_client();
    }
    hub.wait(60, "federation routing", |h| {
        h.engine.lock().unwrap().upstream_routes_federation()
    })
    .await;
    let routed = hub
        .engine
        .lock()
        .unwrap()
        .sv2
        .outage
        .clone()
        .unwrap()
        .routed_ms
        .unwrap();
    hub.wait(30, "the upstream port's miner on the federation", |h| {
        h.receipts(&m.id, routed + 1_500, u64::MAX / 2).0 > 0
    })
    .await;
    assert_eq!(hub.receipts(&m.id, routed + 1_500, u64::MAX / 2).1, 0);
    hub.pools[0].sv1().pool.set_allow_authorize(true);
    hub.wait(60, "the outage's end", |h| {
        h.engine.lock().unwrap().sv2.outage.is_none() && h.jobs() == "sv1"
    })
    .await;
    let back = hub.clock.now_ms();
    hub.wait(30, "the upstream port's miner upstream again", |h| {
        h.receipts(&m.id, back + 1_000, u64::MAX / 2).1 > 0
    })
    .await;
    hub.stop.store(true, Ordering::SeqCst);

    // Case B: an SV2 primary, an SV1 btcagent backup, and back to SV2.
    let hub = start(
        Setup::new(vec![
            Spec::Sv2,
            Spec::Sv1(sv1_cfg(SimConfig::btc_agent()), "btcagent"),
        ]),
        tweak,
    )
    .await;
    let primary = pool_name(&hub, 0);
    let m = hub.miner(
        &hub.up_port,
        b"sv2-to-sv1-miner",
        "x",
        Split::Fixed(10_000),
        1,
    );
    hub.wait(60, "custom jobs on the SV2 primary", |h| {
        h.active() == 0 && h.jobs() == "sv2" && h.pools[0].sv2().log().accepted_shares() >= 3
    })
    .await;
    hub.pools[0]
        .sv2()
        .update_faults(|f| f.refuse_setup = Some((sv2_link::Conn::Pool, "down".into())));
    hub.pools[0].sv2().disconnect(sv2_link::Conn::Pool);
    hub.wait(60, "the hub on its SV1 backup", |h| {
        h.active() == 1 && h.jobs() == "sv1" && h.accepted_rows("b1") >= 3
    })
    .await;
    assert_eq!(agent(&hub), Some(true));
    let hubv = hub.get("/hub").await;
    assert_eq!(
        (
            hubv.body["upstream"]["protocol"].as_str(),
            hubv.body["upstream"]["active_pool"].as_str()
        ),
        (Some("sv1"), Some("b1"))
    );
    hub.pools[0].sv2().update_faults(|f| f.refuse_setup = None);
    hub.wait(90, "the hub back on its SV2 primary", |h| {
        h.active() == 0 && h.jobs() == "sv2"
    })
    .await;
    {
        let e = hub.engine.lock().unwrap();
        assert!(e.sv2.sv1.is_none() && e.sv2.channel.is_some());
    }
    let before = hub.pools[0].sv2().log().accepted_shares();
    hub.wait(30, "pool shares on the SV2 primary after failback", |h| {
        h.pools[0].sv2().log().accepted_shares() > before
    })
    .await;
    failed_back_with_no_gap(&hub, &primary);
    hub.wait(60, "upstream receipts", |h| {
        h.receipts(&m.id, 0, u64::MAX / 2).1 >= 50
    })
    .await;
    hub.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let r = hub.audit(Path::Upstream, &m, 0).await;
    assert!(
        r.ok(),
        "upstream audit: failures={:?} rules={:?} notes={:?}",
        r.failures,
        r.rules,
        r.notes
    );
    for rule in [1u8, 2, 3, 4, 8] {
        assert_eq!(r.rules[&rule], auditor::Status::Pass, "rule {rule}");
    }
    assert_eq!(
        r.upstream_pools
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>()[1..],
        ["b1"]
    );
}

/// Two UTC days of upstream work on an SV1 pool: a `split=50` and a
/// `path=upstream` miner, the days closed and settled.
async fn two_sv1_days(cheats: CheatFlags) -> (Hub, Miner, Miner, u64) {
    let d0 = next_day();
    let hub = start(
        Setup {
            cheats,
            at_ms: Some(d0 * DAY_MS - 20_000),
            ..Setup::new(vec![Spec::Sv1(
                sv1_cfg(sv1_sim::SimConfig::btc_agent()),
                "auto",
            )])
        },
        |_| {},
    )
    .await;
    let half = hub.miner(
        &hub.split_port,
        b"sv1-fpps-split",
        "split=50",
        Split::Fixed(5_000),
        1,
    );
    let up = hub.miner(
        &hub.split_port,
        b"sv1-fpps-up",
        "path=upstream",
        Split::Fixed(10_000),
        1,
    );
    hub.wait(120, "upstream receipts on both days", |h| {
        h.clock.now_ms() >= d0 * DAY_MS + 15_000
            && [&half, &up].iter().all(|m| {
                h.receipts(&m.id, 0, d0 * DAY_MS).1 > 0
                    && h.receipts(&m.id, d0 * DAY_MS, u64::MAX / 2).1 > 0
            })
    })
    .await;
    hub.close_days(d0).await;
    (hub, half, up, d0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sv1_cheats_caught_by_rules_8_9_and_10() {
    const FAR: u32 = 1_000_000;

    // fpps_short: rule 9 alone before the dues are due, rules 5 and 9 after.
    let (hub, half, up, _) = two_sv1_days(CheatFlags {
        fpps_short: true,
        ..Default::default()
    })
    .await;
    hub.pool_pays(&[&half, &up]).await;
    for (who, m) in [("split=50", &half), ("path=upstream", &up)] {
        let r = hub.audit(Path::Upstream, m, FAR).await;
        assert_eq!(
            r.failed_rules(),
            vec![9],
            "fpps_short {who}: {:?}",
            r.failures
        );
        assert_eq!(r.rules[&8], auditor::Status::Pass);
        let r = hub.audit(Path::Upstream, m, 0).await;
        assert_eq!(
            r.failed_rules(),
            vec![5, 9],
            "fpps_short {who}: {:?}",
            r.failures
        );
    }

    // late_terms: a higher pool fee applied an hour after it was published.
    let d0 = next_day();
    let hub = start(
        Setup {
            cheats: CheatFlags {
                late_terms: true,
                ..Default::default()
            },
            at_ms: Some(d0 * DAY_MS + 3_600_000),
            ..Setup::new(vec![Spec::Sv1(
                sv1_cfg(sv1_sim::SimConfig::btc_agent()),
                "auto",
            )])
        },
        |_| {},
    )
    .await;
    let up = hub.miner(
        &hub.split_port,
        b"sv1-late-terms",
        "path=upstream",
        Split::Fixed(10_000),
        1,
    );
    hub.wait(120, "upstream receipts", |h| {
        h.receipts(&up.id, 0, u64::MAX / 2).1 >= 20
    })
    .await;
    let v2 = {
        let mut e = hub.engine.lock().unwrap();
        e.cfg.upstream.as_mut().unwrap().pool_fee_bps = 400;
        assert_eq!(e.sync_terms().unwrap(), Some(2));
        e.terms_chain()[1].clone()
    };
    assert_eq!(v2.terms.pools[0].protocol.as_deref(), Some("sv1"));
    hub.clock.advance_ms(3_700_000);
    hub.wait(60, "receipts under version 2", |h| {
        h.receipts(&up.id, v2.effective_ms(), u64::MAX / 2).1 >= 20
    })
    .await;
    hub.close_days(d0).await;
    hub.pool_pays(&[&up]).await;
    let r = hub.audit(Path::Upstream, &up, 0).await;
    assert_eq!(r.failed_rules(), vec![8], "late_terms: {:?}", r.failures);
    for rule in [5u8, 9] {
        assert_eq!(
            r.rules[&rule],
            auditor::Status::Pass,
            "late_terms rule {rule}"
        );
    }
    assert!(r
        .failures
        .iter()
        .any(|f| f.detail.contains("3600 s after it was published")));

    // skew_split: every split worker 3 points more to the federation.
    let d0 = next_day();
    let hub = start(
        Setup {
            node: true,
            cheats: CheatFlags {
                skew_split: true,
                ..Default::default()
            },
            at_ms: Some(d0 * DAY_MS - 150_000),
            bits: bits_for(1.0 / 256.0),
            ..Setup::new(vec![Spec::Sv1(
                sv1_cfg(sv1_sim::SimConfig::btc_agent()),
                "auto",
            )])
        },
        |_| {},
    )
    .await;
    let half = hub.miner(
        &hub.split_port,
        b"sv1-skew-split",
        "split=50",
        Split::Fixed(5_000),
        2,
    );
    let auto = hub.miner(
        &hub.split_port,
        b"sv1-skew-auto",
        "split=auto",
        Split::Auto,
        2,
    );
    hub.wait(300, "the second day's value", |h| {
        let e = h.engine.lock().unwrap();
        e.store()
            .split_auto_latest()
            .unwrap()
            .is_some_and(|r| r.auto.day == d0)
    })
    .await;
    let since = hub.clock.now_ms();
    hub.wait(
        600,
        "receipts on the second day with skewed ratios outside Rule 10's 2% band",
        |h| {
            let check = |m: &Miner, max_pct: f64| {
                let (_, n_since) = h.work(m, since, u64::MAX / 2);
                let (w_day, _) = h.work(m, d0 * DAY_MS, (d0 + 1) * DAY_MS);
                let tot = w_day[0] + w_day[1];
                let pct = if tot > 0 {
                    w_day[1] as f64 * 100.0 / tot as f64
                } else {
                    100.0
                };
                n_since >= DAY_RECEIPTS && pct < max_pct
            };
            check(&half, 47.1) && check(&auto, 57.1)
        },
    )
    .await;
    hub.stop.store(true, Ordering::SeqCst);
    let next = Clock::starting_at(hub.clock.now_ms() + DAY_MS);
    for (who, m) in [("split=50", &half), ("split=auto", &auto)] {
        let r = hub
            .audit_with(Path::Federation, m, FAR, next.clone(), |_| {})
            .await;
        assert_eq!(
            r.failed_rules(),
            vec![10],
            "skew_split {who}: {:?}",
            r.failures
        );
        for rule in [1u8, 2, 3, 4, 6] {
            assert_eq!(
                r.rules[&rule],
                auditor::Status::Pass,
                "skew_split {who}: rule {rule}"
            );
        }
        let r = hub.audit(Path::Upstream, m, FAR).await;
        assert!(
            r.ok(),
            "skew_split {who} upstream audit: failures={:?} rules={:?} notes={:?}",
            r.failures,
            r.rules,
            r.notes
        );
    }
}

/// Amendment 51: pre-warmed make-before-break forward failover across SV1 and
/// SV2 pools when the active pool wedges on an old tip or refuses declarations
/// while TCP stays up:
/// 1. Wedged SV1 primary trips the watchdog in-session (TCP stays up), then
///    catches up before `failover_secs` -> pre-warmed standby cancels cleanly.
/// 2. Wedged SV1 primary + refusing SV1 `b1` -> cascades cleanly onto SV2 `b2`.
/// 3. Refusing SV2 `b2` -> direct cross-protocol make-before-break handover
///    (`SV2 -> SV1`) back to primary, passing upstream Audit Rules 1-4 & 8.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sv1_make_before_break_forward_failover_and_cascade() {
    use sv1_sim::SimConfig;
    let hub = start(
        Setup::new(vec![
            Spec::Sv1(sv1_cfg(SimConfig::btc_agent()), "auto"),
            Spec::Sv1(sv1_cfg(SimConfig::standard_sv1(8, false)), "off"),
            Spec::Sv2,
        ]),
        |c| {
            let u = c.upstream.as_mut().unwrap();
            u.declare_timeout_secs = 2;
            u.custom_job_timeout_secs = 2;
            u.failover_secs = 4;
            u.failback_secs = 0;
            u.retry_secs = 1;
            u.outage_solo_secs = 30;
        },
    )
    .await;
    let primary = pool_name(&hub, 0);
    let m = hub.miner(
        &hub.up_port,
        b"sv1-mbb-fwd-miner",
        "x",
        Split::Fixed(10_000),
        1,
    );
    hub.wait(60, "shares accepted on SV1 primary", |h| {
        h.active() == 0 && h.jobs() == "sv1" && h.accepted_rows(&primary) >= 3
    })
    .await;

    // 1. Wedge SV1 primary: watchdog opens in-session trouble while TCP stays
    //    up; primary catches up before `failover_secs` -> stays on primary.
    hub.pools[0].sv1().set_follow(false);
    hub.wait(30, "SV1 watchdog opens in-session trouble", |h| {
        let e = h.engine.lock().unwrap();
        e.sv2.outage.is_some() && e.sv2.sv1.is_some() && e.sv2.trouble_ms.is_some()
    })
    .await;
    hub.pools[0].sv1().set_follow(true);
    hub.pools[0].sv1().catch_up(&hub.chain);
    hub.wait(15, "SV1 primary recovers before failover_secs", |h| {
        let e = h.engine.lock().unwrap();
        e.sv2.outage.is_none() && e.upstream_active_pool().0 == 0 && !e.sv2.standby_in_flight
    })
    .await;
    assert_eq!(hub.engine.lock().unwrap().metrics.upstream_failovers, 0);

    // 2. Wedge SV1 primary AND refuse auth on SV1 `b1` -> cascades `0 -> 1 -> 2`
    //    onto SV2 `b2` in one outage.
    hub.pools[0].sv1().set_follow(false);
    hub.pools[1].sv1().pool.set_allow_authorize(false);
    hub.wait(60, "cascade failover onto SV2 b2", |h| {
        h.active() == 2 && h.jobs() == "sv2" && h.pools[2].sv2().log().accepted_shares() >= 3
    })
    .await;
    {
        let e = hub.engine.lock().unwrap();
        assert_eq!(e.metrics.upstream_failovers, 2);
        let o = e.store().outages(0, u64::MAX).unwrap();
        assert_eq!(
            o.len(),
            2,
            "one recovered outage + one cascade outage: {o:?}"
        );
        assert!(o.iter().all(|row| row.end_ms.is_some()));
    }

    // 3. Restore SV1 primary and make SV2 `b2` refuse declarations while TCP
    //    stays up -> direct cross-protocol make-before-break handover `SV2 -> SV1`.
    hub.pools[0].sv1().set_follow(true);
    hub.pools[0].sv1().catch_up(&hub.chain);
    let primary_before = hub.accepted_rows(&primary);
    let sessions_before = hub.engine.lock().unwrap().metrics.upstream_sessions;
    hub.pools[2]
        .sv2()
        .update_faults(|f| f.refuse_declare = Some(harness::sv2_sim::Refuse::every("invalid-job")));
    hub.wait(
        30,
        "cross-protocol SV2 -> SV1 handover back to primary",
        |h| h.active() == 0 && h.jobs() == "sv1" && h.accepted_rows(&primary) > primary_before,
    )
    .await;
    {
        let e = hub.engine.lock().unwrap();
        assert_eq!(e.metrics.upstream_failovers, 3);
        assert_eq!(e.metrics.upstream_sessions, sessions_before + 1);
        assert!(e.sv2.outage.is_none());
    }
    let metrics = hub.get_text("/metrics").await;
    assert!(
        metrics.contains("hb_upstream_failovers_total 3"),
        "{metrics}"
    );
    hub.wait(30, "upstream receipts", |h| {
        h.receipts(&m.id, 0, u64::MAX / 2).1 >= 30
    })
    .await;
    hub.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let r = hub.audit(Path::Upstream, &m, 0).await;
    assert!(
        r.ok(),
        "upstream audit: failures={:?} rules={:?} notes={:?}",
        r.failures,
        r.rules,
        r.notes
    );
    for rule in [1u8, 2, 3, 4, 8] {
        assert_eq!(r.rules[&rule], auditor::Status::Pass, "rule {rule}");
    }
}
