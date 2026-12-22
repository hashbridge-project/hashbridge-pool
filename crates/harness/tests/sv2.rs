//! TDR 06 steps 3 and 4: the upstream path mines custom jobs for an SV2 pool
//! (`[upstream]`, `hub_api::sv2_upstream`), against the mock pool and JDS of
//! `harness::sv2_sim` (SRI's own pool-side channel code).
//!
//! `the_upstream_path_mines_custom_jobs_for_an_sv2_pool`: a hub with a split
//! port and an upstream port, its federation path on a HashBridge node (the
//! pool simulator), CPU miners with `split=50` and `path=upstream` on the
//! split port and `x` on the upstream port, templates carrying transactions
//! the JDS does not know, and blocks found by the rest of the network. The
//! hub declares a job set per tip and refresh, the pool takes them as custom
//! jobs and they are issued then, with the pool's difficulty as their
//! ceiling; shares meeting the pool target go to the pool and come back
//! accepted in batches, each recorded in `pool_shares`; every share is
//! credited to the upstream ledger; blocks go to the hub's node first, then
//! to the JDS. Then, on the same hub: shares the pool rejects are recorded
//! with its code; a new pool target binds only the job sets set after it;
//! new extranonce prefixes (same length, longer, and one that arrives
//! between a declaration and its custom job) make the hub declare again.
//! None of it is an outage. Federation audits (rules 1 to 7) pass for the
//! split worker, upstream audits (rules 1 to 4) for every upstream worker,
//! and the split holds. Last, a share on a custom job whose tip the path has
//! left (the hub declared a job set on a new block) is refused as stale
//! (Stratum error 21) with no receipt, and one on the new tip's job is not.
//!
//! `an_outage_falls_back_to_solo_then_to_the_federation`: refused
//! declarations open an outage: upstream jobs become solo jobs at once,
//! after `outage_solo_secs` every session (`split=50` and `path=upstream` on
//! the split port, and the upstream port's, TDR 06b §4.6) mines the
//! federation only, and the first custom job the pool takes again ends it
//! and routes them all back. A refused custom job, a `stale-chain-tip` that
//! repeats after its retry on the new tip, and a dropped connection (with
//! the reconnect) are outages too; each is recorded and served.
//!
//! Backup pools (TDR 06b), against two or three mock pools:
//! `a_dead_primary_fails_over_to_each_backup`,
//! `the_hub_fails_back_to_its_primary`, `every_pool_down_routes_every_port`.

use fed_sidecar::federation::ChainView;
use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use harness::sv2_sim::{self, PrefixChange, Refuse, Sim, SimConfig};
use hub_api::config::{HubConfig, SplitSetting, StratumCfg};
use hub_api::engine::{DuplicateBy, Job, SubmitError, SubmitParams};
use hub_api::state::{PoolShareRow, PoolVerdict};
use hub_api::{api, fedwatch, node_link, stratum, sv2_upstream, Engine, SharedEngine};
use hubledger::canon::Envelope;
use hubledger::keys::address_miner_id;
use hubledger::target::{from_compact, meets, share_weight, to_compact, U256};
use hubledger::types::Path;
use hubledger::util::now_ms;
use hubledger::Key32;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOKEN: &str = "test-token";
/// Session difficulty on both ports.
const DIFF: f64 = 1.0 / 65536.0;
/// The pool's channel difficulty: one share in eight goes to the pool.
const POOL_DIFF: f64 = 1.0 / 8192.0;
// Collect enough hub-shares for the federation audit on the short split trace.
const HUB_SHARE_DIFF: f64 = 1.0 / 16384.0;
const USER: &str = "hub1";

/// True once a matured federated window payout has paid a hub-share whose
/// snapshot holds `miner`'s leaf (what Rules 4 and 6 check).
fn federated_block_paid_miner(e: &mut Engine, miner: &Key32) -> bool {
    let blocks: Vec<Key32> = e
        .state
        .window_payouts
        .iter()
        .map(|w| w.block_hash)
        .collect();
    let mut seqs: Vec<u32> = blocks
        .iter()
        .flat_map(|b| e.store().payout_shares(b).unwrap())
        .map(|p| p.snapshot_seq)
        .collect();
    seqs.sort_unstable();
    seqs.dedup();
    seqs.iter()
        .any(|&q| e.proof_body(Path::Federation, q, miner).is_ok())
}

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
    /// The primary pool, `sims[0]`.
    sim: Arc<Sim>,
    /// The primary, then the backups (`b1`, `b2`, ...).
    sims: Vec<Arc<Sim>>,
    api_url: String,
    split_port: String,
    up_port: String,
    hub_npub: Key32,
    /// With a node: its API, and what it saw.
    node: Option<(String, Arc<Mutex<PoolStats>>)>,
    stop: Arc<AtomicBool>,
}

/// A hub mining its upstream path for the mock pool, its federation path on
/// the pool simulator (`node`) or standalone.
async fn start(scfg: SimConfig, bits: u32, node: bool) -> Hub {
    start_with(vec![scfg], bits, node, |_| {}).await
}

/// A hub mining for a mock pool per `scfgs`, the first the primary and the
/// others its backups `b1`, `b2`, ...; `tweak` adjusts its config last.
async fn start_with(
    scfgs: Vec<SimConfig>,
    bits: u32,
    node: bool,
    tweak: impl FnOnce(&mut HubConfig),
) -> Hub {
    let chain = Arc::new(SimChain::new(bits, 2));
    let mut sims = Vec::new();
    for scfg in scfgs {
        sims.push(sv2_sim::start(&chain, scfg).await.unwrap());
    }
    let sim = sims[0].clone();
    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let split_port = sl.local_addr().unwrap().to_string();
    let up_port = ul.local_addr().unwrap().to_string();
    cfg.stratum = vec![
        port(split_port.clone(), "split"),
        port(up_port.clone(), "upstream"),
    ];
    // Without the node's read API a split port's default cannot be auto
    // (TDR 06 §5.4); these workers name their split.
    cfg.split.default = SplitSetting::Percent(0);
    cfg.wallet.coinbase_maturity = 2;
    let mut up = sv2_sim::upstream_cfg(&sim, USER);
    for (i, s) in sims.iter().enumerate().skip(1) {
        up.backup
            .push(sv2_sim::backup_cfg(s, &format!("b{i}"), USER));
    }
    cfg.upstream = Some(up);
    let mut node_info = None;
    if node {
        let stats = Arc::new(Mutex::new(PoolStats::default()));
        let sharechain = pool_sim::Sharechain::new(p2wpkh_for(b"sv2 test node"), 3);
        let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pool_addr = pl.local_addr().unwrap().to_string();
        tokio::spawn(pool_sim::serve_ipc(
            pl,
            chain.clone(),
            sharechain.clone(),
            HUB_SHARE_DIFF,
            stats.clone(),
            TOKEN.into(),
        ));
        let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_api = nl.local_addr().unwrap().to_string();
        tokio::spawn(pool_sim::serve_api(nl, sharechain));
        cfg.sidecar.node_url = Some(pool_addr);
        cfg.sidecar.node_token = Some(TOKEN.into());
        node_info = Some((node_api, stats));
    }
    tweak(&mut cfg);
    cfg.validate().unwrap();
    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
    let hub_script = cfg.payout_script().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::new(cfg.clone(), key, chain.clone(), None, None).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    if let Some((node_api, _)) = &node_info {
        tokio::spawn(node_link::run(
            engine.clone(),
            tx.clone(),
            node_link::NodeLinkCfg {
                url: cfg.sidecar.node_url.clone().unwrap(),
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
    }
    tokio::spawn(stratum::run_driver(engine.clone(), tx, 100));
    tokio::spawn(stratum::run_upstream_driver(
        engine.clone(),
        up_tx.clone(),
        100,
    ));
    tokio::spawn(sv2_upstream::run(engine.clone(), up_tx));
    for (l, s) in [(sl, &cfg.stratum[0]), (ul, &cfg.stratum[1])] {
        let feeds = stratum::Feeds::for_listener(s, &rx, &up_rx);
        tokio::spawn(stratum::serve(engine.clone(), l, s.clone(), feeds));
    }
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", al.local_addr().unwrap());
    tokio::spawn(api::serve(engine.clone(), al));
    Hub {
        engine,
        chain,
        sim,
        sims,
        api_url,
        split_port,
        up_port,
        hub_npub,
        node: node_info,
        stop: Arc::new(AtomicBool::new(false)),
    }
}

/// A miner that mines as its payout address.
struct Miner {
    id: Key32,
    script: Vec<u8>,
    stats: Arc<hb_miner::client::MinerStats>,
}

impl Hub {
    fn miner(&self, port: &str, seed: &[u8], password: &str, threads: usize) -> Miner {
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
            stats,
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

    /// Wait until `f` holds, polling every 100 ms.
    async fn wait(&self, secs: u64, what: &str, mut f: impl FnMut(&Hub) -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        while !f(self) {
            assert!(
                std::time::Instant::now() < deadline,
                "{what}: not within {secs} s; alerts {:?}; sim log {:?}",
                self.engine.lock().unwrap().alerts,
                {
                    let l = self.sim.log();
                    (l.declarations.len(), l.custom_jobs.len(), l.shares.len())
                }
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The newest upstream job: its id and whether it is a custom job.
    fn newest_upstream(&self) -> Option<(u64, bool)> {
        let e = self.engine.lock().unwrap();
        e.current_job_on(Path::Upstream)
            .map(|j| (j.job_id, j.sv2.is_some()))
    }

    /// `(federation, upstream)` receipts of `miner` issued after `after_ms`.
    fn receipts_after(&self, miner: &Key32, after_ms: u64) -> (i64, i64) {
        let e = self.engine.lock().unwrap();
        let n = |path: &str| -> i64 {
            e.store()
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM receipts WHERE npub = ?1 AND path = ?2 AND unix_ms > ?3",
                    (&miner.0[..], path, after_ms as i64),
                    |r| r.get(0),
                )
                .unwrap()
        };
        (n("federation"), n("upstream"))
    }

    /// An API answer, verified.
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

    /// Run the auditor for `m` on `path` (with the node's share chain on the
    /// federation path).
    async fn audit(&self, path: Path, m: &Miner) -> auditor::Report {
        self.audit_with(path, m, |_| {}).await
    }

    /// [`Self::audit`] with the config `tweak` leaves.
    async fn audit_with(
        &self,
        path: Path,
        m: &Miner,
        tweak: impl FnOnce(&mut auditor::AuditConfig) + Send + 'static,
    ) -> auditor::Report {
        let (chain, api_url, hub_npub) = (self.chain.clone(), self.api_url.clone(), self.hub_npub);
        let node = self.node.as_ref().map(|n| n.0.clone());
        let (id, script, accepted) = (
            m.id,
            m.script.clone(),
            m.stats.accepted.load(Ordering::Relaxed),
        );
        tokio::task::spawn_blocking(move || {
            let mut src = auditor::NodeSources::new(api_url, chain, Some(script.clone()), 0);
            if let (Path::Federation, Some(node)) = (path, node) {
                src = src.with_p2pool(
                    hub_api::p2pool_api::NodeApi::new(&node, None, None, "regtest"),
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
                grace_blocks: 0,
                credit_tolerance_ppm: 0,
                chain: "regtest".into(),
                path,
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
            };
            tweak(&mut cfg);
            auditor::audit(&cfg, &src).unwrap()
        })
        .await
        .unwrap()
    }
}

fn verdicts(rows: &[PoolShareRow]) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for r in rows {
        *m.entry(r.verdict.as_str()).or_default() += 1;
    }
    m
}

/// A share on `job` that meets the session difficulty but not the Bitcoin
/// target: `(extranonce2, nonce)`.
fn grind(job: &Job, en1: &[u8], target: U256) -> (Vec<u8>, u32) {
    let en2 = vec![0x5a; 4];
    let cb = hubledger::btc::assemble_coinbase(&job.coinb1, en1, &en2, &job.coinb2);
    let root = hubledger::btc::merkle_root_from_branch(&hubledger::btc::txid(&cb), &job.branch);
    for nonce in 0u32.. {
        let h = hubledger::btc::Header {
            version: job.template.version,
            prev_hash: job.template.prev_hash,
            merkle_root: root,
            time: job.template.curtime,
            bits: job.template.bits,
            nonce,
        }
        .hash();
        if meets(&h, target) && !meets(&h, from_compact(job.template.bits)) {
            return (en2, nonce);
        }
    }
    unreachable!()
}

/// Submit a ground share on `job` as `miner`.
fn probe(hub: &Hub, job: &Job, miner: Key32, en1: [u8; 4]) -> Result<Key32, SubmitError> {
    let target = hubledger::target::target_from_difficulty(DIFF);
    let (en2, nonce) = grind(job, &en1, target);
    let p = SubmitParams {
        extranonce1: en1.to_vec(),
        extranonce2: en2,
        job_id: job.job_id,
        ntime: job.template.curtime,
        nonce,
        version: job.template.version,
        target,
    };
    let mut e = hub.engine.lock().unwrap();
    e.submit(miner, "probe", &p).map(|a| a.share_hash)
}

fn accepted_rows(h: &Hub) -> usize {
    h.rows()
        .iter()
        .filter(|r| r.verdict == PoolVerdict::Accepted)
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_upstream_path_mines_custom_jobs_for_an_sv2_pool() {
    let scfg = SimConfig {
        channel_target: Some(sv2_sim::target_for(POOL_DIFF)),
        share_batch_size: 5,
        ..Default::default()
    };
    // One share in 128 is a block.
    let hub = start(scfg, bits_for(1.0 / 512.0), true).await;
    let pool_bits = to_compact(U256::from_little_endian(&sv2_sim::target_for(POOL_DIFF)));
    // Templates carry transactions the pool's JDS has not seen.
    for i in 0..3 {
        hub.chain.add_tx(sv2_sim::segwit_tx(i)).unwrap();
    }
    // The rest of the network finds a block every 3 s, and a new
    // transaction reaches the hub's node as often: declarations keep
    // needing `ProvideMissingTransactions`.
    let added = Arc::new(std::sync::atomic::AtomicU32::new(3));
    {
        let (chain, stop, added) = (hub.chain.clone(), hub.stop.clone(), added.clone());
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_secs(3)).await;
                chain.advance(1);
                let i = added.fetch_add(1, Ordering::SeqCst);
                chain.add_tx(sv2_sim::segwit_tx(i)).unwrap();
            }
        });
    }
    let half = hub.miner(&hub.split_port.clone(), b"sv2-split-miner", "split=50", 2);
    let up = hub.miner(
        &hub.split_port.clone(),
        b"sv2-upstream-miner",
        "path=upstream",
        1,
    );
    let solo = hub.miner(&hub.up_port.clone(), b"sv2-upstream-port-miner", "x", 1);
    let pool_script = SimConfig::default().pool_script;

    // Custom jobs declared (one after a round of missing transactions) and
    // taken, pool shares accepted in batches, the upstream ledger credited,
    // a block found on a custom job, both paths at work.
    hub.wait(300, "custom jobs, pool shares and a block", |h| {
        let log = h.sim.log();
        let blocks_on_custom_jobs = h
            .rows()
            .iter()
            .filter(|r| r.block && h.chain.block_height(&r.share_hash).is_some())
            .count();
        let mut e = h.engine.lock().unwrap();
        log.accepted_shares() >= 40
            && log.acks.len() >= 4
            && log
                .declarations
                .iter()
                .any(|d| d.missing_tx_rounds > 0 && d.result.is_ok())
            && e.metrics.upstream_jobs_active >= 5
            && e.metrics.path_receipts[Path::Upstream.byte() as usize] >= 100
            && blocks_on_custom_jobs >= 1
            && half.stats.accepted.load(Ordering::Relaxed) >= 300
            && e.hub_share_rows()
                .iter()
                .filter(|r| r.accepted == Some(true))
                .count()
                >= 5
            && pool_sim::enough_work_for_rule7(&e, HUB_SHARE_DIFF)
            // A matured federated window payout has paid a hub-share whose
            // snapshot holds `half`'s leaf, so the federation audit has a
            // real block and snapshot for `half` (rules 4 and 6).
            && federated_block_paid_miner(&mut e, &half.id)
    })
    .await;
    {
        let e = hub.engine.lock().unwrap();
        assert!(e.sv2.outage.is_none(), "{:?}", e.sv2.outage);
        // The newest upstream job is a custom job at the pool's difficulty.
        let j = e.current_job_on(Path::Upstream).unwrap();
        let s = j.sv2.as_ref().expect("a custom job");
        assert_eq!(s.pool_bits, pool_bits);
        assert_eq!(s.fixed, vec![0u8; 8]);
        // Its coinbase ends coinb1 with the pool's prefix and the hub's bytes.
        let ch = e.sv2.channel.as_ref().unwrap();
        assert!(j
            .coinb1
            .ends_with(&[&ch.extranonce_prefix[..], &[0u8; 8]].concat()));
        assert!(e.state.upstream.ledger.stored(&up.id) > 0);
        assert!(e.state.upstream.ledger.stored(&solo.id) > 0);
    }

    // Shares the pool rejects: recorded with its code, and alerted.
    hub.sim
        .update_faults(|f| f.reject_shares = Some((3, "invalid-share".into())));
    hub.wait(60, "rejected pool shares", |h| {
        h.rows()
            .iter()
            .filter(|r| r.verdict == PoolVerdict::Rejected)
            .count()
            >= 4
    })
    .await;
    hub.sim.update_faults(|f| f.reject_shares = None);

    // A new pool target binds the job sets the pool sets after it; shares on
    // earlier jobs still go out at theirs.
    let harder = sv2_sim::target_for(POOL_DIFF * 2.0);
    let harder_bits = to_compact(U256::from_little_endian(&harder));
    let (before_target, _) = hub.newest_upstream().unwrap();
    hub.sim.set_target(harder);
    hub.wait(60, "pool shares at the new target", |h| {
        h.rows()
            .iter()
            .filter(|r| r.target == harder_bits && r.verdict == PoolVerdict::Accepted)
            .count()
            >= 2
    })
    .await;
    {
        let e = hub.engine.lock().unwrap();
        let j = e.current_job_on(Path::Upstream).unwrap();
        assert_eq!(j.sv2.as_ref().unwrap().pool_bits, harder_bits);
        assert!(
            e.sv2.channel.as_ref().unwrap().target == harder,
            "the channel's target"
        );
    }
    for r in hub.rows() {
        assert!(r.target == pool_bits || r.target == harder_bits, "{r:?}");
        if r.job_id <= before_target {
            assert_eq!(r.target, pool_bits, "a job set before the change: {r:?}");
        }
    }

    // A new extranonce prefix that arrives between a declaration and its
    // custom job fails that job set, and the hub declares again.
    let redeclares = hub.engine.lock().unwrap().metrics.upstream_redeclares;
    let nth = hub.sim.log().custom_jobs.len() as u32 + 2;
    hub.sim.update_faults(|f| {
        f.prefix_change_before_custom_job = Some((nth, PrefixChange::SameLength))
    });
    hub.wait(
        30,
        "a job set failed by a prefix change, declared again",
        |h| {
            h.sim.log().custom_jobs.len() as u32 > nth
                && h.engine.lock().unwrap().metrics.upstream_redeclares > redeclares
        },
    )
    .await;
    hub.sim
        .update_faults(|f| f.prefix_change_before_custom_job = None);
    let (after_change, _) = hub.newest_upstream().unwrap();
    hub.wait(30, "pool shares accepted after the failed job set", |h| {
        h.rows()
            .iter()
            .any(|r| r.job_id >= after_change && r.verdict == PoolVerdict::Accepted)
    })
    .await;

    // A new extranonce prefix: the hub declares again on it; then a longer
    // one (21 bytes of full extranonce).
    for (change, len) in [(PrefixChange::SameLength, 4), (PrefixChange::Longer, 5)] {
        let old = hub
            .engine
            .lock()
            .unwrap()
            .sv2
            .channel
            .clone()
            .unwrap()
            .extranonce_prefix;
        hub.sim.change_extranonce_prefix(change);
        let mut prefix = old.clone();
        hub.wait(30, "a custom job on the new prefix", |h| {
            let e = h.engine.lock().unwrap();
            let ch = e.sv2.channel.as_ref().unwrap();
            if ch.extranonce_prefix == old {
                return false;
            }
            prefix = ch.extranonce_prefix.clone();
            e.current_job_on(Path::Upstream).is_some_and(|j| {
                j.coinb1
                    .ends_with(&[&ch.extranonce_prefix[..], &[0u8; 8]].concat())
            })
        })
        .await;
        assert_eq!(prefix.len(), len);
        let (first_new, _) = hub.newest_upstream().unwrap();
        hub.wait(30, "pool shares accepted on the new prefix", |h| {
            h.rows()
                .iter()
                .any(|r| r.job_id >= first_new && r.verdict == PoolVerdict::Accepted)
        })
        .await;
    }
    // Quiet: stop mining and let the last verdicts in.
    hub.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let log = hub.sim.log();
    let rows = hub.rows();
    let (metrics, accepted, rejected) = {
        let e = hub.engine.lock().unwrap();

        // Nothing above was an outage.
        assert!(e.sv2.outage.is_none());
        assert!(e.store().outages(0, u64::MAX).unwrap().is_empty());
        assert_eq!(e.metrics.upstream_outages, 0);
        assert_eq!(e.metrics.upstream_sessions, 1);
        // No token was presented twice; declarations failed only on a tip race,
        // and were retried.
        assert!(log.reused_tokens().is_empty());
        for d in &log.declarations {
            if let Err(code) = &d.result {
                assert_eq!(code, "stale-chain-tip", "{d:?}");
            }
        }
        assert!(e.metrics.upstream_missing_tx_rounds > 0);
        // Every share the pool saw is a row with its sequence number, and the
        // row has the pool's verdict: rejections with the pool's code, the
        // batches' acceptances, and the last partial batch submitted.
        let by_seq: HashMap<u32, &PoolShareRow> =
            rows.iter().filter_map(|r| r.seq.map(|s| (s, r))).collect();
        assert_eq!(by_seq.len(), log.shares.len(), "{:?}", verdicts(&rows));
        let last_ack = log.acks.last().unwrap().0;
        for s in &log.shares {
            let r = by_seq[&s.seq];
            match &s.result {
                Ok(_) if s.seq <= last_ack => {
                    assert_eq!(r.verdict, PoolVerdict::Accepted, "{r:?}");
                    assert!(r.ack_seq.is_some_and(|a| a >= s.seq));
                }
                Ok(_) => assert_eq!(r.verdict, PoolVerdict::Submitted, "{r:?}"),
                Err(code) => {
                    assert_eq!(r.verdict, PoolVerdict::Rejected);
                    assert_eq!(r.code.as_deref(), Some(code.as_str()));
                }
            }
            assert_eq!(r.pool_job_id, s.job_id);
        }
        let accepted: Vec<&PoolShareRow> = rows
            .iter()
            .filter(|r| r.verdict == PoolVerdict::Accepted)
            .collect();
        assert_eq!(
            accepted.len() as u32,
            log.acks.iter().map(|a| a.1).sum::<u32>(),
            "batches"
        );
        let rejected = rows
            .iter()
            .filter(|r| r.verdict == PoolVerdict::Rejected)
            .count();
        assert_eq!(
            e.metrics.upstream_rejections.get("invalid-share").copied(),
            Some(rejected as u64),
            "{:?} {:?} {:?}",
            e.metrics.upstream_rejections,
            e.metrics.upstream_pool_shares,
            rows.iter()
                .filter(|r| r.verdict == PoolVerdict::Rejected)
                .collect::<Vec<_>>()
        );
        assert!(rejected >= 4);
        // Each row's share meets its target; no share the pool took was below it.
        for r in &rows {
            assert!(meets(&r.share_hash.0, from_compact(r.target)), "{r:?}");
            assert_ne!(r.code.as_deref(), Some("difficulty-too-low"));
        }
        // Every upstream share on a custom job that met the job's pool target
        // has a row.
        let job_target: HashMap<u64, u32> = rows.iter().map(|r| (r.job_id, r.target)).collect();
        let in_rows: HashSet<Key32> = rows.iter().map(|r| r.share_hash).collect();
        let shares: Vec<(Vec<u8>, i64)> = {
            let mut q = e
                .store()
                .conn()
                .prepare("SELECT share_hash, job_id FROM shares WHERE path = 'upstream'")
                .unwrap();
            let it = q
                .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))
                .unwrap();
            it.map(Result::unwrap).collect()
        };
        let mut checked = 0;
        for (hash, job) in shares {
            let Some(t) = job_target.get(&(job as u64)) else {
                continue;
            };
            let hash: [u8; 32] = hash.try_into().unwrap();
            if meets(&hash, from_compact(*t)) {
                assert!(in_rows.contains(&Key32(hash)));
                checked += 1;
            }
        }
        assert_eq!(checked, rows.len());

        // Blocks on custom jobs: the hub's node took them (coinbase paying the
        // pool the whole value, committing the root of the job's upstream
        // snapshot, which the hub keeps), and the JDS got PushSolution.
        let blocks = hub.chain.blocks();
        let mut found = 0;
        for r in rows.iter().filter(|r| r.block) {
            let Some(b) = blocks.iter().find(|b| b.hash == r.share_hash) else {
                continue; // a stale block: the tip moved first
            };
            found += 1;
            assert!(!b.external);
            let paid: u64 = b
                .coinbase_outputs
                .iter()
                .filter(|o| o.script == pool_script)
                .map(|o| o.value)
                .sum();
            assert_eq!(paid, harness::chain::SUBSIDY);
            let root = b
                .coinbase_outputs
                .iter()
                .find_map(|o| hubledger::btc::parse_commitment(&o.script))
                .expect("a custom job commits its root");
            let seq: u32 = e
                .store()
                .conn()
                .query_row(
                    "SELECT n.snapshot_seq FROM shares s JOIN snapshots n
                 ON n.template_id = s.template_id AND n.path = 'upstream'
                 WHERE s.share_hash = ?1",
                    [&r.share_hash.0[..]],
                    |x| x.get(0),
                )
                .unwrap();
            let led = e.ledger_body(Path::Upstream, seq).unwrap();
            assert_eq!(led["hub_ledger_root"], hex::encode(root));
            assert_eq!(led["referenced_by"], json!(r.share_hash));
            assert!(!e.window_paid(&r.share_hash));
        }
        assert!(found >= 1);
        let blocks_rows = rows.iter().filter(|r| r.block).count() as u64;
        assert_eq!(
            e.metrics.upstream_solutions_pushed + e.metrics.upstream_solutions_not_pushed,
            blocks_rows
        );
        assert!(!log.solutions.is_empty());
        for s in &log.solutions {
            assert!(s.valid_pow && s.prev_hash_matches, "{s:?}");
            assert!(rows.iter().any(|r| r.share_hash.0 == s.block_hash));
        }
        // Transactions from the mempool went into the blocks the hub found.
        assert!(hub.chain.mempool_len() < added.load(Ordering::SeqCst) as usize);
        // No custom-job block was kept as the hub's own.
        assert!(e
            .state
            .standalone_blocks
            .iter()
            .all(|b| !rows.iter().any(|r| r.share_hash == b.block_hash)));

        // The split: the split=50 worker's receipted work, within 5 pp (step
        // 2's test carries the precision).
        let work = |miner: &Key32| -> [u128; 2] {
            let mut q = e
                .store()
                .conn()
                .prepare("SELECT path, local_target FROM receipts WHERE npub = ?1")
                .unwrap();
            let mut w = [0u128; 2];
            for row in q
                .query_map([&miner.0[..]], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
                })
                .unwrap()
            {
                let (p, t) = row.unwrap();
                w[Path::parse(&p).unwrap().byte() as usize] += share_weight(t) as u128;
            }
            w
        };
        let w = work(&half.id);
        let pct = w[1] as f64 * 100.0 / (w[0] + w[1]) as f64;
        eprintln!(
            "split=50: {pct:.2}% upstream; pool shares {:?}",
            verdicts(&rows)
        );
        assert!((pct - 50.0).abs() <= 5.0, "split=50 at {pct}%");
        assert_eq!(work(&up.id)[0], 0);
        assert_eq!(work(&solo.id)[0], 0);
        (e.metrics_text(), accepted, rejected)
    };
    for m in [
        "hb_upstream_link_up 1",
        "hb_upstream_outage 0",
        "hb_upstream_pool_shares_total{verdict=\"accepted\"}",
        "hb_upstream_rejections_total{code=\"invalid-share\"}",
        "hb_upstream_declares_total{result=\"active\"}",
        "hb_upstream_pool_difficulty",
    ] {
        assert!(metrics.contains(m), "{m}");
    }

    // Over HTTP: `/hub` shows the pool the upstream path mines for, the
    // statements count the pool's verdicts, and there was no outage.
    let hubv = hub.get("/hub").await;
    let u = &hubv.body["upstream"];
    let sim_cfg = sv2_sim::upstream_cfg(&hub.sim, USER);
    assert_eq!(u["pool"], sim_cfg.pool.as_str());
    assert_eq!(u["jds"], sim_cfg.jds.as_str());
    assert_eq!(u["authority_pubkey"], sim_cfg.authority_pubkey.as_str());
    assert_eq!(u["user_identity"], USER);
    assert_eq!(
        (&u["mode"], &u["link"], &u["jobs"], &u["outage"]),
        (
            &json!("full_template"),
            &json!("up"),
            &json!("sv2"),
            &Value::Null
        )
    );
    assert_eq!(u["listen"], hub.up_port.as_str());
    assert_eq!(hubv.body["upstream_pool"], sim_cfg.pool.as_str());
    let d = u["channel"]["difficulty"].as_f64().unwrap();
    assert!((d / (POOL_DIFF * 2.0) - 1.0).abs() < 1e-6, "{d}");
    let outages = hub.get("/upstream/outages").await;
    assert_eq!(outages.body["outages"], json!([]));
    let st = hub.get("/upstream/statements").await;
    let days = st.body["days"].as_array().unwrap();
    let today = days.last().unwrap();
    assert_eq!(
        today["day"],
        sv2_upstream::day_label(now_ms() / 86_400_000).as_str()
    );
    let n = |v: &str| -> u64 {
        days.iter()
            .map(|d| d["pool_shares"][v].as_u64().unwrap())
            .sum()
    };
    assert_eq!(n("accepted"), accepted.len() as u64);
    assert_eq!(n("rejected"), rejected as u64);
    let want_work: u128 = accepted
        .iter()
        .map(|r| share_weight(r.target) as u128)
        .sum();
    let got_work: u128 = days
        .iter()
        .map(|d| {
            d["accepted_work"]
                .as_str()
                .unwrap()
                .parse::<u128>()
                .unwrap()
        })
        .sum();
    assert_eq!(got_work, want_work);
    assert_eq!(
        today["rejected_by_code"]["invalid-share"].as_u64(),
        Some(rejected as u64),
        "{today}"
    );
    let health: Value = serde_json::from_str(&hub.get_text("/health").await).unwrap();
    assert_eq!(health["upstream"]["link"], "up");

    // The auditors: rules 1 to 7 on the federation path for the split
    // worker, rules 1 to 4 on the upstream path for every upstream worker.
    let r = hub.audit(Path::Federation, &half).await;
    assert!(
        r.ok(),
        "split=50 federation audit: failures={:?} rules={:?} notes={:?}",
        r.failures,
        r.rules,
        r.notes
    );
    for rule in 1..=7u8 {
        assert_eq!(r.rules[&rule], auditor::Status::Pass, "rule {rule}");
    }
    for (who, m) in [
        ("split=50", &half),
        ("path=upstream", &up),
        ("upstream port", &solo),
    ] {
        let r = hub.audit(Path::Upstream, m).await;
        assert!(
            r.ok(),
            "{who} upstream audit: failures={:?} rules={:?} notes={:?}",
            r.failures,
            r.rules,
            r.notes
        );
        for rule in 1..=4u8 {
            assert_eq!(r.rules[&rule], auditor::Status::Pass, "{who}: rule {rule}");
        }
        assert!(r.snapshots_checked > 0);
    }
    for (who, m) in [
        ("split=50", &half),
        ("path=upstream", &up),
        ("upstream port", &solo),
    ] {
        assert_eq!(m.stats.rejected.load(Ordering::Relaxed), 0, "{who}");
    }
    assert!(hub.node.as_ref().unwrap().1.lock().unwrap().accepted.len() >= 3);

    // A new block: once the hub declares a job set on it, a share on the
    // old tip's custom job is stale (error 21), with no receipt and no
    // credit; one on the new tip's custom job is credited.
    let old = {
        let e = hub.engine.lock().unwrap();
        e.current_job_on(Path::Upstream).cloned().unwrap()
    };
    assert!(old.sv2.is_some());
    let stale_before = hub.engine.lock().unwrap().metrics.upstream_stale_shares;
    hub.chain.advance(1);
    // R1: Wait for a custom job on whatever the chain's live tip is (a miner's own block
    // can advance the chain past the tip we read immediately after `advance(1)`).
    hub.wait(30, "a custom job on the new tip", |h| {
        let cur_tip = h.chain.blocks().last().unwrap().hash.0;
        let e = h.engine.lock().unwrap();
        cur_tip != old.template.prev_hash
            && e.sv2.declared_tip == Some(cur_tip)
            && e.current_job_on(Path::Upstream)
                .is_some_and(|j| j.sv2.is_some() && j.template.prev_hash == cur_tip)
    })
    .await;
    assert!(
        hub.engine.lock().unwrap().job(old.job_id).is_some(),
        "the old job is still kept"
    );
    let prober = address_miner_id(&p2wpkh_for(b"sv2-stale-probe"));
    let e = probe(&hub, &old, prober, [0xee, 0, 0, 1]).unwrap_err();
    assert_eq!(e, SubmitError::Stale);
    assert_eq!(e.stratum().0, 21);
    {
        let e = hub.engine.lock().unwrap();
        assert_eq!(e.metrics.upstream_stale_shares, stale_before + 1);
        assert_eq!(e.state.upstream.ledger.stored(&prober), 0, "no credit");
        let receipts: i64 = e
            .store()
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM receipts WHERE npub = ?1",
                [&prober.0[..]],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(receipts, 0, "no receipt");
    }
    // R1: Retry grabbing the current job if a miner's block moved the tip between
    // reading `fresh` and submitting the probe share.
    let mut share = None;
    for attempt in 0..8u8 {
        let fresh = {
            let e = hub.engine.lock().unwrap();
            e.current_job_on(Path::Upstream).cloned().unwrap()
        };
        match probe(&hub, &fresh, prober, [0xee, 0, 0, 2 + attempt]) {
            Ok(s) => {
                share = Some(s);
                break;
            }
            Err(SubmitError::Stale) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(other) => panic!("unexpected error on fresh job probe: {other:?}"),
        }
    }
    let share = share.expect("fresh job probe accepted within 8 attempts");
    {
        let e = hub.engine.lock().unwrap();
        assert!(e.state.upstream.ledger.stored(&prober) > 0);
        assert!(e
            .store()
            .receipts_after(Path::Upstream, &prober, 0, 10)
            .unwrap()
            .iter()
            .any(|r| r.receipt.share_hash == share));
    }
    assert!(hub
        .get_text("/metrics")
        .await
        .contains("hb_upstream_stale_shares_total"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_outage_falls_back_to_solo_then_to_the_federation() {
    let scfg = SimConfig {
        channel_target: Some(sv2_sim::target_for(POOL_DIFF)),
        share_batch_size: 3,
        ..Default::default()
    };
    // No blocks: the tip moves only when the test moves it. The federation
    // path is standalone.
    let hub = start(scfg, bits_for(1.0), false).await;
    let half = hub.miner(
        &hub.split_port.clone(),
        b"outage-split-miner",
        "split=50",
        2,
    );
    let up = hub.miner(
        &hub.split_port.clone(),
        b"outage-upstream-miner",
        "path=upstream",
        1,
    );
    let solo = hub.miner(&hub.up_port.clone(), b"outage-upstream-port-miner", "x", 1);
    hub.wait(120, "custom jobs and accepted pool shares", |h| {
        let active = h.engine.lock().unwrap().metrics.upstream_jobs_active;
        active >= 2
            && accepted_rows(h) >= 3
            && h.receipts_after(&half.id, 0).0 > 0
            && h.receipts_after(&half.id, 0).1 > 0
    })
    .await;
    let outage = |h: &Hub| h.engine.lock().unwrap().sv2.outage.clone();

    // Refused declarations: an outage. Upstream jobs are solo jobs at once;
    // split sessions keep their split for `outage_solo_secs` (3 s here).
    hub.sim
        .update_faults(|f| f.refuse_declare = Some(Refuse::every("invalid-job")));
    hub.wait(10, "an outage", |h| outage(h).is_some()).await;
    let o = outage(&hub).unwrap();
    assert_eq!(o.reason, "declaration failed: invalid-job");
    assert!(o.routed_ms.is_none());
    hub.wait(5, "a solo upstream job", |h| {
        h.newest_upstream().is_some_and(|(_, sv2)| !sv2)
    })
    .await;
    let solo_job = hub.newest_upstream().unwrap().0;
    hub.wait(10, "receipts on the solo jobs", |h| {
        let e = h.engine.lock().unwrap();
        e.store()
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM shares WHERE path = 'upstream' AND job_id >= ?1",
                [solo_job as i64],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
            >= 5
    })
    .await;
    assert!(
        hub.rows().iter().all(|r| r.job_id < solo_job),
        "no pool share for a solo job"
    );
    // Past the solo window: every session mines the federation only, both
    // `split=50` and `path=upstream` and the upstream port's (TDR 06b §4.6).
    hub.wait(10, "federation routing", |h| {
        h.engine.lock().unwrap().upstream_routes_federation()
    })
    .await;
    let routed = outage(&hub).unwrap().routed_ms.unwrap();
    assert!(routed >= o.start_ms + 3_000);
    let settled = routed + 1_500;
    hub.wait(
        15,
        "all three sessions mining federation after outage routing",
        |h| {
            [&half, &up, &solo]
                .iter()
                .all(|m| h.receipts_after(&m.id, settled).0 > 0)
        },
    )
    .await;
    for (who, m) in [
        ("split=50", &half),
        ("path=upstream", &up),
        ("the upstream port", &solo),
    ] {
        let (fed, upstream) = hub.receipts_after(&m.id, settled);
        assert_eq!(
            upstream, 0,
            "{who} mined upstream while routed to the federation"
        );
        assert!(fed > 0, "{who} did not mine the federation");
    }
    {
        let hubv = hub.get("/hub").await;
        let u = &hubv.body["upstream"];
        assert_eq!((&u["jobs"], &u["link"]), (&json!("solo"), &json!("up")));
        assert_eq!(u["outage"]["routing"], "federation");
        assert_eq!(u["outage"]["reason"], "declaration failed: invalid-job");
        let metrics = hub.get_text("/metrics").await;
        assert!(metrics.contains("hb_upstream_outage 2"));
    }
    // The pool takes custom jobs again: the outage ends with the first one,
    // and the split sessions go back to their split.
    hub.sim.update_faults(|f| f.refuse_declare = None);
    hub.wait(10, "the outage's end", |h| outage(h).is_none())
        .await;
    let back = now_ms();
    assert!(hub.newest_upstream().unwrap().1, "a custom job");
    hub.wait(20, "sessions back upstream", |h| {
        h.receipts_after(&half.id, back + 1_000).1 > 0
            && h.receipts_after(&up.id, back + 1_000).1 > 0
            && h.receipts_after(&solo.id, back + 1_000).1 > 0
    })
    .await;
    for (who, m) in [("path=upstream", &up), ("the upstream port", &solo)] {
        assert_eq!(
            hub.receipts_after(&m.id, back + 1_000).0,
            0,
            "{who} is upstream again"
        );
    }
    {
        let rows = hub
            .engine
            .lock()
            .unwrap()
            .store()
            .outages(0, u64::MAX)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].start_ms, rows[0].routed_ms),
            (o.start_ms, Some(routed))
        );
        assert!(rows[0].end_ms.is_some_and(|e| e >= routed));
    }

    // A refused custom job: an outage too, short of the routing.
    hub.sim
        .update_faults(|f| f.refuse_custom_job = Some(Refuse::every("invalid-mining-job-token")));
    hub.wait(10, "an outage", |h| outage(h).is_some()).await;
    assert_eq!(
        outage(&hub).unwrap().reason,
        "custom job failed: invalid-mining-job-token"
    );
    hub.sim.update_faults(|f| f.refuse_custom_job = None);
    hub.wait(10, "the outage's end", |h| outage(h).is_none())
        .await;

    // `stale-chain-tip`: retried on the hub's new tip, and its repeat with
    // no newer tip is an outage.
    hub.sim.update_faults(|f| {
        f.slow_declare = Some(Duration::from_millis(1_000));
        f.refuse_declare = Some(Refuse::every("stale-chain-tip"));
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (declared, redeclares) = {
        let e = hub.engine.lock().unwrap();
        (e.metrics.upstream_declared, e.metrics.upstream_redeclares)
    };
    hub.wait(10, "a declaration in flight", |h| {
        let e = h.engine.lock().unwrap();
        e.metrics.upstream_declared > declared
            && e.sv2
                .declaring
                .as_ref()
                .is_some_and(|d| d.sv2_job.is_some())
    })
    .await;
    hub.chain.advance(1);
    hub.wait(10, "an outage", |h| outage(h).is_some()).await;
    assert_eq!(
        outage(&hub).unwrap().reason,
        "declaration failed: stale-chain-tip"
    );
    assert!(hub.engine.lock().unwrap().metrics.upstream_redeclares > redeclares);
    assert!(
        hub.sim
            .log()
            .declarations
            .iter()
            .filter(|d| d.result == Err("stale-chain-tip".to_string()))
            .count()
            >= 2
    );
    hub.sim.update_faults(|f| {
        f.slow_declare = None;
        f.refuse_declare = None;
    });
    hub.wait(10, "the outage's end", |h| outage(h).is_none())
        .await;

    // The pool drops the connection: an outage until the hub reconnects
    // (1 s of backoff) and the pool takes a custom job on the new channel.
    let (sessions, channel) = {
        let e = hub.engine.lock().unwrap();
        (
            e.metrics.upstream_sessions,
            e.sv2.channel.as_ref().unwrap().channel_id,
        )
    };
    hub.sim.disconnect(sv2_link::Conn::Pool);
    hub.wait(10, "an outage", |h| outage(h).is_some()).await;
    assert!(
        outage(&hub).unwrap().reason.starts_with("link lost:"),
        "{:?}",
        outage(&hub)
    );
    hub.wait(20, "the reconnect and the outage's end", |h| {
        let e = h.engine.lock().unwrap();
        e.sv2.outage.is_none()
            && e.metrics.upstream_sessions > sessions
            && e.sv2
                .channel
                .as_ref()
                .is_some_and(|c| c.channel_id != channel)
    })
    .await;
    let after = hub.newest_upstream().unwrap().0;
    hub.wait(30, "pool shares accepted on the new channel", |h| {
        h.rows()
            .iter()
            .any(|r| r.job_id >= after && r.verdict == PoolVerdict::Accepted)
    })
    .await;

    hub.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    // Four outages, each recorded and closed; the routing reached only by
    // the first.
    let rows = hub
        .engine
        .lock()
        .unwrap()
        .store()
        .outages(0, u64::MAX)
        .unwrap();
    let reasons: Vec<&str> = rows.iter().map(|o| o.reason.as_str()).collect();
    assert_eq!(rows.len(), 4, "{reasons:?}");
    assert_eq!(
        reasons[..3],
        [
            "declaration failed: invalid-job",
            "custom job failed: invalid-mining-job-token",
            "declaration failed: stale-chain-tip",
        ]
    );
    assert!(reasons[3].starts_with("link lost:"));
    assert!(rows.iter().all(|o| o.end_ms.is_some()));
    assert!(rows[1].routed_ms.is_none() && rows[2].routed_ms.is_none());
    let served = hub.get("/upstream/outages").await;
    let list = served.body["outages"].as_array().unwrap();
    assert_eq!(list.len(), 4);
    assert_eq!(list[0]["routed_ms"], json!(routed));
    let st = hub.get("/upstream/statements").await;
    let today = st.body["days"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(today["outages"].as_array().unwrap().len(), 4, "{today}");
    let metrics = hub.get_text("/metrics").await;
    for m in [
        "hb_upstream_outages_total 4",
        "hb_upstream_outage 0",
        "hb_upstream_link_up 1",
    ] {
        assert!(metrics.contains(m), "{m}");
    }
    assert!(hub.sim.log().reused_tokens().is_empty());
    // The upstream audit passes for the worker that mined custom jobs and
    // solo jobs through all of it.
    let r = hub.audit(Path::Upstream, &solo).await;
    assert!(
        r.ok(),
        "upstream port audit: failures={:?} rules={:?} notes={:?}",
        r.failures,
        r.rules,
        r.notes
    );
    for rule in 1..=4u8 {
        assert_eq!(r.rules[&rule], auditor::Status::Pass, "rule {rule}");
    }
}

/// A mock pool's config for the backup-pool tests: one share in eight to the
/// pool, small batches.
fn pool_scfg() -> SimConfig {
    SimConfig {
        channel_target: Some(sv2_sim::target_for(POOL_DIFF)),
        share_batch_size: 3,
        ..Default::default()
    }
}

/// A mock pool that stops: its mining port refuses new connections and
/// drops the ones it has.
fn stop_pool(s: &Sim) {
    s.update_faults(|f| f.refuse_setup = Some((sv2_link::Conn::Pool, "down".into())));
    s.disconnect(sv2_link::Conn::Pool);
}

fn active_pool(h: &Hub) -> usize {
    h.engine.lock().unwrap().upstream_active_pool().0
}

/// TDR 06b §4.4: the primary stops and the hub is on backup 1 within
/// `failover_secs` plus a connect, its pool shares going to it; backup 1
/// stops too and the hub is on backup 2. Each gap is one outage, and the
/// periods show where the hub was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_primary_fails_over_to_each_backup() {
    let hub = start_with(
        vec![pool_scfg(), pool_scfg(), pool_scfg()],
        bits_for(1.0),
        false,
        |c| {
            let u = c.upstream.as_mut().unwrap();
            u.failover_secs = 2;
            u.outage_solo_secs = 30;
        },
    )
    .await;
    let _m = hub.miner(&hub.up_port.clone(), b"failover-miner", "x", 1);
    hub.wait(60, "accepted pool shares on the primary", |h| {
        accepted_rows(h) >= 3
    })
    .await;
    let primary = hub.engine.lock().unwrap().upstream_active_pool().1.name;
    assert!(hub
        .rows()
        .iter()
        .all(|r| r.pool.as_deref() == Some(primary.as_str())));
    let custom = |h: &Hub| h.newest_upstream().is_some_and(|(_, sv2)| sv2);

    stop_pool(&hub.sims[0]);
    hub.wait(15, "the hub on backup 1", |h| {
        active_pool(h) == 1 && custom(h)
    })
    .await;
    hub.wait(30, "pool shares accepted by backup 1", |h| {
        h.rows()
            .iter()
            .any(|r| r.pool.as_deref() == Some("b1") && r.verdict == PoolVerdict::Accepted)
            && h.sims[1].log().accepted_shares() > 0
    })
    .await;

    stop_pool(&hub.sims[1]);
    hub.wait(15, "the hub on backup 2", |h| {
        active_pool(h) == 2 && custom(h)
    })
    .await;
    assert_eq!(hub.engine.lock().unwrap().metrics.upstream_failovers, 2);
    let (outages, periods) = {
        let e = hub.engine.lock().unwrap();
        (
            e.store().outages(0, u64::MAX).unwrap(),
            e.store().pool_periods(0, u64::MAX).unwrap(),
        )
    };
    assert_eq!(outages.len(), 2, "{outages:?}");
    assert!(outages
        .iter()
        .all(|o| o.end_ms.is_some() && o.routed_ms.is_none()));
    assert_eq!(
        periods.iter().map(|p| p.pool.as_str()).collect::<Vec<_>>(),
        [primary.as_str(), "b1", "b2"]
    );
    assert!(periods[0]
        .end_reason
        .as_deref()
        .unwrap()
        .starts_with("outage: "));
    assert!(periods[1]
        .end_reason
        .as_deref()
        .unwrap()
        .starts_with("outage: "));
    assert_eq!(periods[2].end_ms, None);
    let metrics = hub.get_text("/metrics").await;
    assert!(metrics.contains("hb_upstream_active_pool{pool=\"b2\",index=\"2\"} 1"));
    assert!(metrics.contains("hb_upstream_failovers_total 2"));
    // Signed, and as the store has it.
    let pools = hub.get("/upstream/pools?from=0").await;
    assert_eq!(pools.body["active"], "b2");
    assert_eq!(pools.body["pools"].as_array().unwrap().len(), 3);
    assert_eq!(pools.body["pools"][1]["label"], "custom");
    assert_eq!(pools.body["periods"].as_array().unwrap().len(), 3);
    let hubv = hub.get("/hub").await;
    assert_eq!(hubv.body["upstream"]["active_pool"], "b2");
}

/// TDR 06b §4.5: on a backup, the hub runs full job-declaring probes against
/// its primary (rejecting a primary whose handshake succeeds but whose JDS or
/// pool refuses declarations/custom jobs); once probes pass for
/// `failback_secs` it fails back at the next tip via make-before-break with
/// zero outage gap, and a standby failure before activation keeps the backup
/// uninterrupted while doubling the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hub_fails_back_to_its_primary() {
    let hub = start_with(vec![pool_scfg(), pool_scfg()], bits_for(1.0), false, |c| {
        let u = c.upstream.as_mut().unwrap();
        u.failover_secs = 2;
        u.failback_secs = 3;
        u.outage_solo_secs = 30;
    })
    .await;
    hub.engine.lock().unwrap().sv2.probe.interval_ms = 1_000;
    let _m = hub.miner(&hub.up_port.clone(), b"failback-miner", "x", 1);
    let custom = |h: &Hub| h.newest_upstream().is_some_and(|(_, sv2)| sv2);
    hub.wait(60, "custom jobs on the primary", |h| {
        active_pool(h) == 0 && custom(h)
    })
    .await;
    let primary = hub.engine.lock().unwrap().upstream_active_pool().1.name;
    stop_pool(&hub.sims[0]);
    hub.wait(15, "the hub on backup 1", |h| {
        active_pool(h) == 1 && custom(h)
    })
    .await;
    // Still down: no failback.
    tokio::time::sleep(Duration::from_secs(5)).await;
    hub.chain.advance(1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(active_pool(&hub), 1);

    // TCP/Noise succeeds, JDS refuses DeclareMiningJob -> probe rejects primary.
    hub.sims[0].update_faults(|f| {
        f.refuse_setup = None;
        f.refuse_declare = Some(Refuse::every("stale-chain-tip"));
    });
    tokio::time::sleep(Duration::from_secs(5)).await;
    hub.chain.advance(1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    {
        let e = hub.engine.lock().unwrap();
        assert_eq!(e.upstream_active_pool().0, 1);
        assert!(
            e.sv2.probe.ok_since.is_none(),
            "probe must fail on DeclareMiningJob"
        );
        assert!(e.sv2.outage.is_none());
    }

    // DeclareMiningJob succeeds, pool refuses SetCustomMiningJob -> probe rejects primary.
    hub.sims[0].update_faults(|f| {
        f.refuse_declare = None;
        f.refuse_custom_job = Some(Refuse::every("invalid-mining-job-token"));
    });
    tokio::time::sleep(Duration::from_secs(5)).await;
    hub.chain.advance(1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    {
        let e = hub.engine.lock().unwrap();
        assert_eq!(e.upstream_active_pool().0, 1);
        assert!(
            e.sv2.probe.ok_since.is_none(),
            "probe must fail on SetCustomMiningJob"
        );
        assert!(e.sv2.outage.is_none());
    }

    // Primary healthy: probes pass for 3 s, then standby attempt fails on
    // SetCustomMiningJob -> backup stays uninterrupted and wait doubles to 6 s.
    hub.sims[0].update_faults(|f| f.refuse_custom_job = None);
    hub.wait(10, "primary probes passing", |h| {
        h.engine.lock().unwrap().sv2.probe.ok_since.is_some()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(active_pool(&hub), 1, "waits for a tip");
    // Wait for a probe to just complete (so the probe loop is sleeping for its next
    // interval and cannot race to clear `probe.ok_since`), then refuse custom jobs on
    // primary and advance the tip so standby failback deterministically fails and doubles
    // the failback wait from 3 s to 6 s.
    let cj_before = hub.sims[0].log().custom_jobs.len();
    hub.wait(5, "primary probe just completed", |h| {
        h.sims[0].log().custom_jobs.len() > cj_before
    })
    .await;
    hub.sims[0]
        .update_faults(|f| f.refuse_custom_job = Some(Refuse::every("invalid-mining-job-token")));
    hub.chain.advance(1);
    hub.wait(10, "standby failback fails and doubles wait", |h| {
        h.engine.lock().unwrap().upstream_failback_wait_ms() == 6_000
    })
    .await;
    {
        let e = hub.engine.lock().unwrap();
        assert_eq!(e.upstream_active_pool().0, 1, "stayed on backup 1");
        assert!(e.sv2.outage.is_none(), "no outage opened on failed standby");
        assert!(e.sv2.channel.is_some());
    }

    // Clear fault: wait until the probe loop has both satisfied the doubled 6 s wait
    // AND armed `ready_tip` (so the very next `chain.advance(1)` triggers failback instead
    // of merely arming `ready_tip`), then advance the tip for make-before-break cutover.
    hub.sims[0].update_faults(|f| f.refuse_custom_job = None);
    hub.wait(
        20,
        "primary probes armed ready_tip after doubled wait",
        |h| h.engine.lock().unwrap().sv2.probe.ready_tip.is_some(),
    )
    .await;
    assert_eq!(active_pool(&hub), 1, "waits for a tip after doubled wait");
    hub.chain.advance(1);
    hub.wait(20, "the hub back on the primary", |h| {
        active_pool(h) == 0 && custom(h)
    })
    .await;
    let primary_shares_before = hub.sims[0].log().accepted_shares();
    hub.wait(30, "pool shares accepted by primary after failback", |h| {
        h.sims[0].log().accepted_shares() > primary_shares_before
    })
    .await;
    let (outages, periods) = {
        let e = hub.engine.lock().unwrap();
        (
            e.store().outages(0, u64::MAX).unwrap(),
            e.store().pool_periods(0, u64::MAX).unwrap(),
        )
    };
    assert_eq!(
        outages.len(),
        1,
        "only the initial failover outage; zero outage on failback: {outages:?}"
    );
    assert!(outages
        .iter()
        .all(|o| !o.reason.starts_with("failing back to ")));
    assert_eq!(
        periods.iter().map(|p| p.pool.as_str()).collect::<Vec<_>>(),
        [primary.as_str(), "b1", primary.as_str()]
    );
    assert_eq!(
        periods[1].end_reason.as_deref(),
        Some(format!("failing back to {primary}").as_str())
    );
    assert_eq!(periods[1].end_ms, Some(periods[2].start_ms));
    let metrics = hub.get_text("/metrics").await;
    assert!(
        metrics.contains("hb_upstream_failbacks_total 1"),
        "{metrics}"
    );
    assert!(metrics.contains("hb_upstream_failovers_total 1"));
}

/// Failover to a backup and make-before-break failback to the primary pass
/// FPPS settlement and Audit Rules 1-10 (including Rules 8, 9, and 10).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn make_before_break_failback_passes_fpps_and_audit_rules() {
    use hub_api::split::Split;
    let d0 = now_ms() / 86_400_000 + 1;
    let clock = hubledger::util::Clock::starting_at(d0 * 86_400_000 + 3_600_000);
    let chain = Arc::new(SimChain::with_clock(
        bits_for(1.0 / 256.0),
        2,
        clock.clone(),
    ));
    chain.advance(12);
    let mut sims = Vec::new();
    for _ in 0..2 {
        sims.push(sv2_sim::start(&chain, pool_scfg()).await.unwrap());
    }
    let sharechain = pool_sim::Sharechain::new(p2wpkh_for(b"mbb-fpps-node"), 3);
    let node_stats = Arc::new(Mutex::new(PoolStats::default()));
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_ipc(
        pl,
        chain.clone(),
        sharechain.clone(),
        1.0 / 2048.0,
        node_stats,
        TOKEN.into(),
    ));
    let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_api = nl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_api(nl, sharechain));

    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let split_port = sl.local_addr().unwrap().to_string();
    cfg.stratum = vec![port(split_port.clone(), "split")];
    cfg.split.default = SplitSetting::Percent(0);
    cfg.wallet.coinbase_maturity = 2;
    cfg.sidecar.node_url = Some(pool_addr);
    cfg.sidecar.node_token = Some(TOKEN.into());
    let mut up = sv2_sim::upstream_cfg(&sims[0], USER);
    up.pool_fee_bps = 200;
    up.settle_days = 0;
    up.failover_secs = 2;
    up.failback_secs = 2;
    up.outage_solo_secs = 30;
    up.backup.push(sv2_sim::backup_cfg(&sims[1], "b1", USER));
    cfg.upstream = Some(up);
    cfg.validate().unwrap();
    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
    let hub_script = cfg.payout_script().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
    ));
    engine.lock().unwrap().sv2.probe.interval_ms = 500;
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(node_link::run(
        engine.clone(),
        tx.clone(),
        node_link::NodeLinkCfg {
            url: cfg.sidecar.node_url.clone().unwrap(),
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

    let hub = Hub {
        engine,
        chain: chain.clone(),
        sim: sims[0].clone(),
        sims,
        api_url,
        split_port: split_port.clone(),
        up_port: split_port.clone(),
        hub_npub,
        node: Some((node_api, Arc::new(Mutex::new(PoolStats::default())))),
        stop: Arc::new(AtomicBool::new(false)),
    };
    let m = hub.miner(&split_port, b"mbb-split-50-miner", "split=50", 2);
    let custom = |h: &Hub| h.newest_upstream().is_some_and(|(_, sv2)| sv2);

    // 1. Mine on primary.
    hub.wait(60, "shares accepted on primary", |h| {
        active_pool(h) == 0 && custom(h) && h.sims[0].log().accepted_shares() >= 5
    })
    .await;

    // 2. Failover to backup 1 and mine there.
    stop_pool(&hub.sims[0]);
    hub.wait(60, "failover to backup 1", |h| {
        active_pool(h) == 1 && custom(h) && h.sims[1].log().accepted_shares() >= 5
    })
    .await;
    let backup_job = {
        let e = hub.engine.lock().unwrap();
        e.current_job_on(Path::Upstream)
            .expect("backup custom job")
            .clone()
    };
    assert_eq!(backup_job.sv2.as_ref().unwrap().pool, "b1");

    // 3. Restore primary -> make-before-break failback -> mine on primary.
    hub.sims[0].update_faults(|f| f.refuse_setup = None);
    hub.wait(30, "probes pass for failback_secs", |h| {
        let e = h.engine.lock().unwrap();
        e.sv2
            .probe
            .ok_since
            .is_some_and(|ok| e.now() >= ok + e.upstream_failback_wait_ms())
    })
    .await;
    // Snapshot the latest backup custom job right before cutover so it is still inside
    // Engine's recent-job window when probed for `SubmitError::Stale` right after cutover.
    let backup_job = {
        let e = hub.engine.lock().unwrap();
        e.current_job_on(Path::Upstream).cloned().unwrap()
    };
    chain.advance_with_fees(1, 25_000);
    tokio::time::sleep(Duration::from_millis(600)).await;
    chain.advance_with_fees(1, 25_000);
    hub.wait(60, "make-before-break back on primary", |h| {
        active_pool(h) == 0 && custom(h)
    })
    .await;
    let probe_miner = hubledger::SigningKey::from_seed("mbb-stale-backup-probe").pubkey();
    let err = probe(&hub, &backup_job, probe_miner, [0u8; 4]).unwrap_err();
    assert!(
        matches!(err, SubmitError::Stale),
        "backup job must be rejected as Stale after make-before-break cutover: {err:?}"
    );
    assert_eq!(hub.receipts_after(&probe_miner, 0), (0, 0));
    let before_back = hub.sims[0].log().accepted_shares();
    hub.wait(
        300,
        "more shares on primary, >= 600 receipts, a federated window payout paying this miner, and >= 1 upstream block",
        |h| {
            let mut e = h.engine.lock().unwrap();
            let fed_ok = federated_block_paid_miner(&mut e, &m.id);
            let up_ok = e.metrics.path_blocks[1] >= 1;
            drop(e);
            h.sims[0].log().accepted_shares() > before_back
                && h.receipts_after(&m.id, 0).0 + h.receipts_after(&m.id, 0).1 >= 600
                && fed_ok
                && up_ok
        },
    )
    .await;

    // Verify zero failback outage row.
    {
        let e = hub.engine.lock().unwrap();
        let outages = e.store().outages(0, u64::MAX).unwrap();
        assert_eq!(outages.len(), 1);
        assert!(!outages[0].reason.starts_with("failing back to "));
        assert_eq!(e.metrics.upstream_failbacks, 1);
    }

    // 4. Advance UTC day, settle FPPS, pay hub, and audit Rules 1-10.
    hub.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    clock.advance_ms(86_400_000);
    chain.advance_with_fees(12, 25_000);
    hub.wait(60, "day settled", |h| {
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
    chain.pay_external(&hub_script, owed);
    chain.advance(1);
    hub.wait(60, "hub receives pool payment and pays miner", |h| {
        let e = h.engine.lock().unwrap();
        let paid: u64 = e
            .store()
            .upstream_payments(0, u64::MAX / 2)
            .unwrap()
            .iter()
            .map(|p| p.sats)
            .sum();
        paid == owed && e.state.balance(&m.id) == 0
    })
    .await;

    let audit_clock = clock.clone();
    let r_fed = hub
        .audit_with(Path::Federation, &m, move |c| {
            c.split = Some(Split::Fixed(5_000));
            c.clock = audit_clock;
        })
        .await;
    assert!(
        r_fed.failures.is_empty(),
        "federation audit failed: failures={:?} rules={:?} notes={:?}",
        r_fed.failures,
        r_fed.rules,
        r_fed.notes
    );
    for rule in [1u8, 2, 3, 4, 5, 6, 10] {
        assert_eq!(
            r_fed.rules[&rule],
            auditor::Status::Pass,
            "rule {rule} (rules={:?} notes={:?})",
            r_fed.rules,
            r_fed.notes
        );
    }
    assert_ne!(
        r_fed.rules[&7],
        auditor::Status::Fail,
        "rule 7 (rules={:?} notes={:?})",
        r_fed.rules,
        r_fed.notes
    );

    let audit_clock = clock.clone();
    let r_up = hub
        .audit_with(Path::Upstream, &m, move |c| {
            c.clock = audit_clock;
        })
        .await;
    assert!(
        r_up.ok(),
        "upstream audit failed: failures={:?} rules={:?} notes={:?}",
        r_up.failures,
        r_up.rules,
        r_up.notes
    );
    for rule in [1u8, 2, 3, 4, 5, 8, 9] {
        assert_eq!(r_up.rules[&rule], auditor::Status::Pass, "rule {rule}");
    }
}

/// Amendment 51: pre-warmed make-before-break forward failover when the active
/// SV2 pool stops taking custom jobs while TCP stays up:
/// 1. Transient declaration refusal that recovers before `failover_secs` aborts
///    the pre-warmed standby and stays on the primary (`upstream_failovers == 0`).
/// 2. Persistent declaration refusal on primary while `b1` ALSO refuses
///    declarations cascades cleanly `primary -> b1 -> b2` in one outage, cutting
///    over make-before-break onto `b2`.
/// 3. Direct make-before-break forward failover (`b2 -> primary` wrap-around)
///    hands over seamlessly, stales the old `b2` job, increments
///    `hb_upstream_failovers_total`, and passes FPPS settlement and Audit Rules 1-10.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn make_before_break_forward_failover_cascades_and_passes_audit_rules() {
    use hub_api::split::Split;
    let d0 = now_ms() / 86_400_000 + 1;
    let clock = hubledger::util::Clock::starting_at(d0 * 86_400_000 + 3_600_000);
    let chain = Arc::new(SimChain::with_clock(
        bits_for(1.0 / 512.0),
        2,
        clock.clone(),
    ));
    chain.advance(12);
    let mut sims = Vec::new();
    for _ in 0..3 {
        sims.push(sv2_sim::start(&chain, pool_scfg()).await.unwrap());
    }
    let sharechain = pool_sim::Sharechain::new(p2wpkh_for(b"mbb-fwd-node"), 3);
    let node_stats = Arc::new(Mutex::new(PoolStats::default()));
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_ipc(
        pl,
        chain.clone(),
        sharechain.clone(),
        1.0 / 2048.0,
        node_stats,
        TOKEN.into(),
    ));
    let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_api = nl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_api(nl, sharechain));

    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let split_port = sl.local_addr().unwrap().to_string();
    cfg.stratum = vec![port(split_port.clone(), "split")];
    cfg.split.default = SplitSetting::Percent(0);
    cfg.wallet.coinbase_maturity = 2;
    cfg.sidecar.node_url = Some(pool_addr);
    cfg.sidecar.node_token = Some(TOKEN.into());
    let mut up = sv2_sim::upstream_cfg(&sims[0], USER);
    up.pool_fee_bps = 200;
    up.settle_days = 0;
    up.failover_secs = 3;
    up.failback_secs = 0;
    up.retry_secs = 1;
    up.outage_solo_secs = 30;
    up.backup.push(sv2_sim::backup_cfg(&sims[1], "b1", USER));
    up.backup.push(sv2_sim::backup_cfg(&sims[2], "b2", USER));
    cfg.upstream = Some(up);
    cfg.validate().unwrap();
    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
    let hub_script = cfg.payout_script().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(node_link::run(
        engine.clone(),
        tx.clone(),
        node_link::NodeLinkCfg {
            url: cfg.sidecar.node_url.clone().unwrap(),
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

    let hub = Hub {
        engine,
        chain: chain.clone(),
        sim: sims[0].clone(),
        sims,
        api_url,
        split_port: split_port.clone(),
        up_port: split_port.clone(),
        hub_npub,
        node: Some((node_api, Arc::new(Mutex::new(PoolStats::default())))),
        stop: Arc::new(AtomicBool::new(false)),
    };
    let m = hub.miner(&split_port, b"mbb-fwd-split-miner", "split=50", 2);
    let custom = |h: &Hub| h.newest_upstream().is_some_and(|(_, sv2)| sv2);

    // 1. Mine on primary.
    hub.wait(60, "shares accepted on primary", |h| {
        active_pool(h) == 0 && custom(h) && h.sims[0].log().accepted_shares() >= 5
    })
    .await;

    // 2. Transient refusal on primary that recovers before `failover_secs` (4 s):
    //    standby to `b1` pre-warms at 2 s, then primary recovers -> standby
    //    aborts cleanly and hub stays on primary with zero failovers.
    hub.sims[0].update_faults(|f| f.refuse_declare = Some(Refuse::every("invalid-job")));
    chain.advance_with_fees(1, 25_000);
    hub.wait(10, "primary enters in-session trouble", |h| {
        let e = h.engine.lock().unwrap();
        e.sv2.outage.is_some() && e.sv2.channel.is_some()
    })
    .await;
    // Wait until standby to b1 starts pre-warming (halfway through 4 s window),
    // still before failover_secs, then heal primary.
    hub.wait(10, "standby to b1 pre-warms", |h| {
        h.engine.lock().unwrap().sv2.standby_in_flight
    })
    .await;
    hub.sims[0].update_faults(|f| f.refuse_declare = None);
    hub.wait(10, "primary recovers before failover_secs", |h| {
        let e = h.engine.lock().unwrap();
        e.sv2.outage.is_none() && !e.sv2.standby_in_flight && e.upstream_active_pool().0 == 0
    })
    .await;
    assert_eq!(hub.engine.lock().unwrap().metrics.upstream_failovers, 0);

    // 3. Persistent trouble on primary while `b1` ALSO refuses declarations
    //    (TCP up on both): cascades `0 -> 1 -> 2` in a single outage, cutting
    //    over make-before-break onto `b2`.
    hub.sims[0].update_faults(|f| f.refuse_declare = Some(Refuse::every("invalid-job")));
    hub.sims[1].update_faults(|f| f.refuse_declare = Some(Refuse::every("invalid-job")));
    chain.advance_with_fees(1, 25_000);
    hub.wait(30, "cascade failover onto b2 with accepted shares", |h| {
        active_pool(h) == 2 && custom(h) && h.sims[2].log().accepted_shares() >= 5
    })
    .await;
    {
        let e = hub.engine.lock().unwrap();
        assert_eq!(e.metrics.upstream_failovers, 2);
        let outages = e.store().outages(0, u64::MAX).unwrap();
        assert_eq!(
            outages.len(),
            2,
            "one transient outage + one cascade outage: {outages:?}"
        );
        assert!(outages.iter().all(|o| o.end_ms.is_some()));
    }
    let b2_job = {
        let e = hub.engine.lock().unwrap();
        e.current_job_on(Path::Upstream)
            .expect("b2 custom job")
            .clone()
    };
    assert_eq!(b2_job.sv2.as_ref().unwrap().pool, "b2");

    // 4. Heal primary and make `b2` refuse declarations -> direct single-hop
    //    make-before-break handover (`2 -> 0`, wrap-around to primary).
    hub.sims[0].update_faults(|f| f.refuse_declare = None);
    let primary_before = hub.sims[0].log().accepted_shares();
    let sessions_before = hub.engine.lock().unwrap().metrics.upstream_sessions;
    hub.sims[2].update_faults(|f| f.refuse_declare = Some(Refuse::every("invalid-job")));
    chain.advance_with_fees(1, 25_000);
    hub.wait(
        20,
        "make-before-break handover from b2 back to primary",
        |h| active_pool(h) == 0 && custom(h),
    )
    .await;
    // Superseded b2 job must be rejected (Stale if still in ring, or JobNotFound
    // if evicted during the trouble window) with zero receipts.
    let probe_miner = hubledger::SigningKey::from_seed("mbb-fwd-stale-probe").pubkey();
    let err = probe(&hub, &b2_job, probe_miner, [0u8; 4]).unwrap_err();
    assert!(
        matches!(err, SubmitError::Stale | SubmitError::JobNotFound),
        "b2 job must be rejected after forward handover: {err:?}"
    );
    assert_eq!(hub.receipts_after(&probe_miner, 0), (0, 0));
    hub.wait(30, "shares accepted on primary after handover", |h| {
        h.sims[0].log().accepted_shares() > primary_before
    })
    .await;
    {
        let e = hub.engine.lock().unwrap();
        assert_eq!(e.metrics.upstream_failovers, 3);
        assert_eq!(
            e.metrics.upstream_sessions,
            sessions_before + 1,
            "single handover session with zero reconnect retry"
        );
        assert!(e.sv2.outage.is_none());
    }
    let metrics = hub.get_text("/metrics").await;
    assert!(
        metrics.contains("hb_upstream_failovers_total 3"),
        "{metrics}"
    );

    // 5. Gather post-handover (non-outage) receipts & blocks, settle FPPS, and
    //    verify Audit Rules 1-10.
    let after_handover = clock.now_ms();
    hub.wait(
        300,
        "enough post-handover receipts, a federated window payout paying this miner, and >= 1 upstream block for audit",
        |h| {
            let mut e = h.engine.lock().unwrap();
            let fed_ok = federated_block_paid_miner(&mut e, &m.id);
            let up_ok = e.metrics.path_blocks[1] >= 1;
            drop(e);
            let (f, u) = h.receipts_after(&m.id, after_handover);
            f + u >= 520 && fed_ok && up_ok
        },
    )
    .await;
    hub.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    clock.advance_ms(86_400_000);
    chain.advance_with_fees(12, 25_000);
    hub.wait(60, "day settled", |h| {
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
    chain.pay_external(&hub_script, owed);
    chain.advance(1);
    hub.wait(60, "hub receives pool payment and pays miner", |h| {
        let e = h.engine.lock().unwrap();
        let paid: u64 = e
            .store()
            .upstream_payments(0, u64::MAX / 2)
            .unwrap()
            .iter()
            .map(|p| p.sats)
            .sum();
        paid == owed && e.state.balance(&m.id) == 0
    })
    .await;

    let audit_clock = clock.clone();
    let r_fed = hub
        .audit_with(Path::Federation, &m, move |c| {
            c.split = Some(Split::Fixed(5_000));
            c.clock = audit_clock;
        })
        .await;
    assert!(
        r_fed.failures.is_empty(),
        "federation audit failed: failures={:?} rules={:?} notes={:?}",
        r_fed.failures,
        r_fed.rules,
        r_fed.notes
    );
    for rule in [1u8, 2, 3, 4, 5, 6, 10] {
        assert_eq!(
            r_fed.rules[&rule],
            auditor::Status::Pass,
            "rule {rule} (rules={:?} notes={:?})",
            r_fed.rules,
            r_fed.notes
        );
    }
    assert_ne!(
        r_fed.rules[&7],
        auditor::Status::Fail,
        "rule 7 (rules={:?} notes={:?})",
        r_fed.rules,
        r_fed.notes
    );

    let audit_clock = clock.clone();
    let r_up = hub
        .audit_with(Path::Upstream, &m, move |c| {
            c.clock = audit_clock;
        })
        .await;
    assert!(
        r_up.ok(),
        "upstream audit failed: failures={:?} rules={:?} notes={:?}",
        r_up.failures,
        r_up.rules,
        r_up.notes
    );
    for rule in [1u8, 2, 3, 4, 5, 8, 9] {
        assert_eq!(r_up.rules[&rule], auditor::Status::Pass, "rule {rule}");
    }
}

/// TDR 06b §4.6: every pool down past `outage_solo_secs`. The hub cycles
/// through its pools in one outage, and a miner on the upstream port mines
/// the federation until a pool takes jobs again, then upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_pool_down_routes_every_port() {
    let hub = start_with(
        vec![pool_scfg(), pool_scfg(), pool_scfg()],
        bits_for(1.0),
        false,
        |c| {
            let u = c.upstream.as_mut().unwrap();
            u.failover_secs = 1;
            u.outage_solo_secs = 6;
        },
    )
    .await;
    let m = hub.miner(&hub.up_port.clone(), b"all-down-miner", "x", 1);
    let custom = |h: &Hub| h.newest_upstream().is_some_and(|(_, sv2)| sv2);
    hub.wait(60, "custom jobs on the primary", |h| {
        custom(h) && h.receipts_after(&m.id, 0).1 > 0
    })
    .await;
    for s in &hub.sims {
        stop_pool(s);
    }
    hub.wait(30, "federation routing", |h| {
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
    hub.wait(20, "the upstream port's miner on the federation", |h| {
        h.receipts_after(&m.id, routed + 1_500).0 > 0
    })
    .await;
    assert_eq!(hub.receipts_after(&m.id, routed + 1_500).1, 0);
    hub.wait(20, "a full cycle through the pools", |h| {
        h.engine.lock().unwrap().metrics.upstream_failovers >= 3
    })
    .await;
    assert_eq!(
        hub.engine
            .lock()
            .unwrap()
            .store()
            .outages(0, u64::MAX)
            .unwrap()
            .len(),
        1,
        "one outage while every pool is down"
    );
    // The primary is back: the outage ends and the miner mines upstream.
    hub.sims[0].update_faults(|f| f.refuse_setup = None);
    hub.wait(30, "the outage's end", |h| {
        h.engine.lock().unwrap().sv2.outage.is_none()
    })
    .await;
    let back = now_ms();
    hub.wait(20, "the upstream port's miner upstream again", |h| {
        h.receipts_after(&m.id, back + 1_000).1 > 0
    })
    .await;
    assert_eq!(hub.receipts_after(&m.id, back + 1_000).0, 0);
}

/// TDR 06b §4.9: a hub that declares an outage while its pool takes jobs,
/// routing its upstream-only miners to the federation (`fake_outage`), is
/// caught by rule 10 once the outage passes the miner's cap; a real outage
/// under the cap passes rule 10 for the same miner (split=100). Rule 10
/// judges a day once it is over, so the auditor's clock reads a day on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fake_outage_is_caught_by_rule_10_and_a_real_outage_passes() {
    use hub_api::split::Split;
    let split_100 = |cap: Option<u64>| {
        move |c: &mut auditor::AuditConfig| {
            c.split = Some(Split::Fixed(10_000));
            c.accepted_shares = None;
            c.max_outage_secs_per_day = cap;
            c.clock = hubledger::util::Clock::starting_at(now_ms() + 86_400_000);
        }
    };
    let rule_10 = |r: &auditor::Report| {
        r.failures
            .iter()
            .filter(|f| f.rule == 10)
            .map(|f| f.detail.clone())
            .collect::<Vec<_>>()
    };

    // The cheat: every port to the federation from the first custom job on.
    let hub = start_with(vec![pool_scfg()], bits_for(1.0), false, |c| {
        c.cheats.fake_outage = true;
    })
    .await;
    let m = hub.miner(&hub.up_port.clone(), b"fake-outage-miner", "x", 2);
    hub.wait(180, "900 federation receipts", |h| {
        h.receipts_after(&m.id, 0).0 >= 900
    })
    .await;
    {
        let e = hub.engine.lock().unwrap();
        let o = e.sv2.outage.clone().expect("an outage");
        assert_eq!(
            (o.reason.as_str(), o.routed_ms),
            ("link lost: fake", Some(o.start_ms))
        );
        assert!(e.metrics.upstream_jobs_active > 0, "the pool takes jobs");
    }
    let r = hub
        .audit_with(Path::Federation, &m, split_100(Some(1)))
        .await;
    let fails = rule_10(&r);
    assert!(
        fails
            .iter()
            .any(|d| d.contains("of outage that day") && d.contains("max_outage_secs_per_day 1")),
        "{:?} {:?}",
        r.failures,
        r.split
    );
    // Under the default 6 h every receipt is in the outage's left-out time.
    let r = hub.audit_with(Path::Federation, &m, split_100(None)).await;
    assert!(rule_10(&r).is_empty(), "{:?}", r.failures);
    hub.stop.store(true, Ordering::SeqCst);

    // An honest hub: a real outage of a few seconds, routed, then the pool back.
    let hub = start_with(vec![pool_scfg()], bits_for(1.0), false, |c| {
        c.upstream.as_mut().unwrap().outage_solo_secs = 3;
    })
    .await;
    let m = hub.miner(&hub.up_port.clone(), b"real-outage-miner", "x", 2);
    let custom = |h: &Hub| h.newest_upstream().is_some_and(|(_, sv2)| sv2);
    hub.wait(60, "custom jobs", custom).await;
    hub.sim
        .update_faults(|f| f.refuse_declare = Some(Refuse::every("invalid-job")));
    hub.wait(20, "federation routing", |h| {
        h.engine.lock().unwrap().upstream_routes_federation()
    })
    .await;
    hub.wait(20, "federation receipts", |h| {
        h.receipts_after(&m.id, 0).0 > 0
    })
    .await;
    hub.sim.update_faults(|f| f.refuse_declare = None);
    hub.wait(20, "the outage's end", |h| {
        h.engine.lock().unwrap().sv2.outage.is_none()
    })
    .await;
    let back = now_ms();
    hub.wait(120, "600 upstream receipts after the outage", |h| {
        h.receipts_after(&m.id, back).1 >= 600
    })
    .await;
    let r = hub.audit_with(Path::Federation, &m, split_100(None)).await;
    assert!(rule_10(&r).is_empty(), "{:?}", r.failures);
    let sp = r.split.as_ref().expect("rule 10 ran");
    assert!(
        sp.days
            .iter()
            .any(|d| d.fails == Some(false) && d.left_out > 0),
        "{sp:?}"
    );
}

/// A share on `job` at `ntime` that meets the session difficulty but not
/// the Bitcoin target.
fn share_at(job: &Job, en1: [u8; 4], ntime: u32) -> SubmitParams {
    let target = hubledger::target::target_from_difficulty(DIFF);
    let en2 = vec![0x5b; 4];
    let cb = hubledger::btc::assemble_coinbase(&job.coinb1, &en1, &en2, &job.coinb2);
    let root = hubledger::btc::merkle_root_from_branch(&hubledger::btc::txid(&cb), &job.branch);
    let nonce = (0u32..)
        .find(|nonce| {
            let h = hubledger::btc::Header {
                version: job.template.version,
                prev_hash: job.template.prev_hash,
                merkle_root: root,
                time: ntime,
                bits: job.template.bits,
                nonce: *nonce,
            }
            .hash();
            meets(&h, target) && !meets(&h, from_compact(job.template.bits))
        })
        .unwrap();
    SubmitParams {
        extranonce1: en1.to_vec(),
        extranonce2: en2,
        job_id: job.job_id,
        ntime,
        nonce,
        version: job.template.version,
        target,
    }
}

/// A custom job takes what the pool takes, and a share replayed onto a
/// later job is a duplicate:
/// - ntime from the job set's `min_ntime` to `min_ntime + 7200`, the pool's
///   range (TDR 06a §4.3), though now + 7200 is later;
/// - without the root output (`commit_root = false`) job sets on an
///   unchanged template have one coinbase, so a share on one job is the same
///   header on the next. Replayed after its job is gone, it is a duplicate,
///   and the hub keeps taking shares (it used to hit the store's UNIQUE key
///   and stop);
/// - a job set that moves `min_ntime` on the same tip stales the earlier
///   custom jobs at the pool: a share on one is refused as stale.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_jobs_take_the_pools_ntime_and_replays_are_duplicates() {
    let scfg = SimConfig {
        channel_target: Some(sv2_sim::target_for(POOL_DIFF)),
        ..Default::default()
    };
    // No blocks: the tip and the template stay.
    let hub = start(scfg, bits_for(1.0), false).await;
    hub.engine
        .lock()
        .unwrap()
        .cfg
        .upstream
        .as_mut()
        .unwrap()
        .commit_root = false;
    let custom = |h: &Hub| {
        let e = h.engine.lock().unwrap();
        e.current_job_on(Path::Upstream)
            .filter(|j| j.sv2.is_some())
            .cloned()
    };
    // Two job sets in a row with one coinbase: the root output is gone.
    let mut last: Option<Job> = None;
    let mut first = None;
    hub.wait(60, "two custom jobs with one coinbase", |h| {
        let Some(j) = custom(h) else { return false };
        if let Some(l) = &last {
            if l.job_id != j.job_id && (&l.coinb1, &l.coinb2) == (&j.coinb1, &j.coinb2) {
                first = Some((l.clone(), j));
                return true;
            }
        }
        last = Some(j);
        false
    })
    .await;
    let (first, second) = first.unwrap();
    let miner = address_miner_id(&p2wpkh_for(b"sv2-replay-probe"));
    let p = share_at(&first, [0xdd, 0, 0, 1], first.template.curtime);
    hub.engine
        .lock()
        .unwrap()
        .submit(miner, "probe", &p)
        .unwrap();
    // On the twin job while both are live, the first job's dedupe set knows it.
    let twin = SubmitParams {
        job_id: second.job_id,
        ..p.clone()
    };
    match hub.engine.lock().unwrap().submit(miner, "probe", &twin) {
        Err(SubmitError::Duplicate(of)) => {
            assert_eq!((of.by, of.job), (DuplicateBy::LiveJob, Some(first.job_id)));
        }
        other => panic!("{other:?}"),
    }
    // Eight more job sets: the first is no longer kept, its dedupe set gone.
    hub.wait(60, "the first job evicted", |h| {
        h.engine.lock().unwrap().job(first.job_id).is_none()
    })
    .await;
    let later = custom(&hub).unwrap();
    assert_eq!(
        (&later.coinb1, &later.coinb2, later.template.prev_hash),
        (&first.coinb1, &first.coinb2, first.template.prev_hash)
    );
    // One header space, so a Stratum session credits a share on either job
    // at one difficulty: the miner cannot pick the id that credits it more.
    assert_eq!(
        Engine::notify_for(&later).space,
        Engine::notify_for(&first).space
    );
    let replay = SubmitParams {
        job_id: later.job_id,
        ..p.clone()
    };
    {
        let mut e = hub.engine.lock().unwrap();
        // Its job gone, the store knows it, and which job it came on.
        match e.submit(miner, "probe", &replay).unwrap_err() {
            SubmitError::Duplicate(of) => {
                assert_eq!((of.by, of.job), (DuplicateBy::Store, Some(first.job_id)));
            }
            other => panic!("{other:?}"),
        }
        assert!(e.storage_error.is_none(), "{:?}", e.storage_error);
    }

    // ntime: the pool's range, not now + 7200.
    let s = later.sv2.clone().unwrap();
    let now_s = (now_ms() / 1000) as u32;
    assert!(s.min_ntime < now_s, "min_ntime is in the past");
    let late = share_at(&later, [0xdd, 0, 0, 2], s.min_ntime + 7201);
    let edge = share_at(&later, [0xdd, 0, 0, 3], s.min_ntime + 7200);
    let early = share_at(&later, [0xdd, 0, 0, 4], s.min_ntime - 1);
    {
        let mut e = hub.engine.lock().unwrap();
        let out_of_range = SubmitError::Invalid("ntime out of range".into());
        assert_eq!(e.submit(miner, "probe", &late).unwrap_err(), out_of_range);
        assert_eq!(e.submit(miner, "probe", &early).unwrap_err(), out_of_range);
        e.submit(miner, "probe", &edge).unwrap();
    }

    // A job set on the same tip with a new min_ntime (the old one past its
    // age) stales the earlier custom jobs.
    let tip = later.template.prev_hash;
    hub.engine.lock().unwrap().sv2.min_ntime = Some((tip, s.min_ntime - 6_600));
    hub.wait(60, "a custom job with a new min_ntime", |h| {
        custom(h).is_some_and(|j| j.sv2.as_ref().unwrap().min_ntime != s.min_ntime)
    })
    .await;
    let stale = share_at(&later, [0xdd, 0, 0, 5], later.template.curtime);
    let newest = custom(&hub).unwrap();
    let fresh = share_at(&newest, [0xdd, 0, 0, 6], newest.template.curtime);
    {
        let mut e = hub.engine.lock().unwrap();
        assert!(e.job(later.job_id).is_some(), "the old job is still kept");
        assert_eq!(
            e.submit(miner, "probe", &stale).unwrap_err(),
            SubmitError::Stale
        );
        e.submit(miner, "probe", &fresh).unwrap();
        assert!(e.storage_error.is_none());
    }
}

/// Q1: Even when `ChainBackend::template()` takes 250 ms, shares credited on the
/// old tip while `template()` is in flight are drained in the same lock hold that
/// advances `declared_tip` and sent BEFORE `declare_job`, so the pool never
/// refuses them as `stale-share` (TDR 06a §5.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q1_slow_template_fetch_never_causes_stale_pool_shares() {
    struct SlowTemplate {
        inner: Arc<SimChain>,
        delay: Duration,
    }
    impl hub_api::chain::ChainBackend for SlowTemplate {
        fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn template(&self) -> anyhow::Result<hub_api::chain::Template> {
            std::thread::sleep(self.delay);
            self.inner.template()
        }
        fn tip(&self) -> anyhow::Result<(u32, hubledger::Hash32)> {
            self.inner.tip()
        }
        fn submit_block(&self, block: &[u8]) -> anyhow::Result<Option<String>> {
            self.inner.submit_block(block)
        }
        fn sign_payments(
            &self,
            from_script: &[u8],
            outputs: &[hubledger::btc::TxOut],
        ) -> anyhow::Result<(hubledger::Hash32, Vec<u8>)> {
            self.inner.sign_payments(from_script, outputs)
        }
        fn coinbase_at(
            &self,
            height: u32,
        ) -> anyhow::Result<Option<(hubledger::Hash32, Vec<hubledger::btc::TxOut>)>> {
            self.inner.coinbase_at(height)
        }
    }

    let chain = Arc::new(SimChain::new(bits_for(1.0 / 256.0), 2));
    let slow_chain: Arc<dyn hub_api::chain::ChainBackend> = Arc::new(SlowTemplate {
        inner: chain.clone(),
        delay: Duration::from_millis(250),
    });
    let sim = sv2_sim::start(&chain, SimConfig::default()).await.unwrap();

    let mut cfg = hub_config(None, "normal", 2);
    let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap().to_string();
    cfg.stratum = vec![port(up_addr.clone(), "upstream")];
    cfg.upstream = Some(sv2_sim::upstream_cfg(&sim, USER));
    cfg.validate().unwrap();
    let key = cfg.hub_key().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::new(cfg.clone(), key, slow_chain, None, None).unwrap(),
    ));
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    let (fed_tx, _fed_rx) = tokio::sync::watch::channel(None);
    let t_dr = tokio::spawn(stratum::run_driver(engine.clone(), fed_tx, 100));
    let t_sv2 = tokio::spawn(sv2_upstream::run(engine.clone(), up_tx.clone()));
    let t_up = tokio::spawn(stratum::run_upstream_driver(engine.clone(), up_tx, 100));
    let t_st = tokio::spawn(stratum::serve(
        engine.clone(),
        up_listener,
        cfg.stratum[0].clone(),
        stratum::Feeds::single(Path::Upstream, up_rx),
    ));

    let stop = Arc::new(AtomicBool::new(false));
    let mstats = Arc::new(hb_miner::client::MinerStats::default());
    let miner_addr = pool_sim::address_for(&p2wpkh_for(b"q1-slow-tpl-miner"));
    {
        let mcfg = hb_miner::client::MinerConfig {
            url: up_addr,
            user: format!("{miner_addr}.cpu0"),
            password: "x".into(),
            threads: 2,
        };
        let (stop, mstats) = (stop.clone(), mstats.clone());
        std::thread::spawn(move || hb_miner::client::mine_forever(&mcfg, stop, mstats));
    }

    // Wait for first active custom job, then advance the tip 10 times while mining
    // continuously so shares arrive during the 250 ms `template()` window on every tip.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while engine.lock().unwrap().metrics.upstream_jobs_active < 1 {
        assert!(std::time::Instant::now() < deadline, "no active custom job");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        chain.advance(1);
    }
    let deadline2 = std::time::Instant::now() + Duration::from_secs(60);
    while sim.log().accepted_shares() < 30 {
        assert!(
            std::time::Instant::now() < deadline2,
            "too few accepted pool shares: {}",
            sim.log().accepted_shares()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    stop.store(true, Ordering::SeqCst);
    t_dr.abort();
    t_sv2.abort();
    t_up.abort();
    t_st.abort();

    let rejected: Vec<_> = engine
        .lock()
        .unwrap()
        .store()
        .pool_shares(0, u64::MAX / 2, 10_000)
        .unwrap()
        .into_iter()
        .filter(|r| r.verdict == PoolVerdict::Rejected)
        .collect();
    assert!(
        rejected.is_empty(),
        "slow template fetch caused rejected pool shares: {rejected:?}"
    );
}
