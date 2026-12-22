//! In-process load generator for one hub (Phase plan 1.10, First issues #22 adapted
//! to the devnet). Simulated workers grind real proof of work at the minimum share
//! difficulty against the hub's live jobs and submit through `Engine::submit`, so
//! every share takes the production path: dedupe, PoW check, ledger credit, signed
//! receipt and the SQLite commit. A driver thread plays `run_driver` (tick and
//! refresh). The report gives rows/s, bytes/row, the snapshot commit lag and the
//! receipts == accepted check.

use crate::chain::SimChain;
use anyhow::{bail, Result};
use hub_api::config::*;
use hub_api::engine::{Job, SubmitError, SubmitParams};
use hub_api::{Engine, HubConfig};
use hubledger::btc::{self, Header};
use hubledger::target::{meets, normalize, target_from_difficulty, to_compact, U256};
use hubledger::util::now_ms;
use hubledger::{Key32, SigningKey};
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// The lowest share difficulty the hub accepts (weight 1).
pub const MIN_DIFFICULTY: f64 = 1.0 / 65536.0;

#[derive(Debug, Clone)]
pub struct LoadConfig {
    pub workers: usize,
    pub workers_per_miner: usize,
    /// Mean seconds between shares per worker (the hub's vardiff target).
    pub share_interval_secs: f64,
    pub duration: Duration,
    /// Grinding threads.
    pub threads: usize,
    pub refresh_secs: u64,
    /// SQLite file; `None` uses a fresh file in the temp directory.
    pub db_path: Option<String>,
    pub synchronous: String,
    /// `[storage] retention_shares`; the hub's default if unset. A short one, in a run of
    /// over an hour, makes the hourly prune fire with the hub under load.
    pub retention_shares: Option<String>,
    pub difficulty: f64,
    /// Grind every worker's shares against the first job before the clock starts,
    /// so the submit rate does not depend on this machine's hash rate. The job stays
    /// live for 8 refreshes, so this suits runs up to about `7 * refresh_secs`; a
    /// share whose job rolled over is replaced by a live-ground one.
    pub pregrind: bool,
}

impl Default for LoadConfig {
    fn default() -> Self {
        Self {
            workers: 2000,
            workers_per_miner: 4,
            share_interval_secs: 15.0,
            duration: Duration::from_secs(60),
            // The driver thread sleeps between ticks, so grind on every core.
            threads: std::thread::available_parallelism()
                .map(|n| n.get().max(2))
                .unwrap_or(4),
            refresh_secs: 30,
            db_path: None,
            retention_shares: None,
            synchronous: "normal".into(),
            difficulty: MIN_DIFFICULTY,
            pregrind: false,
        }
    }
}

/// A latency histogram with fixed-width buckets.
struct Hist {
    width_us: u64,
    buckets: Vec<u64>,
    over: u64,
    n: u64,
    max_us: u64,
}

impl Hist {
    fn new(width_us: u64, n: usize) -> Self {
        Self {
            width_us,
            buckets: vec![0; n],
            over: 0,
            n: 0,
            max_us: 0,
        }
    }

    fn add(&mut self, us: u64) {
        self.n += 1;
        self.max_us = self.max_us.max(us);
        match self.buckets.get_mut((us / self.width_us) as usize) {
            Some(b) => *b += 1,
            None => self.over += 1,
        }
    }

    /// Upper bound of the bucket holding quantile `q`, in microseconds.
    fn quantile_us(&self, q: f64) -> u64 {
        if self.n == 0 {
            return 0;
        }
        let rank = ((self.n as f64) * q).ceil() as u64;
        let mut seen = 0;
        for (i, b) in self.buckets.iter().enumerate() {
            seen += b;
            if seen >= rank {
                return (i as u64 + 1) * self.width_us;
            }
        }
        self.max_us
    }
}

/// A step of the engine that takes this long is logged, with where its time went.
const SLOW: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Serialize)]
pub struct TableSize {
    pub table: String,
    pub rows: u64,
    pub bytes: u64,
    pub bytes_per_row: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadReport {
    pub workers: usize,
    pub miners: usize,
    pub threads: usize,
    pub synchronous: String,
    pub refresh_secs: u64,
    pub pregrind: bool,
    pub duration_s: f64,
    pub target_shares_per_s: f64,
    pub accepted: u64,
    pub stale_retried: u64,
    pub rejected: u64,
    pub receipts_issued: u64,
    pub receipt_rows: u64,
    pub share_rows: u64,
    pub shares_pruned: u64,
    pub snapshots_pruned: u64,
    pub receipts_match_accepted: bool,
    pub shares_per_s: f64,
    pub snapshots: u64,
    pub commit_lag_p50_ms: f64,
    pub commit_lag_p99_ms: f64,
    pub commit_lag_max_ms: f64,
    pub submit_p50_ms: f64,
    pub submit_p99_ms: f64,
    pub submit_max_ms: f64,
    pub refresh_p99_ms: f64,
    pub refresh_max_ms: f64,
    pub db_bytes: u64,
    pub db_bytes_per_share: f64,
    pub tables: Vec<TableSize>,
    pub storage_error: Option<String>,
}

impl LoadReport {
    /// True when the Phase 1 load gate holds for this run: receipts == accepted,
    /// p99 snapshot commit lag within one refresh, and no storage failure.
    pub fn gate_ok(&self) -> bool {
        self.receipts_match_accepted
            && self.storage_error.is_none()
            && self.commit_lag_p99_ms <= (self.refresh_secs * 1000) as f64
    }

    pub fn markdown(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "| Metric | Value |\n|---|---|");
        let mut row = |k: &str, v: String| {
            let _ = writeln!(s, "| {k} | {v} |");
        };
        row(
            "Workers / miners / grind threads",
            format!("{} / {} / {}", self.workers, self.miners, self.threads),
        );
        row(
            "Duration, refresh, synchronous, shares",
            format!(
                "{:.0} s, {} s, {}, {}",
                self.duration_s,
                self.refresh_secs,
                self.synchronous,
                if self.pregrind {
                    "pre-ground"
                } else {
                    "ground live"
                }
            ),
        );
        row(
            "Shares/s (target / achieved)",
            format!("{:.1} / {:.1}", self.target_shares_per_s, self.shares_per_s),
        );
        row(
            "Accepted / receipts issued / receipt rows",
            format!(
                "{} / {} / {} ({})",
                self.accepted,
                self.receipts_issued,
                self.receipt_rows,
                if self.receipts_match_accepted {
                    "equal"
                } else {
                    "MISMATCH"
                }
            ),
        );
        row(
            "Rejected / stale (retried)",
            format!("{} / {}", self.rejected, self.stale_retried),
        );
        row("Snapshots taken", self.snapshots.to_string());
        row(
            "Snapshot commit lag p50 / p99 / max",
            format!(
                "{:.0} / {:.0} / {:.0} ms",
                self.commit_lag_p50_ms, self.commit_lag_p99_ms, self.commit_lag_max_ms
            ),
        );
        row(
            "Submit latency p50 / p99 / max",
            format!(
                "{:.2} / {:.2} / {:.2} ms",
                self.submit_p50_ms, self.submit_p99_ms, self.submit_max_ms
            ),
        );
        row(
            "Refresh (snapshot + job) p99 / max",
            format!("{:.1} / {:.1} ms", self.refresh_p99_ms, self.refresh_max_ms),
        );
        row(
            "Database size / bytes per accepted share",
            format!("{} B / {:.0} B", self.db_bytes, self.db_bytes_per_share),
        );
        for t in &self.tables {
            row(
                &format!("`{}` (with indexes)", t.table),
                format!(
                    "{} rows, {} B, {:.0} B/row",
                    t.rows, t.bytes, t.bytes_per_row
                ),
            );
        }
        row(
            "Pruned shares / snapshots",
            format!("{} / {}", self.shares_pruned, self.snapshots_pruned),
        );
        if let Some(e) = &self.storage_error {
            row("Storage error", e.clone());
        }
        row(
            "Gate (receipts == accepted, p99 lag <= refresh)",
            if self.gate_ok() { "pass" } else { "FAIL" }.into(),
        );
        s
    }
}

pub fn bits_for(difficulty: f64) -> u32 {
    to_compact(target_from_difficulty(difficulty))
}

/// A standalone hub config for load and storage tests.
pub fn hub_config(db_path: Option<String>, synchronous: &str, refresh_secs: u64) -> HubConfig {
    let key = SigningKey::from_seed("load-hub");
    HubConfig {
        network: NetworkCfg {
            chain: "regtest".into(),
            params_file: None,
        },
        bitcoind: BitcoindCfg {
            template_refresh_secs: refresh_secs,
            tip_poll_ms: 100,
            ..Default::default()
        },
        identity: IdentityCfg {
            hub_nsec_file: None,
            hub_nsec: Some(hex::encode(key.secret_bytes())),
            sv2_authority_key_file: None,
            payout_address: None,
            payout_script: Some(hex::encode(crate::devnet::p2wpkh_for(b"load-hub"))),
            payout_change_delay_blocks: 5,
            fee_bps: 100,
            donation_bps: 100,
            project_address: None,
            relays: vec![],
        },
        stratum: vec![StratumCfg {
            min_difficulty: MIN_DIFFICULTY,
            ..Default::default()
        }],
        split: SplitCfg::default(),
        upstream: None,
        ledger: LedgerCfg::default(),
        sidecar: SidecarCfg::default(),
        wallet: WalletCfg {
            distribution_interval_days: 0.0,
            distribution_min_sats: 1000,
            dust_sats: 1000,
            coinbase_maturity: 10,
            ..WalletCfg::default()
        },
        // A test's auditor and its own reads come from one address in bursts that a
        // public hub's per-address limit would refuse, as the devnet's do.
        api: ApiCfg {
            rate_limit_rps: 0,
            ..ApiCfg::default()
        },
        storage: StorageCfg {
            simulated_load: true,
            db_path,
            synchronous: synchronous.into(),
            ..Default::default()
        },
        ehash: EhashCfg::default(),
        cheats: CheatFlags::default(),
    }
}

pub fn hub_key() -> SigningKey {
    SigningKey::from_seed("load-hub")
}

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    sha2::compress256(state, &[(*block).into()]);
}

/// SHA256d of an 80-byte header from the midstate of its first 64 bytes: two
/// compressions per nonce instead of three.
fn sha256d_from_midstate(mid: &[u32; 8], tail: &[u8; 16]) -> [u8; 32] {
    let mut b = [0u8; 64];
    b[..16].copy_from_slice(tail);
    b[16] = 0x80;
    b[56..].copy_from_slice(&640u64.to_be_bytes());
    let mut s = *mid;
    compress(&mut s, &b);
    let mut b2 = [0u8; 64];
    for (i, w) in s.iter().enumerate() {
        b2[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    b2[32] = 0x80;
    b2[56..].copy_from_slice(&256u64.to_be_bytes());
    let mut t = SHA256_IV;
    compress(&mut t, &b2);
    let mut out = [0u8; 32];
    for (i, w) in t.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// Grind a share for `job` that meets `target`. Returns the submit parameters.
pub fn grind(job: &Job, extranonce1: [u8; 4], mut extranonce2: u32, target: U256) -> SubmitParams {
    let version = job.template.version;
    let ntime = job.template.curtime;
    loop {
        let en2 = extranonce2.to_be_bytes();
        let coinbase = btc::assemble_coinbase(&job.coinb1, &extranonce1, &en2, &job.coinb2);
        let merkle_root = btc::merkle_root_from_branch(&btc::txid(&coinbase), &job.branch);
        let header = Header {
            version,
            prev_hash: job.template.prev_hash,
            merkle_root,
            time: ntime,
            bits: job.template.bits,
            nonce: 0,
        }
        .to_bytes();
        let mut mid = SHA256_IV;
        compress(&mut mid, header[..64].try_into().unwrap());
        let mut tail: [u8; 16] = header[64..].try_into().unwrap();
        // A hash is a little-endian number: one that meets `target` has at least as
        // many zero high bytes, so most attempts are rejected without a U256.
        let zero_tail = target.leading_zeros() as usize / 8;
        for nonce in 0..=u32::MAX {
            tail[12..].copy_from_slice(&nonce.to_le_bytes());
            let h = sha256d_from_midstate(&mid, &tail);
            if h[32 - zero_tail..].iter().any(|b| *b != 0) {
                continue;
            }
            if meets(&h, target) {
                return SubmitParams {
                    extranonce1: extranonce1.to_vec(),
                    extranonce2: en2.to_vec(),
                    job_id: job.job_id,
                    ntime,
                    nonce,
                    version,
                    target,
                };
            }
        }
        extranonce2 = extranonce2.wrapping_add(0x8000_0000);
    }
}

/// Workers by next due time `(due_ms, worker index)`, earliest first.
type Schedule = BinaryHeap<Reverse<(u64, usize)>>;

struct Worker {
    npub: Key32,
    name: String,
    extranonce1: [u8; 4],
    next_en2: u32,
    ready: std::collections::VecDeque<SubmitParams>,
}

struct Shared {
    engine: Mutex<Engine>,
    job: RwLock<Option<Arc<Job>>>,
    /// Accept times not yet committed in a snapshot. Locked only while holding the
    /// engine lock, so a share is always attributed to the next snapshot.
    pending: Mutex<Vec<u64>>,
    lag: Mutex<Hist>,
    submit: Mutex<Hist>,
    refresh: Mutex<Hist>,
    accepted: AtomicU64,
    stale: AtomicU64,
    rejected: AtomicU64,
    snapshots: AtomicU64,
    stop: AtomicBool,
}

pub fn run(cfg: &LoadConfig) -> Result<LoadReport> {
    if cfg.workers == 0 || cfg.workers_per_miner == 0 || cfg.threads == 0 {
        bail!("workers, workers_per_miner and threads must be positive");
    }
    let db_path = cfg.db_path.clone().unwrap_or_else(|| {
        std::env::temp_dir()
            .join(format!(
                "hb-load-{}-{}.sqlite",
                std::process::id(),
                now_ms()
            ))
            .to_string_lossy()
            .into_owned()
    });
    let fresh = cfg.db_path.is_none();
    let chain = Arc::new(SimChain::new(bits_for(1e9), 100));
    let mut hub_cfg = hub_config(Some(db_path.clone()), &cfg.synchronous, cfg.refresh_secs);
    if let Some(retention) = &cfg.retention_shares {
        hub_cfg.storage.retention_shares = retention.clone();
    }
    let engine = Engine::new(hub_cfg, hub_key(), chain, None, None)?;
    let target = normalize(target_from_difficulty(cfg.difficulty));
    let shared = Arc::new(Shared {
        engine: Mutex::new(engine),
        job: RwLock::new(None),
        pending: Mutex::new(Vec::new()),
        lag: Mutex::new(Hist::new(10_000, 120_000)),
        submit: Mutex::new(Hist::new(10, 1_000_000)),
        refresh: Mutex::new(Hist::new(100, 100_000)),
        accepted: AtomicU64::new(0),
        stale: AtomicU64::new(0),
        rejected: AtomicU64::new(0),
        snapshots: AtomicU64::new(0),
        stop: AtomicBool::new(false),
    });

    let miners = cfg.workers.div_ceil(cfg.workers_per_miner);
    let keys: Vec<Key32> = (0..miners)
        .map(|m| SigningKey::from_seed(&format!("load-miner-{m}")).pubkey())
        .collect();
    let workers: Arc<Vec<Mutex<Worker>>> = Arc::new(
        (0..cfg.workers)
            .map(|i| {
                Mutex::new(Worker {
                    npub: keys[i / cfg.workers_per_miner],
                    name: format!("w{}", i % cfg.workers_per_miner),
                    extranonce1: (i as u32).to_be_bytes(),
                    next_en2: 0,
                    ready: Default::default(),
                })
            })
            .collect(),
    );

    // Driver: tick + refresh, as `stratum::run_driver` does.
    let run_start = Instant::now();
    let drive = move |sh: &Shared| {
        let t0 = Instant::now();
        let mut e = sh.engine.lock().unwrap();
        let locked = t0.elapsed();
        e.tick();
        let ticked = t0.elapsed();
        let refreshed = e.maybe_refresh();
        if t0.elapsed() >= SLOW {
            tracing::warn!(
                at_s = run_start.elapsed().as_secs(),
                lock_ms = locked.as_millis() as u64,
                tick_ms = (ticked - locked).as_millis() as u64,
                refresh_ms = (t0.elapsed() - ticked).as_millis() as u64,
                shares_pruned = e.metrics.shares_pruned,
                "slow driver step"
            );
        }
        match refreshed {
            Ok(Some(_)) => {
                let taken = e.last_snapshot_ms;
                *sh.job.write().unwrap() = e.current_job().cloned().map(Arc::new);
                let mut p = sh.pending.lock().unwrap();
                let mut lag = sh.lag.lock().unwrap();
                for a in p.drain(..) {
                    lag.add(taken.saturating_sub(a) * 1000);
                }
                drop((p, lag));
                sh.snapshots.fetch_add(1, Ordering::Relaxed);
                sh.refresh
                    .lock()
                    .unwrap()
                    .add(t0.elapsed().as_micros() as u64);
            }
            Ok(None) => {}
            Err(err) => tracing::warn!("refresh failed: {err:#}"),
        }
    };
    drive(&shared);
    let interval_ms = (cfg.share_interval_secs * 1000.0) as u64;
    if cfg.pregrind {
        let job = shared.job.read().unwrap().clone().expect("first job");
        let per_worker = (cfg.duration.as_millis() as u64).div_ceil(interval_ms.max(1)) + 1;
        let t0 = Instant::now();
        std::thread::scope(|sc| {
            for t in 0..cfg.threads {
                let (job, workers) = (&job, &workers);
                sc.spawn(move || {
                    for wi in (t..workers.len()).step_by(cfg.threads) {
                        let mut w = workers[wi].lock().unwrap();
                        for _ in 0..per_worker {
                            let en2 = w.next_en2;
                            w.next_en2 = w.next_en2.wrapping_add(1);
                            let p = grind(job, w.extranonce1, en2, target);
                            w.ready.push_back(p);
                        }
                    }
                });
            }
        });
        tracing::info!(
            shares = per_worker * cfg.workers as u64,
            secs = t0.elapsed().as_secs(),
            "pre-ground shares"
        );
    }
    let driver = {
        let sh = shared.clone();
        std::thread::spawn(move || {
            while !sh.stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(50));
                drive(&sh);
            }
        })
    };

    let start = now_ms();
    let end = start + cfg.duration.as_millis() as u64;
    let heap: Arc<Mutex<Schedule>> = Arc::new(Mutex::new(
        (0..cfg.workers)
            .map(|i| Reverse((start + interval_ms * i as u64 / cfg.workers as u64, i)))
            .collect(),
    ));
    let t_start = Instant::now();
    let mut threads = Vec::new();
    for _ in 0..cfg.threads {
        let (sh, heap, workers) = (shared.clone(), heap.clone(), workers.clone());
        threads.push(std::thread::spawn(move || loop {
            let Some(Reverse((due, wi))) = heap.lock().unwrap().pop() else {
                return;
            };
            // Stop at the deadline even when behind schedule.
            if due >= end || now_ms() >= end {
                return;
            }
            let now = now_ms();
            if due > now {
                std::thread::sleep(Duration::from_millis(due - now));
            }
            let (npub, name, ready) = {
                let mut w = workers[wi].lock().unwrap();
                (w.npub, w.name.clone(), w.ready.pop_front())
            };
            let p = match ready {
                Some(p) => p,
                None => {
                    let Some(job) = sh.job.read().unwrap().clone() else {
                        heap.lock().unwrap().push(Reverse((now_ms() + 50, wi)));
                        continue;
                    };
                    let (en1, en2) = {
                        let mut w = workers[wi].lock().unwrap();
                        let en2 = w.next_en2;
                        w.next_en2 = w.next_en2.wrapping_add(1);
                        (w.extranonce1, en2)
                    };
                    grind(&job, en1, en2, target)
                }
            };
            let t0 = Instant::now();
            let mut e = sh.engine.lock().unwrap();
            let locked = t0.elapsed();
            let r = e.submit(npub, &name, &p);
            if t0.elapsed() >= SLOW {
                tracing::warn!(
                    at_s = run_start.elapsed().as_secs(),
                    lock_ms = locked.as_millis() as u64,
                    submit_ms = (t0.elapsed() - locked).as_millis() as u64,
                    shares_pruned = e.metrics.shares_pruned,
                    "slow submit"
                );
            }
            if r.is_ok() {
                sh.pending.lock().unwrap().push(now_ms());
            }
            drop(e);
            sh.submit
                .lock()
                .unwrap()
                .add(t0.elapsed().as_micros() as u64);
            match r {
                Ok(_) => {
                    sh.accepted.fetch_add(1, Ordering::Relaxed);
                    heap.lock().unwrap().push(Reverse((due + interval_ms, wi)));
                }
                Err(SubmitError::JobNotFound) => {
                    // The job set rolled over (while grinding, or since pre-grinding):
                    // drop the stale pre-ground shares and retry on the live job.
                    workers[wi].lock().unwrap().ready.clear();
                    sh.stale.fetch_add(1, Ordering::Relaxed);
                    heap.lock().unwrap().push(Reverse((due, wi)));
                }
                Err(err) => {
                    sh.rejected.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!("share rejected: {err:?}");
                    heap.lock().unwrap().push(Reverse((due + interval_ms, wi)));
                }
            }
        }));
    }
    for t in threads {
        let _ = t.join();
    }
    let duration_s = t_start.elapsed().as_secs_f64();
    shared.stop.store(true, Ordering::Relaxed);
    let _ = driver.join();

    let mut e = shared.engine.lock().unwrap();
    e.persist();
    e.store().checkpoint()?;
    let store = e.store();
    let share_rows = store.count("shares")?;
    let receipt_rows = store.count("receipts")?;
    let sizes = store.sizes()?;
    let mut tables: Vec<TableSize> = Vec::new();
    for (_, table, bytes) in &sizes.by_object {
        match tables.iter_mut().find(|t| &t.table == table) {
            Some(t) => t.bytes += bytes,
            None => tables.push(TableSize {
                table: table.clone(),
                rows: 0,
                bytes: *bytes,
                bytes_per_row: 0.0,
            }),
        }
    }
    tables.retain(|t| ["shares", "receipts", "snapshots"].contains(&t.table.as_str()));
    for t in &mut tables {
        t.rows = store.count(&t.table)?;
        t.bytes_per_row = if t.rows == 0 {
            0.0
        } else {
            t.bytes as f64 / t.rows as f64
        };
    }
    tables.sort_by(|a, b| a.table.cmp(&b.table));
    let accepted = shared.accepted.load(Ordering::Relaxed);
    let lag = shared.lag.lock().unwrap();
    let sub = shared.submit.lock().unwrap();
    let refr = shared.refresh.lock().unwrap();
    let ms = |us: u64| us as f64 / 1000.0;
    let report = LoadReport {
        workers: cfg.workers,
        miners,
        threads: cfg.threads,
        synchronous: cfg.synchronous.clone(),
        refresh_secs: cfg.refresh_secs,
        pregrind: cfg.pregrind,
        duration_s,
        target_shares_per_s: cfg.workers as f64 / cfg.share_interval_secs,
        accepted,
        stale_retried: shared.stale.load(Ordering::Relaxed),
        rejected: shared.rejected.load(Ordering::Relaxed),
        receipts_issued: e.metrics.receipts_issued,
        receipt_rows,
        share_rows,
        shares_pruned: e.metrics.shares_pruned,
        snapshots_pruned: e.metrics.snapshots_pruned,
        receipts_match_accepted: receipt_rows == accepted
            && e.metrics.receipts_issued == accepted
            && e.metrics.shares_accepted == accepted,
        shares_per_s: accepted as f64 / duration_s,
        snapshots: shared.snapshots.load(Ordering::Relaxed),
        commit_lag_p50_ms: ms(lag.quantile_us(0.5)),
        commit_lag_p99_ms: ms(lag.quantile_us(0.99)),
        commit_lag_max_ms: ms(lag.max_us),
        submit_p50_ms: ms(sub.quantile_us(0.5)),
        submit_p99_ms: ms(sub.quantile_us(0.99)),
        submit_max_ms: ms(sub.max_us),
        refresh_p99_ms: ms(refr.quantile_us(0.99)),
        refresh_max_ms: ms(refr.max_us),
        db_bytes: sizes.total_bytes,
        db_bytes_per_share: if share_rows == 0 {
            0.0
        } else {
            sizes.total_bytes as f64 / share_rows as f64
        },
        tables,
        storage_error: e.storage_error.clone(),
    };
    drop((lag, sub, refr, e));
    if fresh {
        drop(shared);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{db_path}{suffix}"));
        }
    }
    Ok(report)
}

/// Parse "90s", "10m", "24h" or a bare number of seconds.
pub fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86_400),
        _ => (s, 1),
    };
    let n: f64 = num.parse()?;
    if n.is_nan() || n <= 0.0 {
        bail!("duration must be positive");
    }
    Ok(Duration::from_secs_f64(n * mult as f64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn midstate_hash_matches_header_hash() {
        let mut h = Header {
            version: 0x2000_0000,
            prev_hash: [7; 32],
            merkle_root: [9; 32],
            time: 1_761_600_000,
            bits: 0x1d00_ffff,
            nonce: 0,
        };
        let b = h.to_bytes();
        let mut mid = SHA256_IV;
        compress(&mut mid, b[..64].try_into().unwrap());
        let mut tail: [u8; 16] = b[64..].try_into().unwrap();
        for nonce in [0u32, 1, 0xdead_beef, u32::MAX] {
            h.nonce = nonce;
            tail[12..].copy_from_slice(&nonce.to_le_bytes());
            assert_eq!(sha256d_from_midstate(&mid, &tail), h.hash());
        }
    }

    #[test]
    fn durations_parse() {
        assert_eq!(parse_duration("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("24h").unwrap(), Duration::from_secs(86_400));
        assert!(parse_duration("0s").is_err());
    }
}
