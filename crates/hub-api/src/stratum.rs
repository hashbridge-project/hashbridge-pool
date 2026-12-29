//! Stratum V1 ingress (JSON-RPC lines over TCP) with per-session vardiff and
//! optional version rolling. Spec §4 says production hubs reuse Hydrapool's
//! device-tested server; this one exists so the hub runs end-to-end without it
//! and speaks the same wire format (cpuminer, Bitaxe-style clients).
//!
//! A port serves one path's job feed, or both with `path = "split"`: each
//! session then follows both feeds and routes its workers between the paths
//! by their split (TDR 06 §5.3, [`crate::split`]). Every share is checked
//! against the job it names and credited to that job's path.
//!
//! A session credits every share in one header space at one difficulty
//! ([`crate::engine::header_space`]: what fixes the header but for what the
//! miner rolls), whichever of the space's job ids the share names, and the
//! share must meet it. Two thresholds on one space would let a miner send
//! each share under whichever credits it more. A space goes out at the
//! session's difficulty the first time and keeps it after: a fall lowers it
//! (`mining.set_difficulty`, then the current job again under a new id, so
//! the miner takes it at once), but a rise waits for the next job of
//! another space. Raised in place, a space would credit at the higher
//! difficulty the shares a miner had held back since it was lower.
//!
//! Each listener caps its connections (`max_sessions`, per address
//! `max_sessions_per_ip`), the workers a connection authorizes, and the
//! line a client may send; a connection that authorizes no worker in time,
//! or has no share accepted for long, is closed. A full listener makes room
//! for a new connection by closing the one longest without an accepted
//! share.

use crate::config::{HubConfig, StratumCfg};
use crate::engine::{
    Accepted, BatchSubmission, Engine, JobNotify, SubmitError, SubmitParams, Username,
    VERSION_ROLLING_MASK,
};
use crate::split::{self, Router, Serves, Split, ALL_BPS};
use crate::SharedEngine;
use hubledger::btc::{self, EXTRANONCE1_SIZE, EXTRANONCE2_SIZE};
use hubledger::hash::Hash32;
use hubledger::target::{from_compact, meets, target_from_difficulty};
use hubledger::types::Path;
use hubledger::Key32;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Notify};

pub type JobFeed = watch::Receiver<Option<Arc<JobNotify>>>;

/// The longest line a client may send; a `mining.submit` is about 200
/// bytes. A client past it is closed before more than this is held.
const MAX_LINE: usize = 16 * 1024;

/// How long a write may wait for the client to read: one that stops reading
/// would hold its session and the jobs queued for it.
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// The job ids a session remembers sending, newest last: a share must name
/// one. The engine keeps eight jobs per path, and a job sent again at a
/// lower difficulty is one more id.
const SENT_KEPT: usize = 64;

/// Workers a listener's connections may authorize past each one's first, per
/// connection it takes: a pass-through proxy authorizes thousands on one
/// connection, but every connection doing so would hold some 0.3 KB a worker.
const EXTRA_WORKERS_PER_SESSION: usize = 4;

/// Bounded queue depth for Stratum share submissions awaiting group commit.
const BATCH_CHANNEL_CAP: usize = 4_096;

/// Flush a group-commit batch immediately once this many submissions are queued.
const BATCH_MAX_SIZE: usize = 256;

/// Cloneable handle to the hub's Stratum share group-commit batcher.
#[derive(Clone)]
pub(crate) struct ShareBatcher {
    tx: mpsc::Sender<PendingSubmit>,
}

pub(crate) struct PendingSubmit {
    pub(crate) who: Username,
    pub(crate) named_job_id: String,
    /// `Some((engine_job_id, diff))` if the session remembers sending `named_job_id`.
    pub(crate) credited: Option<(u64, f64)>,
    /// Diagnostic description of ids sent for this job, or why it was not found.
    pub(crate) sends_of: String,
    /// The session's current job id, for unfound-job diagnostics if the engine evicted it.
    pub(crate) current_job_id: Option<String>,
    /// The session's current path, for rejection accounting when the job is unknown.
    pub(crate) current_path: Path,
    pub(crate) extranonce1: Vec<u8>,
    pub(crate) extranonce2: Vec<u8>,
    pub(crate) ntime: u32,
    pub(crate) nonce: u32,
    pub(crate) vbits: Option<u32>,
    pub(crate) version_mask: u32,
    /// True when the share's header PoW meets the job's Bitcoin block target (`nbits`)
    /// or its sharechain / SV2 pool ceiling (`max_difficulty`): bypasses the group-commit
    /// coalescing timer so block and hub/pool share forwarding adds 0 ms delay.
    pub(crate) urgent: bool,
    pub(crate) reply: oneshot::Sender<Result<Accepted, SubmitError>>,
}

impl ShareBatcher {
    pub(crate) async fn submit(&self, req: PendingSubmit) -> Result<Accepted, SubmitError> {
        let (tx, rx) = oneshot::channel();
        let req = PendingSubmit { reply: tx, ..req };
        if self.tx.send(req).await.is_err() {
            return Err(SubmitError::Invalid("hub storage unavailable".into()));
        }
        rx.await
            .unwrap_or_else(|_| Err(SubmitError::Invalid("hub storage unavailable".into())))
    }
}

/// Return the shared group-commit batcher for `engine`, spawning its background task once
/// with a `Weak` engine handle so dropping `engine` closes the batcher cleanly.
pub(crate) fn get_or_spawn_batcher(engine: &SharedEngine) -> ShareBatcher {
    let mut g = engine.lock().unwrap();
    if let Some(b) = g.share_batcher() {
        return b;
    }
    let coalesce_ms = if g.cfg.storage.db_path.is_some() {
        g.cfg.storage.group_commit_ms
    } else {
        0
    };
    let (tx, rx) = mpsc::channel(BATCH_CHANNEL_CAP);
    let batcher = ShareBatcher { tx };
    g.set_share_batcher(batcher.clone());
    let weak = Arc::downgrade(engine);
    tokio::spawn(run_share_batcher(weak, rx, coalesce_ms));
    batcher
}

/// Coalesce arriving Stratum share submissions for up to `coalesce_ms` (or until
/// [`BATCH_MAX_SIZE`] arrive) and commit them on a blocking thread in one SQLite
/// transaction. Miners only receive acks after `COMMIT` succeeds.
async fn run_share_batcher(
    engine: Weak<Mutex<Engine>>,
    mut rx: mpsc::Receiver<PendingSubmit>,
    coalesce_ms: u64,
) {
    loop {
        let Some(first) = rx.recv().await else {
            break;
        };
        let mut batch = Vec::with_capacity(64);
        let mut urgent = first.urgent;
        batch.push(first);
        while batch.len() < BATCH_MAX_SIZE {
            match rx.try_recv() {
                Ok(item) => {
                    urgent |= item.urgent;
                    batch.push(item);
                }
                Err(_) => break,
            }
        }
        if coalesce_ms > 0 && !urgent && batch.len() < BATCH_MAX_SIZE {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(coalesce_ms);
            while batch.len() < BATCH_MAX_SIZE {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Some(item)) => {
                        let is_urgent = item.urgent;
                        batch.push(item);
                        if is_urgent {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
        let Some(eng) = engine.upgrade() else {
            break;
        };
        let res = tokio::task::spawn_blocking(move || {
            let mut g = eng.lock().unwrap();
            process_stratum_batch(&mut g, batch);
        })
        .await;
        if let Err(e) = res {
            tracing::error!("share batcher task panicked: {e}");
        }
    }
}

fn process_stratum_batch(g: &mut Engine, batch: Vec<PendingSubmit>) {
    let mut valid: Vec<(PendingSubmit, f64, SubmitParams)> = Vec::with_capacity(batch.len());
    for item in batch {
        let found = item.credited.and_then(|(job, diff)| {
            let j = g.job(job)?;
            Some((job, diff, j.template.version, j.path))
        });
        let Some((job, diff, job_version, path)) = found else {
            let sent = match item.credited {
                Some((job, _)) => format!(
                    "{} engine job {job:x} (gone), now mining {:?}",
                    item.sends_of, item.current_job_id
                ),
                None => item.sends_of,
            };
            g.note_unfound(&item.who, &item.named_job_id, &sent);
            g.note_rejected(
                &item.who.miner,
                &item.who.worker,
                item.current_path,
                &SubmitError::JobNotFound,
            );
            let _ = item.reply.send(Err(SubmitError::JobNotFound));
            continue;
        };
        // BIP 310: the sixth parameter carries the rolled bits; some firmware sends the
        // full version instead. Accept either, as long as nothing outside the mask moved.
        let version = match item.vbits {
            None => job_version,
            Some(v) => {
                let outside = v & !item.version_mask;
                if outside != 0 && outside != job_version & !item.version_mask {
                    let e = SubmitError::Invalid("version bits outside the negotiated mask".into());
                    g.note_rejected(&item.who.miner, &item.who.worker, path, &e);
                    let _ = item.reply.send(Err(e));
                    continue;
                }
                (job_version & !item.version_mask) | (v & item.version_mask)
            }
        };
        let p = SubmitParams {
            extranonce1: item.extranonce1.clone(),
            extranonce2: item.extranonce2.clone(),
            job_id: job,
            ntime: item.ntime,
            nonce: item.nonce,
            version,
            target: target_from_difficulty(diff),
        };
        valid.push((item, diff, p));
    }

    if valid.is_empty() {
        return;
    }

    let results = {
        let submissions: Vec<BatchSubmission<'_>> = valid
            .iter()
            .map(|(item, _, p)| BatchSubmission {
                npub: item.who.miner,
                worker: &item.who.worker,
                address: item.who.address_script.as_deref(),
                params: p,
            })
            .collect();
        g.submit_batch(&submissions)
    };

    for ((item, diff, p), res) in valid.into_iter().zip(results) {
        if let Ok(en1) = p.extranonce1.as_slice().try_into() {
            if res.is_ok()
                || matches!(res, Err(SubmitError::LowDifficulty))
                || matches!(&res,Err(SubmitError::Invalid(reason)) if reason.starts_with("ntime") || reason.starts_with("version bits") || reason.starts_with("bad extranonce"))
            {
                g.note_submit(u32::from_be_bytes(en1), item.who.miner, diff, res.is_ok());
            }
        }
        if let Err(SubmitError::Duplicate(of)) = &res {
            g.note_duplicate(&item.who, &item.named_job_id, diff, &p, of, &item.sends_of);
        }
        let _ = item.reply.send(res);
    }
}

/// The job feeds a listener follows: its path's, or both on a split port.
/// An upstream port follows the federation's too, which it mines only while
/// an upstream outage routes every port there (TDR 06b §4.6).
#[derive(Clone)]
pub struct Feeds {
    pub federation: Option<JobFeed>,
    pub upstream: Option<JobFeed>,
}

impl Feeds {
    /// The feeds `cfg`'s listener follows, of the hub's two.
    pub fn for_listener(cfg: &StratumCfg, federation: &JobFeed, upstream: &JobFeed) -> Self {
        let serves = HubConfig::serves(cfg);
        Feeds {
            federation: Some(federation.clone()),
            upstream: serves.has(Path::Upstream).then(|| upstream.clone()),
        }
    }

    /// One path's feed, for a single-path listener.
    pub fn single(path: Path, feed: JobFeed) -> Self {
        match path {
            Path::Federation => Feeds {
                federation: Some(feed),
                upstream: None,
            },
            Path::Upstream => Feeds {
                federation: None,
                upstream: Some(feed),
            },
        }
    }

    pub(crate) fn get(&self, path: Path) -> Option<&JobFeed> {
        match path {
            Path::Federation => self.federation.as_ref(),
            Path::Upstream => self.upstream.as_ref(),
        }
    }
}

/// A feed's next change; never, for a feed the port does not serve.
pub(crate) async fn changed(feed: &mut Option<JobFeed>) -> Result<(), watch::error::RecvError> {
    match feed {
        Some(f) => f.changed().await,
        None => std::future::pending().await,
    }
}

/// Open files kept for the hub's other work: its database, the node's RPC
/// and API, the HTTP API's clients, relays.
const FILES_KEPT: u64 = 256;

/// The listeners' configs, each `max_sessions` held to its part of the
/// files the process may open, less [`FILES_KEPT`] (0, no cap, becomes that
/// part). The soft limit is raised to the hard one first: Docker's default
/// soft limit of 1,024 would hold a hub to about a thousand miners.
pub fn fit_to_open_files(ports: &[StratumCfg]) -> Vec<StratumCfg> {
    let mut ports = ports.to_vec();
    let Some(limit) = raise_open_file_limit() else {
        return ports;
    };
    let each = limit.saturating_sub(FILES_KEPT) / ports.len().max(1) as u64;
    let each = each.clamp(1, u32::MAX as u64) as u32;
    for p in &mut ports {
        if p.max_sessions == 0 || p.max_sessions > each {
            if p.max_sessions > each {
                tracing::warn!(
                    listen = %p.listen,
                    max_sessions = p.max_sessions,
                    open_files = limit,
                    "stratum max_sessions lowered to {each}: the process may not open more files"
                );
            }
            p.max_sessions = each;
        }
    }
    ports
}

/// The process's open-file limit, its soft limit raised to the hard one
/// when it can be.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)] // rlim_t is u64 on Linux, not on every unix
fn raise_open_file_limit() -> Option<u64> {
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit read or write the one struct they are
    // given, which lives for the call.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) != 0 {
            return None;
        }
        if l.rlim_cur < l.rlim_max {
            let raised = libc::rlimit {
                rlim_cur: l.rlim_max,
                rlim_max: l.rlim_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                tracing::info!(
                    from = l.rlim_cur,
                    to = l.rlim_max,
                    "raised the open-file limit"
                );
                l = raised;
            }
        }
    }
    Some(l.rlim_cur as u64)
}

#[cfg(not(unix))]
fn raise_open_file_limit() -> Option<u64> {
    None
}

/// What a driver last said failed: tried again several times a second, and said again once a
/// minute while nothing about it changes (a frozen ledger, a node that is down).
#[derive(Default)]
struct Failing(Option<(String, Instant)>);

impl Failing {
    fn warn(&mut self, what: &str, e: &anyhow::Error) {
        let said = format!("{e:#}");
        if let Some((last, at)) = &self.0 {
            if *last == said && at.elapsed() < Duration::from_secs(60) {
                return;
            }
        }
        tracing::warn!("{what}: {said}");
        self.0 = Some((said, Instant::now()));
    }
}

/// Drive the engine: poll the tip, refresh the federation path's jobs (one
/// feed), process sidecar events and payouts. All `ChainBackend` RPCs (`tip`,
/// `header_at`, `template`) run outside `Arc<Mutex<Engine>>` (ADR-0010 / B13).
pub async fn run_driver(
    engine: SharedEngine,
    jobs: watch::Sender<Option<Arc<JobNotify>>>,
    poll_ms: u64,
) {
    tokio::spawn(run_retention_driver(engine.clone()));
    let chain = {
        let mut g = engine.lock().unwrap();
        g.enable_async_block_submit();
        g.chain()
    };
    tokio::spawn(run_block_submitter(engine.clone(), chain.clone()));
    if engine.lock().unwrap().cfg.wallet.descriptor_file.is_none() {
        tokio::spawn(crate::core_wallet::run(
            engine.clone(),
            chain.clone(),
            poll_ms,
        ));
    }
    let mut last_disk = None::<Instant>;
    let db = engine.lock().unwrap().cfg.storage.db_path.clone();
    let mut failing = Failing::default();
    let mut iv = tokio::time::interval(Duration::from_millis(poll_ms.max(50)));
    loop {
        iv.tick().await;
        let e = engine.clone();
        let c = chain.clone();
        let db = db.clone();
        let check_disk = last_disk.is_none_or(|at| at.elapsed() >= Duration::from_secs(30));
        if check_disk {
            last_disk = Some(Instant::now());
        }
        let res = tokio::task::spawn_blocking(move || {
            // 1. Read tip off-lock.
            let tip_res = c.tip();
            let free = db.as_deref().filter(|_|check_disk).and_then(free_bytes);
            let (tip_read, ready) = {
                let mut g = e.lock().unwrap();
                if check_disk {g.note_disk(free);}
                let tip_read = g.record_tip_read(tip_res).ok();
                let ready = g.tick_head(tip_read);
                (tip_read, ready)
            };
            // 2. Verify matured standalone block headers off-lock.
            if !ready.is_empty() {
                let mut checked = Vec::with_capacity(ready.len());
                for b in ready {
                    match c.header_at(b.height) {
                        Ok(Some(h)) => {
                            let on_chain = hubledger::Key32(h.hash) == b.block_hash;
                            checked.push((b, on_chain));
                        }
                        Ok(None) => continue,
                        Err(err) => {
                            tracing::warn!(block = %b.block_hash.short(), "reading its height: {err:#}");
                            continue;
                        }
                    }
                }
                if !checked.is_empty() {
                    e.lock().unwrap().apply_standalone_maturity(checked);
                }
            }
            // 3. Finish tick and check if federation refresh is due.
            // Core wallet runs in its own off-lock task (`core_wallet::run`).
            let need_refresh = {
                let mut g = e.lock().unwrap();
                g.tick_tail(tip_read, false);
                tip_read.is_some_and(|(_, tip)| g.federation_refresh_needed(tip))
            };
            if !need_refresh {
                return Ok(None);
            }
            // 4. Fetch block template off-lock, then commit under lock.
            let template = c.template()?;
            e.lock().unwrap().refresh_with_template(template)
        })
        .await;
        match res {
            Ok(Ok(Some(n))) => {
                let _ = jobs.send(Some(Arc::new(n)));
            }
            Ok(Ok(None)) => {}
            Ok(Err(e)) => failing.warn("job refresh failed", &e),
            Err(e) => tracing::error!("driver task panicked: {e}"),
        }
    }
}

/// Free space, in bytes, on the filesystem that has `path`; `None` where it cannot be told.
#[cfg(unix)]
fn free_bytes(path: &str) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let dir = std::path::Path::new(path).parent()?;
    let dir = if dir.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        dir
    };
    let dir = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statvfs` reads a NUL-terminated path and fills the struct it is given.
    let (r, s) = unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(dir.as_ptr(), &mut s), s)
    };
    // Their widths differ between platforms.
    #[allow(clippy::unnecessary_cast)]
    (r == 0).then(|| (s.f_bavail as u64).saturating_mul(s.f_frsize as u64))
}

#[cfg(not(unix))]
fn free_bytes(_: &str) -> Option<u64> {
    None
}

/// `submitblock` calls at once, and how many of them may be retries: the rest is kept for
/// blocks just found.
const BLOCK_SUBMITS: usize = 4;
const BLOCK_RETRIES: usize = 3;

/// What the submitter's tasks share.
struct BlockSubmitter {
    engine: SharedEngine,
    chain: Arc<dyn crate::chain::ChainBackend>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    submits: Arc<tokio::sync::Semaphore>,
    retries: Arc<tokio::sync::Semaphore>,
    /// One block retries for each parent; the others of that parent wait for it.
    parents: std::sync::Mutex<HashMap<hubledger::Hash32, Arc<tokio::sync::Mutex<()>>>>,
}

/// Submit found blocks to `bitcoind` off the engine's lock (ADR-0010): each at once, at most
/// [`BLOCK_SUBMITS`] at a time, its downstream dispatches (`HubShareFound`, `PushSolution`, the
/// pool's share) released when `bitcoind` first answers or after
/// [`crate::engine::blocks::ATTEMPT1_RELEASE_TIMEOUT_MS`], whichever is first; then again
/// until it is answered for, one block retrying per parent. Dropping this task on shutdown
/// stops them; the blocks' rows bring them back at the next start.
pub async fn run_block_submitter(engine: SharedEngine, chain: Arc<dyn crate::chain::ChainBackend>) {
    struct StopOnDrop(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let (wake, stop) = {
        let g = engine.lock().unwrap();
        (g.block_submit_wake(), g.block_submit_stop())
    };
    let _stop_guard = StopOnDrop(stop.clone());
    let submitter = Arc::new(BlockSubmitter {
        engine: engine.clone(),
        chain,
        stop: stop.clone(),
        submits: Arc::new(tokio::sync::Semaphore::new(BLOCK_SUBMITS)),
        retries: Arc::new(tokio::sync::Semaphore::new(BLOCK_RETRIES)),
        parents: Default::default(),
    });
    loop {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let pending = engine.lock().unwrap().take_pending_blocks();
        if pending.is_empty() {
            wake.notified().await;
            continue;
        }
        for pb in pending {
            tokio::spawn(submitter.clone().submit(pb));
        }
    }
}

/// How the first try at a found block ended.
enum First {
    /// `bitcoind` was asked for these bytes, and said this.
    Asked(Arc<Vec<u8>>, anyhow::Result<Option<String>>),
    /// Its row says that `bitcoind` answered for it before.
    Answered,
    Stopped,
}

impl BlockSubmitter {
    fn stopped(&self) -> bool {
        self.stop.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Wait `delay`, and twice as long the next time, up to a second. False if the hub stops.
    async fn pause(&self, hash: &Key32, delay: &mut Duration) -> bool {
        let until = tokio::time::Instant::now() + *delay;
        while tokio::time::Instant::now() < until && !self.stopped() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        *delay = (*delay * 2).min(Duration::from_secs(1));
        if self.stopped() {
            tracing::warn!(
                hash = %hubledger::btc::display_hex(&hash.0),
                "the hub stops with a block still to be answered for"
            );
        }
        !self.stopped()
    }

    /// A block's bytes from its row, `None` if it was answered for. A failure is alerted: the
    /// caller tries again.
    async fn load(&self, hash: Key32) -> anyhow::Result<Option<Arc<Vec<u8>>>> {
        let e = self.engine.clone();
        tokio::task::spawn_blocking(move || {
            let mut g = e.lock().unwrap();
            let read = g.block_bytes(&hash);
            if let Err(why) = &read {
                g.block_unreadable(&hash, why);
            }
            read.map(|raw| raw.map(Arc::new))
        })
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("{e}")))
    }

    /// Ask `bitcoind` for a block for the first time, when its turn comes and its bytes are
    /// there, however long that takes. `calling` is told as `submitblock` is called, and dropped
    /// if it never is.
    async fn first(
        self: Arc<Self>,
        hash: Key32,
        held: Vec<u8>,
        calling: tokio::sync::oneshot::Sender<()>,
    ) -> First {
        let mut held = (!held.is_empty()).then(|| Arc::new(held));
        let mut delay = Duration::from_millis(100);
        loop {
            // Given back while the bytes cannot be read: blocks that have theirs go first.
            let _permit = self.submits.clone().acquire_owned().await;
            let raw = match held.take() {
                Some(raw) => {
                    let e = self.engine.clone();
                    let _ =
                        tokio::task::spawn_blocking(move || e.lock().unwrap().block_taken()).await;
                    Ok(Some(raw))
                }
                None => self.load(hash).await,
            };
            match raw {
                Ok(Some(raw)) => {
                    let (chain, r) = (self.chain.clone(), raw.clone());
                    let answer = tokio::task::spawn_blocking(move || {
                        let _ = calling.send(());
                        chain.submit_block(&r)
                    })
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("submitblock: {e}")));
                    return First::Asked(raw, answer);
                }
                Ok(None) => return First::Answered,
                Err(_) => {}
            }
            drop(_permit);
            if !self.pause(&hash, &mut delay).await {
                return First::Stopped;
            }
        }
    }

    async fn release(
        &self,
        mut pb: crate::engine::PendingBlockSubmit,
    ) -> Option<crate::engine::PendingBlockSubmit> {
        let e = self.engine.clone();
        // A panic in it must not end the block's retries with it.
        tokio::task::spawn_blocking(move || {
            let sent = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                crate::engine::blocks::release_block_dispatches(&e, &mut pb)
            }));
            if sent.is_err() {
                tracing::error!("releasing a found block's dispatches panicked");
            }
            pb
        })
        .await
        .ok()
    }

    async fn submit(self: Arc<Self>, mut pb: crate::engine::PendingBlockSubmit) {
        use crate::engine::blocks::{block_answered, ATTEMPT1_RELEASE_TIMEOUT_MS};
        let hash = pb.block_hash;
        let held = std::mem::take(&mut pb.raw_block);
        // Told as `submitblock` is called: the cap runs from there. A block that waits its turn
        // for a node hung on others, or for its bytes, keeps its dispatches until then.
        let (calling, called) = tokio::sync::oneshot::channel::<()>();
        let mut first = tokio::spawn(self.clone().first(hash, held, calling));
        if called.await.is_err() {
            // Never asked for here, so nothing goes out for it: the hub stops, and the block's
            // row brings it back. Only one answered for before, by its row, has its due.
            match first.await {
                Ok(First::Answered) => {
                    self.release(pb).await;
                }
                Ok(_) => {}
                Err(e) => tracing::error!(
                    hash = %hubledger::btc::display_hex(&hash.0),
                    "a found block was not submitted, and is again when the hub starts: {e}"
                ),
            }
            return;
        }
        let cap = Duration::from_millis(ATTEMPT1_RELEASE_TIMEOUT_MS);
        let answered = tokio::time::timeout(cap, &mut first).await;
        let Some(pb) = self.release(pb).await else {
            return;
        };
        let first = match answered {
            Ok(a) => a,
            Err(_) => first.await,
        };
        let (raw, answer) = match first {
            Ok(First::Asked(raw, answer)) => (Some(raw), answer),
            Ok(_) => return,
            Err(e) => (None, Err(anyhow::anyhow!("{e}"))),
        };
        let pb = Arc::new(pb);
        let (e, p) = (self.engine.clone(), pb.clone());
        let done = tokio::task::spawn_blocking(move || block_answered(&e, &p, answer)).await;
        if self.over(&hash, done) {
            return;
        }
        // Waiting its turn, a block's row holds its bytes.
        let raw = raw.filter(|_| !pb.saved);
        let parent = self
            .parents
            .lock()
            .unwrap()
            .entry(pb.prev_hash)
            .or_default()
            .clone();
        {
            let _turn = parent.lock().await;
            self.clone().retry(pb.clone(), raw).await;
        }
        let mut parents = self.parents.lock().unwrap();
        if Arc::strong_count(&parent) == 2 {
            parents.remove(&pb.prev_hash);
        }
    }

    /// Whether `bitcoind`'s answer was the last word. What failed to take it in was not.
    fn over(&self, hash: &Key32, done: Result<bool, tokio::task::JoinError>) -> bool {
        done.unwrap_or_else(|e| {
            tracing::error!(
                hash = %hubledger::btc::display_hex(&hash.0),
                "a found block's answer was not taken in, and it is submitted again: {e}"
            );
            false
        })
    }

    async fn retry(
        self: Arc<Self>,
        pb: Arc<crate::engine::PendingBlockSubmit>,
        raw: Option<Arc<Vec<u8>>>,
    ) {
        let hash = pb.block_hash;
        let mut delay = Duration::from_millis(100);
        let mut held = raw;
        let raw = loop {
            if let Some(r) = held.take() {
                break r;
            }
            match self.load(hash).await {
                Ok(Some(r)) => break r,
                Ok(None) => return,
                Err(_) => {}
            }
            if !self.pause(&hash, &mut delay).await {
                return;
            }
        };
        let mut delay = Duration::from_millis(100);
        while self.pause(&hash, &mut delay).await {
            let _retry = self.retries.clone().acquire_owned().await;
            let _permit = self.submits.clone().acquire_owned().await;
            let (me, p, r) = (self.clone(), pb.clone(), raw.clone());
            let done = tokio::task::spawn_blocking(move || {
                crate::engine::blocks::retry_pending_block(me.chain.as_ref(), &me.engine, &p, &r)
            })
            .await;
            if self.over(&hash, done) {
                return;
            }
        }
    }
}

/// Prune often and little: a tick may be a second apart, and all a tick's pruning at once
/// would be a stall each miner felt.
async fn run_retention_driver(engine: SharedEngine) {
    let mut iv = tokio::time::interval(Duration::from_millis(100));
    loop {
        iv.tick().await;
        let e = engine.clone();
        let done = tokio::task::spawn_blocking(move || {
            let mut g = e.lock().unwrap();
            let now = g.now();
            g.run_retention(now);
        })
        .await;
        if let Err(e) = done {
            tracing::error!("retention task panicked: {e}");
        }
    }
}

/// Publish an upstream job unless the feed already carries a newer one.
/// Two tasks feed the upstream path with an SV2 pool (the SV2 link's custom
/// jobs and the driver's solo jobs in an outage), and each builds its job
/// under the engine lock but sends it after: job ids order them.
pub fn publish_newer(jobs: &watch::Sender<Option<Arc<JobNotify>>>, n: JobNotify) {
    let id = |j: &JobNotify| u64::from_str_radix(&j.job_id, 16).unwrap_or(0);
    jobs.send_if_modified(|cur| {
        if cur.as_ref().is_some_and(|c| id(c) > id(&n)) {
            return false;
        }
        *cur = Some(Arc::new(n));
        true
    });
}

/// Refresh the upstream path's solo jobs (its own feed) when the tip moves
/// or the refresh interval passes (TDR 06 §5.1). Run it beside
/// [`run_driver`] when a listener serves the upstream path. With an SV2 pool
/// it fills outages (TDR 06 §5.2), beside [`crate::sv2_upstream::run`].
pub async fn run_upstream_driver(
    engine: SharedEngine,
    jobs: watch::Sender<Option<Arc<JobNotify>>>,
    poll_ms: u64,
) {
    let chain = engine.lock().unwrap().chain();
    let mut failing = Failing::default();
    let mut iv = tokio::time::interval(Duration::from_millis(poll_ms.max(50)));
    loop {
        iv.tick().await;
        let e = engine.clone();
        let c = chain.clone();
        let res = tokio::task::spawn_blocking(move || {
            let tip_res = c.tip();
            let need = {
                let mut g = e.lock().unwrap();
                let tip = g.record_tip_read(tip_res).ok().map(|t| t.1);
                g.upstream_refresh_needed(tip)
            };
            if !need {
                return Ok(None);
            }
            let template = c.template()?;
            e.lock().unwrap().refresh_upstream_with_template(template)
        })
        .await;
        match res {
            Ok(Ok(Some(n))) => publish_newer(&jobs, n),
            Ok(Ok(None)) => {}
            Ok(Err(e)) => failing.warn("upstream job refresh failed", &e),
            Err(e) => tracing::error!("upstream driver task panicked: {e}"),
        }
    }
}

/// Serve one listener on the feeds of the paths it serves
/// ([`Feeds::for_listener`]). A share is credited to the path of the job it
/// names. A failed accept (out of file descriptors, a connection reset
/// before it was taken) is logged and the port takes the next one: it
/// never closes while the hub runs.
pub async fn serve(
    engine: SharedEngine,
    listener: TcpListener,
    cfg: StratumCfg,
    feeds: Feeds,
) -> std::io::Result<()> {
    let admission = Admission::new(&cfg);
    let batcher = get_or_spawn_batcher(&engine);
    let (mut accept_warned, mut full_warned) = (Every::new(10), Every::new(60));
    loop {
        let (sock, addr) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                if accept_warned.due() {
                    tracing::warn!(listen = %cfg.listen, "stratum accept failed: {e}");
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if admission.ip_full(addr.ip()) || !engine.lock().unwrap().allow_open(addr.ip()) {
            continue;
        }
        let (admitted, evicted) = match admission.admit(addr.ip()) {
            Some(x) => x,
            None => {
                if full_warned.due() {
                    tracing::warn!(
                        listen = %cfg.listen, %addr,
                        "stratum connection refused: max_sessions_per_ip reached"
                    );
                }
                continue;
            }
        };
        if evicted && full_warned.due() {
            tracing::warn!(
                listen = %cfg.listen,
                "stratum max_sessions reached: closing the connections longest without an accepted share"
            );
        }
        let _ = sock.set_nodelay(true);
        let needs_u16 = HubConfig::serves(&cfg).has(Path::Upstream);
        let en1 = En1Slot::take_for(needs_u16);
        let mut s = Session::new(en1.en1, &cfg);
        s.en1_slot = Some(en1);
        s.slot = Some(admitted);
        let peer_ip = addr.ip();
        let (engine, cfg, feeds, batcher) =
            (engine.clone(), cfg.clone(), feeds.clone(), batcher.clone());
        tokio::spawn(async move {
            if let Err(e) = handle(sock, peer_ip, s, engine, cfg, feeds, batcher).await {
                tracing::debug!(%addr, "stratum session ended: {e}");
            }
        });
    }
}

/// True at most once per period: a warning a flood would repeat.
pub(crate) struct Every {
    period: Duration,
    last: Option<Instant>,
}

impl Every {
    pub(crate) fn new(secs: u64) -> Self {
        Every {
            period: Duration::from_secs(secs),
            last: None,
        }
    }

    pub(crate) fn due(&mut self) -> bool {
        if self.last.is_some_and(|t| t.elapsed() < self.period) {
            return false;
        }
        self.last = Some(Instant::now());
        true
    }
}

/// Default per-IP (IPv6 `/64`) cap on extra SV2 channels (channels `2..=N` on
/// a connection) when `max_sessions_per_ip == 0`, preventing a single IP from
/// draining the listener's shared extra-channel pool.
pub(crate) const SV2_DEFAULT_EXTRA_CHANNELS_PER_IP: usize = 1_024;

/// A listener's open connections, in all and by client address, against
/// its `max_sessions` and `max_sessions_per_ip`, and the workers they
/// authorize past their first.
///
/// A full listener takes a new connection in place of the one that has gone
/// longest without an accepted share (one that never had one first, the
/// oldest first), which it closes. A host that fills the port with
/// connections doing no work loses their places to the miners that come,
/// and to keep a place, a connection has to have shares accepted as often as
/// the miners do. A per-address cap is no default: behind rootless Docker's
/// port forwarding, or a proxy, every miner has one address.
pub(crate) struct Admission {
    max: usize,
    per_ip: usize,
    /// The pool of workers past each connection's first (SV1); 0 = no cap.
    max_extra_workers: usize,
    /// Dedicated total extra-channel cap (channels `2..=N` per connection)
    /// across an SV2 listener; 0 = no cap. Each connection's first channel is
    /// exempt because the connection already occupies an `Admission` slot.
    max_channels: usize,
    /// Dedicated per-IP (IPv6 `/64`) extra-channel cap across an SV2 listener;
    /// 0 = no cap.
    max_channels_per_ip: usize,
    open: Mutex<Open>,
}

#[derive(Default)]
struct Open {
    slots: HashMap<u64, Slot>,
    per_ip: HashMap<IpAddr, usize>,
    channels_per_ip: HashMap<IpAddr, usize>,
    /// Connections with no accepted share, by when they opened.
    idle: BTreeSet<(Instant, u64)>,
    /// The others, by their last accepted share.
    working: BTreeSet<(Instant, u64)>,
    extra_workers: usize,
    total_channels: usize,
    next: u64,
}

struct Slot {
    ip: IpAddr,
    /// When it opened, or its last accepted share once it has one.
    since: Instant,
    shared: bool,
    close: Arc<Notify>,
    extra_workers: usize,
    channels: usize,
}

impl Open {
    fn rank(&mut self, id: u64) -> Option<&mut BTreeSet<(Instant, u64)>> {
        let shared = self.slots.get(&id)?.shared;
        Some(if shared {
            &mut self.working
        } else {
            &mut self.idle
        })
    }

    fn remove(&mut self, id: u64) -> Option<Slot> {
        let since = self.slots.get(&id)?.since;
        self.rank(id)?.remove(&(since, id));
        let s = self.slots.remove(&id)?;
        if let Some(n) = self.per_ip.get_mut(&s.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_ip.remove(&s.ip);
            }
        }
        self.extra_workers = self.extra_workers.saturating_sub(s.extra_workers);
        if s.channels > 0 {
            self.total_channels = self.total_channels.saturating_sub(s.channels);
            if let Some(n) = self.channels_per_ip.get_mut(&s.ip) {
                *n = n.saturating_sub(s.channels);
                if *n == 0 {
                    self.channels_per_ip.remove(&s.ip);
                }
            }
        }
        Some(s)
    }
}

/// An admitted connection's place; dropping it frees the place.
pub(crate) struct Admitted {
    admission: Arc<Admission>,
    id: u64,
    close: Arc<Notify>,
}

impl Admission {
    pub(crate) fn new(cfg: &StratumCfg) -> Arc<Self> {
        let max = cfg.max_sessions as usize;
        Arc::new(Admission {
            max,
            per_ip: cfg.max_sessions_per_ip as usize,
            max_extra_workers: max.saturating_mul(EXTRA_WORKERS_PER_SESSION),
            max_channels: 0,
            max_channels_per_ip: 0,
            open: Mutex::new(Open::default()),
        })
    }

    /// Admission control for an SV2 listener: each connection's first open
    /// channel is exempt (covered by the connection's own `Admission` slot and
    /// idle eviction). Extra channels (`2..=N` per connection) draw from a
    /// listener-wide budget (`max_sessions`) and a per-IP / IPv6 `/64` cap
    /// (`1,024` by default when `max_sessions_per_ip == 0`, or
    /// `max_sessions_per_ip * max_workers_per_session.min(256)` when set).
    pub(crate) fn new_sv2(cfg: &StratumCfg) -> Arc<Self> {
        let max = cfg.max_sessions as usize;
        let per_ip = cfg.max_sessions_per_ip as usize;
        let per_conn_cap = if cfg.max_workers_per_session == 0 {
            crate::sv2_ingress::MAX_CHANNELS_PER_CONN
        } else {
            (cfg.max_workers_per_session as usize).min(crate::sv2_ingress::MAX_CHANNELS_PER_CONN)
        };
        let max_channels_per_ip = if per_ip == 0 {
            SV2_DEFAULT_EXTRA_CHANNELS_PER_IP
        } else {
            per_ip.saturating_mul(per_conn_cap)
        };
        Arc::new(Admission {
            max,
            per_ip,
            max_extra_workers: 0,
            max_channels: max,
            max_channels_per_ip,
            open: Mutex::new(Open::default()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn ip_full(&self, ip: IpAddr) -> bool {
        self.per_ip > 0
            && self
                .lock()
                .per_ip
                .get(&client_key(ip))
                .copied()
                .unwrap_or(0)
                >= self.per_ip
    }

    /// A place for a connection from `ip`, unless its address is at
    /// `max_sessions_per_ip`; and whether another connection was closed to
    /// make room.
    pub(crate) fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<(Admitted, bool)> {
        let ip = client_key(ip);
        let mut o = self.lock();
        if self.per_ip > 0 && o.per_ip.get(&ip).copied().unwrap_or(0) >= self.per_ip {
            return None;
        }
        let mut evicted = false;
        if self.max > 0 && o.slots.len() >= self.max {
            let victim = o.idle.first().or(o.working.first()).map(|&(_, id)| id)?;
            if let Some(s) = o.remove(victim) {
                s.close.notify_one();
                evicted = true;
            }
        }
        let (id, now) = (o.next, Instant::now());
        o.next += 1;
        let close = Arc::new(Notify::new());
        o.slots.insert(
            id,
            Slot {
                ip,
                since: now,
                shared: false,
                close: close.clone(),
                extra_workers: 0,
                channels: 0,
            },
        );
        o.idle.insert((now, id));
        *o.per_ip.entry(ip).or_default() += 1;
        let admitted = Admitted {
            admission: self.clone(),
            id,
            close,
        };
        Some((admitted, evicted))
    }

    #[cfg(test)]
    fn open(&self) -> usize {
        self.lock().slots.len()
    }
}

impl Admitted {
    /// An accepted share: the connection ranks by it from now.
    pub(crate) fn shared(&self) {
        let mut o = self.admission.lock();
        let Some(since) = o.slots.get(&self.id).map(|s| s.since) else {
            return;
        };
        if let Some(rank) = o.rank(self.id) {
            rank.remove(&(since, self.id));
        }
        let now = Instant::now();
        o.working.insert((now, self.id));
        if let Some(s) = o.slots.get_mut(&self.id) {
            s.since = now;
            s.shared = true;
        }
    }

    /// Take a worker past the connection's first from the listener's pool;
    /// false when it is empty.
    pub(crate) fn add_worker(&self) -> bool {
        let max = self.admission.max_extra_workers;
        let mut o = self.admission.lock();
        if max > 0 && o.extra_workers >= max {
            return false;
        }
        let Some(s) = o.slots.get_mut(&self.id) else {
            return false;
        };
        s.extra_workers += 1;
        o.extra_workers += 1;
        true
    }

    /// Reserve one active SV2 channel against the listener's total and per-IP
    /// (IPv6 `/64`) channel budgets; returns `false` when either cap is full.
    pub(crate) fn add_channel(&self) -> bool {
        let max = self.admission.max_channels;
        let per_ip = self.admission.max_channels_per_ip;
        let mut o = self.admission.lock();
        if max > 0 && o.total_channels >= max {
            return false;
        }
        let Some(ip) = o.slots.get(&self.id).map(|s| s.ip) else {
            return false;
        };
        if per_ip > 0 && o.channels_per_ip.get(&ip).copied().unwrap_or(0) >= per_ip {
            return false;
        }
        let Some(s) = o.slots.get_mut(&self.id) else {
            return false;
        };
        s.channels += 1;
        o.total_channels += 1;
        *o.channels_per_ip.entry(ip).or_default() += 1;
        true
    }

    /// Return one extra SV2 channel slot to the listener and per-IP budgets.
    pub(crate) fn remove_channel(&self) {
        let mut o = self.admission.lock();
        let Some(ip) = o.slots.get(&self.id).map(|s| s.ip) else {
            return;
        };
        if let Some(s) = o.slots.get_mut(&self.id) {
            if s.channels > 0 {
                s.channels -= 1;
                o.total_channels = o.total_channels.saturating_sub(1);
                if let Some(n) = o.channels_per_ip.get_mut(&ip) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        o.channels_per_ip.remove(&ip);
                    }
                }
            }
        }
    }

    /// Return all extra SV2 channel slots held by this connection.
    pub(crate) fn clear_channels(&self) {
        let mut o = self.admission.lock();
        let Some(ip) = o.slots.get(&self.id).map(|s| s.ip) else {
            return;
        };
        let held = o
            .slots
            .get_mut(&self.id)
            .map_or(0, |s| std::mem::take(&mut s.channels));
        if held > 0 {
            o.total_channels = o.total_channels.saturating_sub(held);
            if let Some(n) = o.channels_per_ip.get_mut(&ip) {
                *n = n.saturating_sub(held);
                if *n == 0 {
                    o.channels_per_ip.remove(&ip);
                }
            }
        }
    }

    /// Done when the listener closes the connection to make room.
    pub(crate) async fn evicted(&self) {
        self.close.notified().await
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        self.admission.lock().remove(self.id);
    }
}

/// [`Admitted::evicted`], or never for a session with no place.
pub(crate) async fn evicted(slot: &Option<Admitted>) {
    match slot {
        Some(a) => a.evicted().await,
        None => std::future::pending().await,
    }
}

/// The address a per-address cap counts: an IPv6 client by its /64, which
/// one host usually holds whole, and an IPv4-mapped one by its IPv4 address.
pub(crate) fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
        v4 => v4,
    }
}

/// The 16-bit extranonce1 slots, `0x0001..=0xFFFE` (amendment 50).
const FIRST_SLOT: u16 = 0x0001;
const LAST_SLOT: u16 = 0xFFFE;
const TOTAL_U16_SLOTS: usize = LAST_SLOT as usize;

/// 16-bit extranonce1 slots reserved exclusively for upstream-capable
/// (`upstream` / `split`) listeners so federation-only ports can never starve
/// `btcagent` session IDs.
pub(crate) const UPSTREAM_U16_RESERVE: usize = 4_096;

/// Process-wide extranonce1 slots: which are taken, where the next search
/// starts, and the fallback counter for when every slot is.
struct SlotPool {
    used: Vec<u64>,
    used_count: usize,
    cursor: u16,
    overflow: u32,
}

impl SlotPool {
    fn new(cursor: u16) -> Self {
        Self {
            used: vec![0; 1024],
            used_count: 0,
            cursor: cursor.clamp(FIRST_SLOT, LAST_SLOT),
            overflow: 0,
        }
    }

    fn taken(&self, s: u16) -> bool {
        self.used[s as usize / 64] & (1 << (s % 64)) != 0
    }

    fn set(&mut self, s: u16, on: bool) {
        let bit = 1u64 << (s % 64);
        let was = self.taken(s);
        if on {
            if !was {
                self.used[s as usize / 64] |= bit;
                self.used_count += 1;
            }
        } else if was {
            self.used[s as usize / 64] &= !bit;
            self.used_count -= 1;
        }
    }

    fn free_u16(&self) -> usize {
        TOTAL_U16_SLOTS.saturating_sub(self.used_count)
    }

    fn alloc_overflow(&mut self) -> (u32, Option<u16>) {
        let n = self.overflow;
        self.overflow = self.overflow.wrapping_add(1);
        (0x0001_0000 + n % (u32::MAX - 0x0001_0000), None)
    }

    fn alloc(&mut self, needs_u16: bool) -> (u32, Option<u16>) {
        if !needs_u16 && self.free_u16() <= UPSTREAM_U16_RESERVE {
            return self.alloc_overflow();
        }
        if self.free_u16() > 0 {
            let mut s = self.cursor;
            for _ in 0..LAST_SLOT {
                if !self.taken(s) {
                    self.set(s, true);
                    // Round robin: a freed id is not handed out again at once, so a
                    // pool's late answer for an old session finds no new one.
                    self.cursor = if s >= LAST_SLOT { FIRST_SLOT } else { s + 1 };
                    return (u32::from(s), Some(s));
                }
                s = if s >= LAST_SLOT { FIRST_SLOT } else { s + 1 };
            }
        }
        self.alloc_overflow()
    }
}

fn slots() -> &'static Mutex<SlotPool> {
    static SLOTS: OnceLock<Mutex<SlotPool>> = OnceLock::new();
    SLOTS.get_or_init(|| {
        // Start where a restarted hub is unlikely to have been: a miner
        // given its old extranonce1 on an unchanged pool job would mine
        // shares it already sent.
        let start = (hubledger::util::now_ms() as u32).wrapping_mul(2_654_435_761);
        Mutex::new(SlotPool::new(
            FIRST_SLOT + (start % u32::from(LAST_SLOT)) as u16,
        ))
    })
}

/// A session's extranonce1, unique across every listener of the process. A
/// job can be served on several ports (a split port shares both feeds with
/// the single-path ports), and two sessions with one extranonce1 would mine
/// the same coinbases: each other's shares would come back duplicates.
///
/// It is `[0, 0, hi, lo]` for a recycled 16-bit slot while fewer than 65,534
/// sessions are open (freed when the session ends): an SV1 pool's
/// `btcagent` mode names a downstream session by those 16 bits, and a
/// standard SV1 pool's 8-byte extranonce2 takes all four, so no session ever
/// needs `mining.set_extranonce`. Past that (or below the upstream reserve on
/// federation-only ports), a counter from `0x0001_0000`.
pub(crate) struct En1Slot {
    pub(crate) en1: u32,
    slot: Option<u16>,
}

impl En1Slot {
    /// Allocate an extranonce1 slot. Pass `needs_u16 = true` for `upstream` and
    /// `split` listeners that may register with a `btcagent` SV1 pool; pass
    /// `false` for `federation`-only listeners so they switch to overflow IDs
    /// once [`UPSTREAM_U16_RESERVE`] 16-bit slots remain free.
    pub(crate) fn take_for(needs_u16: bool) -> Self {
        let mut p = slots().lock().unwrap_or_else(|e| e.into_inner());
        let (en1, slot) = p.alloc(needs_u16);
        En1Slot { en1, slot }
    }

    /// The recycled 16-bit session id, or `None` if the process-wide pool overflowed.
    pub(crate) fn sid(&self) -> Option<u16> {
        self.slot
    }

    pub(crate) fn overflow_for_test() -> Self {
        Self {
            en1: 0x0001_0000,
            slot: None,
        }
    }
}

/// A session's registration at an SV1 pool (`Engine::downstream_session_opened`),
/// ended when it drops.
pub(crate) struct Registration {
    engine: SharedEngine,
    sid: u16,
}

impl Registration {
    pub(crate) fn new(engine: SharedEngine, sid: u16) -> Self {
        Self { engine, sid }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.engine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .downstream_session_closed(self.sid);
    }
}

impl Drop for En1Slot {
    fn drop(&mut self) {
        if let Some(s) = self.slot {
            slots()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .set(s, false);
        }
    }
}

/// A job id as a session sent it: the engine's job, its header space, and the
/// difficulty it went out at (sent again at that one, it keeps its id).
#[derive(Debug, Clone, PartialEq)]
struct SentJob {
    id: String,
    sv2_id: u32,
    job: u64,
    space: u64,
    diff: f64,
    notify: Arc<JobNotify>,
    /// The version-rolling mask the session announced for it: the
    /// negotiated mask under the job's (an SV1 pool's may be narrower).
    mask: u32,
    /// How often it went out under this id, and when last: a miner may start
    /// a job over when it is sent again.
    times: u32,
    last: Instant,
}

/// Protocol-neutral decision produced by [`Session::notify_decision`]: SV1
/// renders JSON lines and SV2 renders `SetTarget` / `New*MiningJob` /
/// `SetNewPrevHash` from the same decision.
#[derive(Debug, Clone)]
pub(crate) struct NotifyDecision {
    pub(crate) version_mask_changed: Option<u32>,
    pub(crate) diff_changed: Option<f64>,
    pub(crate) sent_id: String,
    pub(crate) sv2_job_id: u32,
    pub(crate) job: Arc<JobNotify>,
    pub(crate) clean: bool,
    pub(crate) new_tip: bool,
}

/// [`is_urgent_share_at`] at the job's own ceiling.
#[cfg(test)]
fn is_urgent_share(
    notify: &JobNotify,
    en1: &[u8],
    en2: &[u8],
    ntime: u32,
    nonce: u32,
    vbits: Option<u32>,
    version_mask: u32,
) -> bool {
    let ceiling = notify.max_difficulty;
    is_urgent_share_at(notify, ceiling, en1, en2, ntime, nonce, vbits, version_mask)
}

/// True when the submitted share's header PoW meets either the job's Bitcoin block target
/// (`nbits`) or the session's ceiling on it (sharechain / SV2 or SV1 pool target, a
/// `btcagent` session's own), computed off the engine lock so candidate blocks and
/// hub/pool shares skip the group-commit timer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn is_urgent_share_at(
    notify: &JobNotify,
    ceiling: Option<f64>,
    en1: &[u8],
    en2: &[u8],
    ntime: u32,
    nonce: u32,
    vbits: Option<u32>,
    version_mask: u32,
) -> bool {
    if en1.len() != EXTRANONCE1_SIZE || en2.len() != EXTRANONCE2_SIZE {
        return false;
    }
    if notify.coinb1.is_empty() || notify.coinb2.is_empty() || notify.prevhash.len() != 64 {
        return false;
    }
    let Ok(prev_swapped) = hex::decode(&notify.prevhash) else {
        return false;
    };
    let Ok(prev_swapped): Result<[u8; 32], _> = prev_swapped.try_into() else {
        return false;
    };
    let mut prev_hash = [0u8; 32];
    for i in 0..8 {
        for j in 0..4 {
            prev_hash[i * 4 + j] = prev_swapped[i * 4 + 3 - j];
        }
    }
    let (Ok(coinb1), Ok(coinb2)) = (hex::decode(&notify.coinb1), hex::decode(&notify.coinb2))
    else {
        return false;
    };
    let mut branch = Vec::with_capacity(notify.branch.len());
    for h in &notify.branch {
        let Ok(b) = hex::decode(h) else {
            return false;
        };
        let Ok(arr): Result<Hash32, _> = b.try_into() else {
            return false;
        };
        branch.push(arr);
    }
    let (Ok(job_version), Ok(bits)) = (
        u32::from_str_radix(&notify.version, 16),
        u32::from_str_radix(&notify.nbits, 16),
    ) else {
        return false;
    };
    let version = match vbits {
        None => job_version,
        Some(v) => {
            let outside = v & !version_mask;
            if outside != 0 && outside != job_version & !version_mask {
                return false;
            }
            (job_version & !version_mask) | (v & version_mask)
        }
    };
    let coinbase = btc::assemble_coinbase(&coinb1, en1, en2, &coinb2);
    let merkle_root = btc::merkle_root_from_branch(&btc::txid(&coinbase), &branch);
    let hash = btc::Header {
        version,
        prev_hash,
        merkle_root,
        time: ntime,
        bits,
        nonce,
    }
    .hash();
    let mut urgent_target = from_compact(bits);
    if let Some(max_d) = ceiling.filter(|d| d.is_finite() && *d > 0.0) {
        let ceil = target_from_difficulty(max_d);
        if ceil > urgent_target {
            urgent_target = ceil;
        }
    }
    meets(&hash, urgent_target)
}

/// Maximum pool-to-local difficulty ratio allowed on an Arrangement 2 account
/// job (`local_diff >= pool_ceiling / 32`). Gives a 2x safety margin under the
/// auditor's 64x work-weighted daily ratio bound.
pub(crate) const ACCOUNT_DIFF_RATIO_FLOOR: f64 = 32.0;

pub(crate) struct Session {
    pub(crate) en1: [u8; EXTRANONCE1_SIZE],
    /// By username, as it resolved.
    workers: HashMap<String, Username>,
    /// Vardiff's difficulty: a header space the session has not sent goes
    /// out at it.
    pub(crate) diff: f64,
    /// The difficulty last announced with `mining.set_difficulty` / `SetTarget`.
    pub(crate) announced: Option<f64>,
    /// The job ids it sent, newest last ([`SENT_KEPT`]).
    sent: VecDeque<SentJob>,
    /// Monotonic per-session SV2 job id counter (skips 0).
    next_sv2_id: u32,
    /// The last `prevhash` sent to the miner, so SV2 knows when to send
    /// `SetNewPrevHash` vs an active same-tip job.
    last_prevhash: Option<String>,
    /// The difficulty of each header space its remembered ids name, which
    /// every share in the space is credited at. Lowered, never raised.
    spaces: HashMap<u64, f64>,
    /// The last suffix of an id of its own ([`Session::notify`]).
    alias: u16,
    /// The version-rolling mask negotiated by `mining.configure` (0: none).
    pub(crate) version_mask: u32,
    /// The mask the miner was last told: the negotiated one, or a job's
    /// narrower one (`mining.set_version_mask`).
    announced_mask: u32,
    /// The `btcagent` session id the engine registered for the session,
    /// unregistered when the session drops. Declared before `en1_slot`, so
    /// it drops first: however the session ends (a panic, an aborted task),
    /// the pool reads the unregistration before a new session's registration
    /// of the same id.
    pub(crate) registered: Option<Registration>,
    /// The session's extranonce1 slot, freed when it ends.
    pub(crate) en1_slot: Option<En1Slot>,
    subscribed: bool,
    window_shares: u32,
    /// The window's shares' work, at the difficulty each was credited at:
    /// below `diff` while a rise waits for a new header space.
    window_work: f64,
    window_start: Instant,
    last_share: Instant,
    /// What keeps the connection open: when it opened, its last accepted
    /// share, or vardiff lowering a quiet one's difficulty.
    pub(crate) heard: Instant,
    /// Its place on its listener (none in unit tests).
    slot: Option<Admitted>,
    /// The current job's `max_difficulty`.
    ceiling: Option<f64>,
    /// Arrangement 2 account job floor (`pool_ceiling / 32`) so `pool_diff / local_diff <= 32`
    /// holds by construction; `None` on federation and Arrangement 1 jobs.
    job_floor: Option<f64>,
    /// Session vardiff before `job_floor` pushed `diff` up, restored if leaving
    /// the floored job before vardiff independently rises above the floor.
    pre_floor_diff: Option<f64>,
    /// Optional per-channel minimum difficulty from SV2 `max_target`.
    pub(crate) client_min_diff: f64,
    pub(crate) serves: Serves,
    /// The connection's split, from its first worker's password: one job
    /// stream per connection, so every worker on it shares it.
    pub(crate) split: Option<Split>,
    /// The split's upstream fraction, in basis points.
    pub(crate) bps: u16,
    /// Arrangement 2 (B#6): miner's own pool user on this connection (exact
    /// case), its account id, RAII session lease, and status signal watcher.
    pub(crate) account_user: Option<String>,
    pub(crate) account_id: Option<Key32>,
    pub(crate) account_guard: Option<crate::accounts::AccountGuard>,
    pub(crate) account_status: Option<watch::Receiver<crate::accounts::AccountSignal>>,
    pub(crate) router: Router,
}

pub(crate) enum RouteEvent {
    Start,
    Job(Path, Arc<JobNotify>),
    Tick,
}
impl RouteEvent {
    pub(crate) fn apply(
        self,
        router: &mut Router,
        bps: u16,
        work: [u128; 2],
    ) -> Option<split::Send> {
        match self {
            Self::Start => router.start(bps, work),
            Self::Job(path, job) => router
                .on_job(path, job, bps, work)
                .or_else(|| router.reroute(bps)),
            Self::Tick => router.reroute(bps),
        }
    }
}

impl Session {
    pub(crate) fn new(en1: u32, cfg: &StratumCfg) -> Self {
        let serves = HubConfig::serves(cfg);
        Self {
            en1: en1.to_be_bytes(),
            workers: HashMap::new(),
            diff: cfg.start_difficulty.max(cfg.min_difficulty),
            announced: None,
            sent: VecDeque::new(),
            next_sv2_id: 1,
            last_prevhash: None,
            spaces: HashMap::new(),
            alias: 0,
            version_mask: 0,
            announced_mask: 0,
            en1_slot: None,
            registered: None,
            subscribed: false,
            window_shares: 0,
            window_work: 0.0,
            window_start: Instant::now(),
            last_share: Instant::now(),
            heard: Instant::now(),
            slot: None,
            ceiling: None,
            job_floor: None,
            pre_floor_diff: None,
            client_min_diff: 0.0,
            serves,
            split: None,
            bps: 0,
            account_user: None,
            account_id: None,
            account_guard: None,
            account_status: None,
            router: Router::new(serves),
        }
    }

    pub(crate) fn route_weight(&self) -> u64 {
        Self::weight_at(self.diff)
    }

    fn weight_at(diff: f64) -> u64 {
        hubledger::target::share_weight(hubledger::target::to_compact(target_from_difficulty(diff)))
    }

    /// A share's weight on the newest job of each path, `event`'s among them, at the difficulty
    /// that job would be sent with: what [`Self::route_weight`] is once it was.
    fn route_weights(&self, event: &RouteEvent, cfg: &StratumCfg) -> [u64; 2] {
        [Path::Federation, Path::Upstream].map(|path| {
            let job = match event {
                RouteEvent::Job(p, job) if *p == path => Some(job),
                _ => self.router.latest(path),
            };
            let Some(job) = job else {
                return self.route_weight();
            };
            let (floor, ceiling) = self.bounds_of(path, job);
            Self::weight_at(self.clamp_to(self.unbound_diff(), floor, ceiling, cfg))
        })
    }

    pub(crate) fn id(&self) -> u32 {
        u32::from_be_bytes(self.en1)
    }

    /// The session's `btcagent` session id: its extranonce1's low 16 bits,
    /// when it is a recycled slot.
    pub(crate) fn sid(&self) -> Option<u16> {
        (self.en1[0] == 0 && self.en1[1] == 0)
            .then(|| u16::from_be_bytes([self.en1[2], self.en1[3]]))
            .filter(|&id| (FIRST_SLOT..=LAST_SLOT).contains(&id))
    }

    /// The session's ceiling on `job`: its `btcagent` session's pool
    /// difficulty when the pool set one, else the job's.
    pub(crate) fn job_ceiling(&self, job: &JobNotify) -> Option<f64> {
        self.sid()
            .and_then(|id| job.session_ceilings.as_ref()?.get(&id).copied())
            .or(job.max_difficulty)
    }

    /// Floor difficulty for an Arrangement 2 account upstream job:
    /// `pool_ceiling / 32`, or `None` for federation and Arrangement 1 jobs.
    pub(crate) fn job_floor(&self, path: Path, ceiling: Option<f64>) -> Option<f64> {
        if path == Path::Upstream && self.account_id.is_some() {
            ceiling
                .filter(|c| c.is_finite() && *c > 0.0)
                .map(|c| c / ACCOUNT_DIFF_RATIO_FLOOR)
        } else {
            None
        }
    }

    /// The version-rolling mask of `job` for this session.
    pub(crate) fn job_mask(&self, job: &JobNotify) -> u32 {
        self.version_mask & job.version_mask.unwrap_or(VERSION_ROLLING_MASK)
    }

    pub(crate) fn clamp(&self, d: f64, cfg: &StratumCfg) -> f64 {
        self.clamp_to(d, self.job_floor, self.ceiling, cfg)
    }

    /// `d` within the port's and the client's bounds and those of a job.
    fn clamp_to(
        &self,
        d: f64,
        job_floor: Option<f64>,
        ceiling: Option<f64>,
        cfg: &StratumCfg,
    ) -> f64 {
        let floor = cfg.min_difficulty.max(self.client_min_diff);
        let d = d.max(floor);
        let d = if cfg.max_difficulty > 0.0 {
            d.min(cfg.max_difficulty)
        } else {
            d
        };
        // Arrangement 2 account jobs carry a floor of `pool_ceiling / 32` so an
        // honest hub guarantees `pool_diff / local_diff <= 32` by construction.
        let d = match job_floor {
            Some(f) if f.is_finite() && f > 0.0 => d.max(f),
            _ => d,
        };
        // The job's ceiling lowers the difficulty, but not below the port's
        // floor: a miner may not mine below it (lab, 2026-10-31: an S21 sent
        // 1/65536 stopped hashing). A share above the ceiling is credited at
        // the ceiling, and on the upstream path the hub asks the pool to
        // re-target (`Engine::upstream_retarget_due`).
        let d = match ceiling {
            Some(c) if c.is_finite() && c > 0.0 => d.min(c),
            _ => d,
        };
        d.max(cfg.min_difficulty)
            .min(f64::from(crate::config::MAX_DIFFICULTY))
    }

    /// The session's difficulty before the active job's floor raised it.
    fn unbound_diff(&self) -> f64 {
        self.pre_floor_diff.unwrap_or(self.diff)
    }

    /// Update the active job's floor and ceiling bounds, clamping `self.diff`
    /// into `[floor, ceiling]` (respecting `min_difficulty` when
    /// `ceiling >= min_difficulty`). Returns the new difficulty if changed.
    pub(crate) fn set_bounds(
        &mut self,
        floor: Option<f64>,
        ceiling: Option<f64>,
        cfg: &StratumCfg,
    ) -> Option<f64> {
        self.job_floor = floor;
        self.ceiling = ceiling;
        let base = self.unbound_diff();
        let d = self.clamp(base, cfg);
        match floor {
            Some(f) if f.is_finite() && f > 0.0 && d > base => {
                self.pre_floor_diff = Some(base);
            }
            _ => {
                self.pre_floor_diff = None;
            }
        }
        if d.to_bits() != self.diff.to_bits() {
            self.diff = d;
            self.new_window();
            return Some(d);
        }
        None
    }

    /// The floor (for Arrangement 2 account upstream jobs) and the ceiling of `path`'s `job`.
    fn bounds_of(&self, path: Path, job: &JobNotify) -> (Option<f64>, Option<f64>) {
        let ceiling = self.job_ceiling(job);
        (self.job_floor(path, ceiling), ceiling)
    }

    /// Apply both ceiling and (for Arrangement 2 account upstream jobs) floor
    /// bounds from `send`.
    pub(crate) fn set_job_bounds(&mut self, send: &split::Send, cfg: &StratumCfg) -> Option<f64> {
        let (floor, ceiling) = self.bounds_of(send.path, &send.job);
        self.set_bounds(floor, ceiling, cfg)
    }

    /// Take a new job's ceiling; returns the lowered difficulty when the
    /// session's is above it.
    #[cfg(test)]
    pub(crate) fn set_ceiling(&mut self, ceiling: Option<f64>, cfg: &StratumCfg) -> Option<f64> {
        self.set_bounds(None, ceiling, cfg)
    }

    /// Apply a client difficulty hint (e.g. from SV2 `Open*Channel` or
    /// `UpdateChannel`), returning the clamped difficulty now in force.
    pub(crate) fn apply_diff_hint(&mut self, want: f64, cfg: &StratumCfg) -> f64 {
        let d = self.clamp(want, cfg);
        if d > self.diff {
            self.pre_floor_diff = None;
        }
        if d.to_bits() != self.diff.to_bits() {
            self.diff = d;
            self.new_window();
        }
        self.diff
    }

    fn new_window(&mut self) {
        self.window_shares = 0;
        self.window_work = 0.0;
        self.window_start = Instant::now();
    }

    #[cfg(test)]
    pub(crate) fn set_last_share_for_test(&mut self, t: Instant) {
        self.last_share = t;
    }

    /// Returns a new difficulty when vardiff wants to change it.
    pub(crate) fn vardiff(&mut self, cfg: &StratumCfg, idle_check: bool) -> Option<f64> {
        let target = cfg.vardiff_target_secs.max(1) as f64;
        let elapsed = self.window_start.elapsed().as_secs_f64();
        let new = if idle_check {
            if self.last_share.elapsed().as_secs_f64() > target * 4.0 {
                Some(self.diff / 2.0)
            } else {
                None
            }
        } else if self.window_shares >= 16 || (elapsed >= target * 4.0 && self.window_shares >= 2) {
            // A share every `target` seconds at the work the window saw.
            let want = self.window_work * target / elapsed.max(0.001);
            Some(want.clamp(self.diff * 0.25, self.diff * 4.0))
        } else {
            None
        };
        let new = self.clamp(new?, cfg);
        let r = new / self.diff;
        if !(0.8..=1.25).contains(&r) {
            if new > self.diff {
                self.pre_floor_diff = None;
            }
            self.diff = new;
            self.new_window();
            self.last_share = Instant::now();
            Some(new)
        } else {
            if !idle_check {
                self.new_window();
            }
            None
        }
    }

    /// The session's workers, each once.
    fn worker_ids(&self) -> Vec<(Key32, String)> {
        let set: BTreeSet<(&Key32, &String)> = self
            .workers
            .values()
            .map(|u| (&u.miner, &u.worker))
            .collect();
        set.into_iter().map(|(m, w)| (*m, w.clone())).collect()
    }

    /// Protocol-neutral decision for sending `job` (shared by SV1 and SV2).
    /// A space the session has not sent goes out at the session's difficulty;
    /// one it has keeps its own, lowered to the session's but never raised: a
    /// miner holding shares it mined at the lower one would have them
    /// credited at the higher.
    pub(crate) fn notify_decision(&mut self, job: &Arc<JobNotify>, clean: bool) -> NotifyDecision {
        let d = match self.spaces.get(&job.space) {
            Some(&d) => d.min(self.diff),
            None => self.diff,
        };
        self.spaces.insert(job.space, d);
        let mask = self.job_mask(job);
        let version_mask_changed = if self.version_mask != 0 && mask != self.announced_mask {
            self.announced_mask = mask;
            Some(mask)
        } else {
            None
        };
        let diff_changed = if self.announced.map(f64::to_bits) != Some(d.to_bits()) {
            self.announced = Some(d);
            Some(d)
        } else {
            None
        };
        let (sent_id, sv2_job_id) = self.sent_id_and_sv2(job, d);
        let new_tip = self.last_prevhash.as_deref() != Some(job.prevhash.as_str());
        if new_tip {
            self.last_prevhash = Some(job.prevhash.clone());
        }
        NotifyDecision {
            version_mask_changed,
            diff_changed,
            sent_id,
            sv2_job_id,
            job: job.clone(),
            clean,
            new_tip,
        }
    }

    /// The SV1 lines that send `job` (rendered from [`Self::notify_decision`]).
    fn notify(&mut self, job: &Arc<JobNotify>, clean: bool) -> Vec<String> {
        let dec = self.notify_decision(job, clean);
        render_sv1_notify(&dec)
    }

    fn announce(&mut self, d: f64) -> String {
        self.announced = Some(d);
        diff_line(d)
    }

    fn alloc_sv2_id(&mut self) -> u32 {
        let id = self.next_sv2_id;
        self.next_sv2_id = self.next_sv2_id.wrapping_add(1);
        if self.next_sv2_id == 0 {
            self.next_sv2_id = 1;
        }
        id
    }

    fn sent_id_and_sv2(&mut self, job: &Arc<JobNotify>, diff: f64) -> (String, u32) {
        let engine_job = u64::from_str_radix(&job.job_id, 16).unwrap_or(u64::MAX);
        let mask = self.job_mask(job);
        let same = |j: &SentJob| {
            j.job == engine_job && j.diff.to_bits() == diff.to_bits() && j.mask == mask
        };
        if let Some(i) = self.sent.iter().position(same) {
            // Sent before at this difficulty: the same id, kept the longest.
            let mut j = self.sent.remove(i).expect("a position in the list");
            j.times += 1;
            j.last = Instant::now();
            let id = j.id.clone();
            let sv2_id = j.sv2_id;
            self.sent.push_back(j);
            return (id, sv2_id);
        }
        let mut id = job.job_id.clone();
        while self.sent.iter().any(|j| j.id == id) {
            self.alias = self.alias.wrapping_add(1);
            id = format!("{}{:04x}", job.job_id, self.alias);
        }
        let sv2_id = self.alloc_sv2_id();
        let mask = self.job_mask(job);
        self.sent.push_back(SentJob {
            id: id.clone(),
            sv2_id,
            job: engine_job,
            space: job.space,
            diff,
            notify: job.clone(),
            mask,
            times: 1,
            last: Instant::now(),
        });
        while self.sent.len() > SENT_KEPT {
            let old = self.sent.pop_front().expect("more than SENT_KEPT");
            if !self.sent.iter().any(|j| j.space == old.space) {
                self.spaces.remove(&old.space);
            }
        }
        (id, sv2_id)
    }

    /// Every id the session sent engine job `job` under, oldest first, each
    /// with its difficulty, how often it went out and how long ago last:
    /// `2a@1024x1/41.2s 2a0001@256x2/3.0s`.
    pub(crate) fn sends_of(&self, job: u64) -> String {
        let ids: Vec<String> = self
            .sent
            .iter()
            .filter(|j| j.job == job)
            .map(|j| {
                let ago = j.last.elapsed().as_secs_f64();
                format!("{}@{}x{}/{ago:.1}s", j.id, j.diff, j.times)
            })
            .collect();
        ids.join(" ")
    }

    /// Number of remembered sent job ids.
    pub(crate) fn sent_len(&self) -> usize {
        self.sent.len()
    }

    /// The engine's job a share names and the difficulty it is credited at:
    /// its header space's, whichever of the space's ids it names.
    fn credit(&self, id: &str) -> Option<(u64, f64)> {
        let j = self.sent.iter().rev().find(|j| j.id == id)?;
        Some((j.job, *self.spaces.get(&j.space)?))
    }

    /// SV2 counterpart to [`Self::credit`], keyed by numeric `sv2_id`.
    pub(crate) fn credit_sv2(&self, sv2_id: u32) -> Option<(u64, f64)> {
        let j = self.sent.iter().rev().find(|j| j.sv2_id == sv2_id)?;
        Some((j.job, *self.spaces.get(&j.space)?))
    }

    /// The `JobNotify` associated with a sent job id and the version mask
    /// announced with it, for off-lock urgent PoW checks.
    fn sent_notify(&self, id: &str) -> Option<(&JobNotify, u32)> {
        self.sent
            .iter()
            .rev()
            .find(|j| j.id == id)
            .map(|j| (j.notify.as_ref(), j.mask))
    }

    /// SV2 counterpart to [`Self::sent_notify`], keyed by numeric `sv2_id`.
    pub(crate) fn sent_notify_sv2(&self, sv2_id: u32) -> Option<(&JobNotify, u32)> {
        self.sent
            .iter()
            .rev()
            .find(|j| j.sv2_id == sv2_id)
            .map(|j| (j.notify.as_ref(), j.mask))
    }

    /// After vardiff moved the session's difficulty. A fall goes out at once,
    /// with the current job again, and takes the job's header space down
    /// with it. A rise waits for the next job of another space.
    pub(crate) fn renotify_decision(&mut self) -> Option<NotifyDecision> {
        let job = self.router.sent().cloned()?;
        if self.spaces.get(&job.space).is_none_or(|&d| d <= self.diff) {
            return None;
        }
        Some(self.notify_decision(&job, false))
    }

    fn renotify(&mut self) -> Vec<String> {
        match self.renotify_decision() {
            Some(dec) => render_sv1_notify(&dec),
            None => vec![],
        }
    }

    /// Record an accepted share for vardiff and idle tracking, returning a
    /// [`NotifyDecision`] if vardiff lowered the current header space's
    /// difficulty.
    pub(crate) fn record_accepted_share(
        &mut self,
        diff: f64,
        cfg: &StratumCfg,
    ) -> Option<NotifyDecision> {
        self.window_shares += 1;
        self.window_work += diff;
        self.last_share = Instant::now();
        self.heard = self.last_share;
        if self.vardiff(cfg, false).is_some() {
            self.renotify_decision()
        } else {
            None
        }
    }

    /// Protocol-neutral decision for sending a routed job after updating its
    /// path ceiling and (for Arrangement 2 account jobs) floor.
    pub(crate) fn job_decision(&mut self, send: &split::Send, cfg: &StratumCfg) -> NotifyDecision {
        self.set_job_bounds(send, cfg);
        self.notify_decision(&send.job, send.clean)
    }

    /// Why the session closes now, if it does: no worker authorized
    /// `authorize_timeout_secs` after it opened, or no share accepted for
    /// `idle_timeout_secs` and at least five share intervals (vardiff halves
    /// a quiet worker's difficulty after four, which restarts the wait).
    fn expired(&self, cfg: &StratumCfg, opened: Instant) -> Option<&'static str> {
        let past = |t: Instant, secs: u64| secs > 0 && t.elapsed() >= Duration::from_secs(secs);
        if self.workers.is_empty() && past(opened, cfg.authorize_timeout_secs) {
            return Some("no worker authorized in time");
        }
        let idle = match cfg.idle_timeout_secs {
            0 => 0,
            secs => secs.max(5 * cfg.vardiff_target_secs),
        };
        if past(self.heard, idle) {
            return Some("no share accepted in time");
        }
        None
    }

    /// The split the session routes by now, and today's work per path of
    /// its workers when the routing needs it (a split strictly between 0 and
    /// 100%). `split=auto`'s fraction is the day's (TDR 06 §5.4), so it is
    /// read anew each time. On a split or upstream port, an upstream outage
    /// past its solo window routes everything to the federation (TDR 06
    /// §5.2, TDR 06b §4.6): the split counts as 0 until a pool takes jobs
    /// again. `weights`: [`Self::route_weights`].
    fn route_locked(
        &mut self,
        e: &mut crate::engine::Engine,
        weights: [u64; 2],
    ) -> (u16, [u128; 2]) {
        match self.serves {
            Serves::One(Path::Federation) => return (self.bps, [0, 0]),
            Serves::One(Path::Upstream) => {
                let routed = match self.account_id {
                    Some(aid) => e.account_routes_federation(&aid),
                    None => e.upstream_routes_federation(),
                };
                return (if routed { 0 } else { self.bps }, [0, 0]);
            }
            Serves::Both => {}
        }
        if let Some(split) = self.split {
            self.bps = e.split_bps(split);
        }
        let routed = match self.account_id {
            Some(aid) => e.account_routes_federation(&aid),
            None => e.upstream_routes_federation(),
        };
        let bps = if routed { 0 } else { self.bps };
        if bps == 0 || bps >= ALL_BPS {
            return (bps, [0, 0]);
        }
        (bps, e.route_preference(self.id(), bps, weights))
    }

    #[cfg(test)]
    fn route(&mut self, engine: &SharedEngine) -> (u16, [u128; 2]) {
        let weights = [self.route_weight(); 2];
        self.route_locked(&mut engine.lock().unwrap(), weights)
    }

    // Serialize the choice and the reservation across both ingress protocols.
    // Both count a job at the difficulty its path's bounds let it be sent with
    // (P-M6): the choice before the job is known, the reservation once it is.
    // A suppressed notify leaves the old reservation and its expiry intact.
    pub(crate) fn dispatch(
        &mut self,
        engine: &SharedEngine,
        event: RouteEvent,
        cfg: &StratumCfg,
    ) -> (u16, Option<split::Send>) {
        let mut e = engine.lock().unwrap();
        let weights = self.route_weights(&event, cfg);
        let (bps, work) = self.route_locked(&mut e, weights);
        let send = event.apply(&mut self.router, bps, work);
        if let Some(job) = &send {
            self.set_job_bounds(job, cfg);
            e.reserve_sent(self.id(), job.path, self.route_weight());
        }
        (bps, send)
    }

    /// The lines that send a job: the job's path bounds may move the session
    /// difficulty first (`mining.set_difficulty` before the notify).
    fn job_lines(&mut self, send: &split::Send, cfg: &StratumCfg) -> Vec<String> {
        self.set_job_bounds(send, cfg);
        self.notify(&send.job, send.clean)
    }

    /// Tell the engine where `workers` of the session mine (`/miner`,
    /// metrics).
    fn report_route(&self, engine: &SharedEngine, workers: &[(Key32, String)], switched: bool) {
        let (Some(split), Some(path)) = (self.split, self.router.current()) else {
            return;
        };
        engine.lock().unwrap().note_route_with_account(
            self.id(),
            workers,
            split,
            self.bps,
            path,
            switched,
            self.account_id,
        );
    }

    /// A feed has a new job: the router decides what, if anything, to send.
    fn on_feed(
        &mut self,
        path: Path,
        job: Option<Arc<JobNotify>>,
        engine: &SharedEngine,
        cfg: &StratumCfg,
    ) -> Vec<String> {
        let Some(job) = job else {
            return vec![];
        };
        if !self.subscribed || self.workers.is_empty() {
            self.router.record(path, job);
            return vec![];
        }
        let started = self.router.current().is_some();
        let (_, send) = self.dispatch(engine, RouteEvent::Job(path, job), cfg);
        let Some(send) = send else {
            return vec![];
        };
        if send.switched || !started {
            self.report_route(engine, &self.worker_ids(), send.switched);
        }
        self.job_lines(&send, cfg)
    }

    /// A split or upstream port's session whose path closed or reopened
    /// under it (an upstream outage, a pool taking jobs again) moves now
    /// rather than at its next job event.
    fn reroute(&mut self, engine: &SharedEngine, cfg: &StratumCfg) -> Vec<String> {
        if self.serves == Serves::One(Path::Federation)
            || !self.subscribed
            || self.workers.is_empty()
        {
            return vec![];
        }
        let (_, Some(send)) = self.dispatch(engine, RouteEvent::Tick, cfg) else {
            return vec![];
        };
        self.report_route(engine, &self.worker_ids(), send.switched);
        self.job_lines(&send, cfg)
    }
}

/// Render a [`NotifyDecision`] as SV1 JSON-RPC lines.
fn render_sv1_notify(dec: &NotifyDecision) -> Vec<String> {
    let mut out = Vec::with_capacity(3);
    if let Some(mask) = dec.version_mask_changed {
        out.push(line(json!({
            "id": null,
            "method": "mining.set_version_mask",
            "params": [format!("{mask:08x}")],
        })));
    }
    if let Some(d) = dec.diff_changed {
        out.push(diff_line(d));
    }
    out.push(notify_line(&dec.job, &dec.sent_id, dec.clean));
    out
}

fn line(v: Value) -> String {
    let mut s = v.to_string();
    s.push('\n');
    s
}

/// `n` as job `id`, with the router's `clean_jobs`.
fn notify_line(n: &JobNotify, id: &str, clean: bool) -> String {
    let mut params = n.params();
    params[0] = json!(id);
    params[8] = json!(clean);
    line(json!({ "id": null, "method": "mining.notify", "params": params }))
}

fn diff_line(d: f64) -> String {
    line(json!({ "id": null, "method": "mining.set_difficulty", "params": [d] }))
}

fn err(id: &Value, code: i64, msg: &str) -> String {
    line(json!({ "id": id, "result": null, "error": [code, msg, null] }))
}

fn ok(id: &Value, result: Value) -> String {
    line(json!({ "id": id, "result": result, "error": null }))
}

fn hex_u32(v: &Value) -> Option<u32> {
    u32::from_str_radix(v.as_str()?, 16).ok()
}

async fn status_changed(
    rx: &mut Option<watch::Receiver<crate::accounts::AccountSignal>>,
) -> Result<(), watch::error::RecvError> {
    match rx {
        Some(r) => r.changed().await,
        None => std::future::pending().await,
    }
}

async fn handle(
    sock: TcpStream,
    peer_ip: IpAddr,
    mut s: Session,
    engine: SharedEngine,
    cfg: StratumCfg,
    mut feeds: Feeds,
    batcher: ShareBatcher,
) -> std::io::Result<()> {
    let res = session_loop(sock, peer_ip, &mut s, &engine, &cfg, &mut feeds, &batcher).await;
    if !s.workers.is_empty() {
        engine.lock().unwrap().end_route(s.id(), &s.worker_ids());
    }
    // Unregistered at the pool before the slot is freed: `Registration`
    // drops before `En1Slot`.
    drop(s);
    res
}

/// The next line from `r`, without its newline; `None` at the end of the
/// stream. A line longer than [`MAX_LINE`] is an error, found before more
/// than that is held. Cancel safe: what a cancelled read took stays in
/// `buf`, and the next call goes on from it.
async fn read_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<Vec<u8>>> {
    let room = (MAX_LINE + 1).saturating_sub(buf.len()) as u64;
    (&mut *r).take(room).read_until(b'\n', buf).await?;
    if buf.last() == Some(&b'\n') {
        let mut l = std::mem::take(buf);
        l.pop();
        return Ok(Some(l));
    }
    if buf.len() > MAX_LINE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("a line longer than {MAX_LINE} bytes"),
        ));
    }
    // No newline and room left: the stream ended.
    Ok(None)
}

async fn session_loop(
    sock: TcpStream,
    peer_ip: IpAddr,
    s: &mut Session,
    engine: &SharedEngine,
    cfg: &StratumCfg,
    feeds: &mut Feeds,
    batcher: &ShareBatcher,
) -> std::io::Result<()> {
    let (r, mut w) = sock.into_split();
    let mut r = BufReader::new(r);
    let mut buf = Vec::new();
    let opened = Instant::now();
    let mut idle = tokio::time::interval(Duration::from_secs(5));
    for path in [Path::Federation, Path::Upstream] {
        if let Some(job) = feeds.get(path).and_then(|f| f.borrow().clone()) {
            s.router.record(path, job);
        }
    }
    loop {
        let out = tokio::select! {
            l = read_line(&mut r, &mut buf) => {
                let Some(l) = l? else { return Ok(()) };
                let Ok(req) = serde_json::from_slice::<Value>(&l) else { continue };
                handle_request(&req, peer_ip, s, engine, cfg, feeds, batcher).await
            }
            _ = evicted(&s.slot) => {
                tracing::debug!(session = %format!("{:08x}", s.id()), "closing a stratum session: its place went to a new connection");
                return Ok(());
            }
            ch = changed(&mut feeds.federation) => {
                if ch.is_err() { return Ok(()); }
                let job = feeds.get(Path::Federation).and_then(|f| f.borrow().clone());
                s.on_feed(Path::Federation, job, engine, cfg)
            }
            ch = changed(&mut feeds.upstream) => {
                if ch.is_err() {
                    if s.account_id.is_some() {
                        // M3: if the pool refused this account on reconnect, disconnect
                        // so the miner reconnects and sees error 24 instead of silently
                        // mining the federation without an active account.
                        let refused = s.account_status.as_ref().is_some_and(|rx| {
                            matches!(*rx.borrow(), crate::accounts::AccountSignal::Refused(_))
                        });
                        if refused {
                            tracing::debug!(
                                session = %format!("{:08x}", s.id()),
                                "closing stratum session: upstream account refused by pool"
                            );
                            return Ok(());
                        }
                        feeds.upstream = None;
                        s.reroute(engine, cfg)
                    } else {
                        return Ok(());
                    }
                } else {
                    let job = feeds.get(Path::Upstream).and_then(|f| f.borrow().clone());
                    s.on_feed(Path::Upstream, job, engine, cfg)
                }
            }
            st = status_changed(&mut s.account_status) => {
                let refused = s.account_status.as_ref().is_some_and(|rx| {
                    matches!(*rx.borrow(), crate::accounts::AccountSignal::Refused(_))
                });
                if refused {
                    tracing::debug!(
                        session = %format!("{:08x}", s.id()),
                        "closing stratum session: upstream account refused by pool"
                    );
                    return Ok(());
                }
                if st.is_err() {
                    s.account_status = None;
                }
                s.reroute(engine, cfg)
            }
            _ = idle.tick() => {
                if let Some(why) = s.expired(cfg, opened) {
                    tracing::debug!(session = %format!("{:08x}", s.id()), "closing a stratum session: {why}");
                    return Ok(());
                }
                let mut out = s.reroute(engine, cfg);
                if out.is_empty() && s.subscribed && !s.workers.is_empty() && s.vardiff(cfg, true).is_some() {
                    out.extend(s.renotify());
                    // A slow miner is quiet while vardiff finds its pace.
                    s.heard = Instant::now();
                }
                out
            }
        };
        if out.is_empty() {
            continue;
        }
        let bytes = out.concat();
        match tokio::time::timeout(WRITE_TIMEOUT, w.write_all(bytes.as_bytes())).await {
            Ok(r) => r?,
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the client stopped reading",
                ))
            }
        }
    }
}

async fn handle_request(
    req: &Value,
    peer_ip: IpAddr,
    s: &mut Session,
    engine: &SharedEngine,
    cfg: &StratumCfg,
    feeds: &mut Feeds,
    batcher: &ShareBatcher,
) -> Vec<String> {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req
        .get("params")
        .and_then(|p| p.as_array())
        .cloned()
        .unwrap_or_default();
    match method {
        "mining.subscribe" => {
            s.subscribed = true;
            vec![ok(
                &id,
                json!([
                    [["mining.set_difficulty", "1"], ["mining.notify", "1"]],
                    hex::encode(s.en1),
                    EXTRANONCE2_SIZE
                ]),
            )]
        }
        "mining.configure" => {
            let mut result = json!({});
            let wants_vr = params
                .first()
                .and_then(|e| e.as_array())
                .is_some_and(|a| a.iter().any(|x| x == "version-rolling"));
            if wants_vr {
                if cfg.version_rolling_enabled() {
                    let requested = params
                        .get(1)
                        .and_then(|o| o.get("version-rolling.mask"))
                        .and_then(hex_u32)
                        .unwrap_or(VERSION_ROLLING_MASK);
                    s.version_mask = requested & VERSION_ROLLING_MASK;
                    s.announced_mask = s.version_mask;
                    result["version-rolling"] = json!(true);
                    result["version-rolling.mask"] = json!(format!("{:08x}", s.version_mask));
                } else {
                    result["version-rolling"] = json!(false);
                }
            }
            vec![ok(&id, result)]
        }
        "mining.authorize" => authorize(&id, &params, peer_ip, s, engine, cfg, feeds).await,
        "mining.extranonce.subscribe" | "mining.suggest_difficulty" | "mining.suggest_target" => {
            vec![ok(&id, json!(true))]
        }
        "mining.submit" => submit(&id, &params, s, cfg, batcher).await,
        _ => vec![err(&id, 20, "unknown method")],
    }
}

/// `mining.authorize`: the password's split and optional `upstream=<pool_user>`
/// ([`split::parse_password`]), which must match the connection's if it has
/// one, then the username.
async fn authorize(
    id: &Value,
    params: &[Value],
    peer_ip: IpAddr,
    s: &mut Session,
    engine: &SharedEngine,
    cfg: &StratumCfg,
    feeds: &mut Feeds,
) -> Vec<String> {
    // An upstream-capable port requires a recycled 16-bit En1Slot (`0x0001..=0xFFFE`):
    // an overflow extranonce1 (`0x0001xxxx`) cannot register with an SV1 `btcagent`
    // pool and would have its upstream shares dropped while the hub owes FPPS.
    if s.serves.has(Path::Upstream) && s.sid().is_none() {
        return vec![err(
            id,
            24,
            "upstream session capacity exhausted: try again later",
        )];
    }
    let user = params.first().and_then(|u| u.as_str()).unwrap_or("");
    let password = params.get(1).and_then(|p| p.as_str()).unwrap_or("");
    let (default, auto_offered, accounts_enabled) = {
        let e = engine.lock().unwrap();
        (
            e.default_split(),
            e.auto_available(),
            e.cfg
                .upstream
                .as_ref()
                .is_some_and(|u| u.allow_miner_accounts),
        )
    };
    let route = match split::parse_password(password, s.serves, default) {
        Ok(x) => x,
        Err(e) => return vec![err(id, 24, &e)],
    };
    let split = route.split;
    // `split=auto` follows the share chain (TDR 06 §5.4): a hub that cannot
    // read it, or publishes no terms for it, does not offer it.
    if split == Split::Auto && s.serves == Serves::Both && !auto_offered {
        return vec![err(
            id,
            24,
            "split=auto is not offered on this hub (it needs [upstream] terms and the node's \
             read API); use split=<0..100>",
        )];
    }
    if route.account.is_some() && !accounts_enabled {
        return vec![err(
            id,
            24,
            "miner pool accounts are not available on this hub; use x",
        )];
    }
    // SV1 sends one job stream per connection (TDR 06 §5.3, step 7): a second
    // worker must name the same split AND the same upstream account.
    if let Some(have) = s.split.filter(|h| *h != split) {
        return vec![err(
            id,
            24,
            &format!(
                "this connection mines split={}; a worker with split={} needs a connection \
                 of its own",
                have.label(),
                split.label()
            ),
        )];
    }
    if !s.workers.is_empty() && s.account_user != route.account {
        return vec![err(
            id,
            24,
            "this connection mines a different upstream account; open a connection of its own",
        )];
    }
    let new_worker = !s.workers.contains_key(user);
    let cap = cfg.max_workers_per_session as usize;
    if cap > 0 && s.workers.len() >= cap && new_worker {
        return vec![err(
            id,
            24,
            &format!("this connection has {cap} workers, the most it may: open another"),
        )];
    }
    // Only resolved: an address is bound with its first accepted share, so
    // a name that never mines leaves nothing behind (`Engine::submit_as`).
    let resolved = engine.lock().unwrap().resolve_username(user);
    let u = match resolved {
        Ok(u) => u,
        Err(e) => return vec![err(id, 24, &e)],
    };
    if route.account.is_none() && s.serves.has(Path::Upstream) {
        let refused = engine
            .lock()
            .unwrap()
            .operator_refusal(&u.miner, peer_ip, split);
        if let Some(why) = refused {
            return vec![err(id, 24, &why)];
        }
    }
    // A connection's first worker is its own; the rest come from the
    // listener's pool.
    if new_worker && !s.workers.is_empty() && s.slot.as_ref().is_some_and(|a| !a.add_worker()) {
        return vec![err(
            id,
            24,
            "this port's connections have as many workers as it takes: try again later",
        )];
    }
    let first = s.workers.is_empty();
    // Arrangement 2 (`upstream=<pool_user>`): acquire the account's isolated
    // upstream link and wait off the engine lock up to `miner_account_open_secs`.
    if first {
        if let Some(pool_user) = route.account.clone() {
            let acq = match crate::accounts::acquire_and_wait(engine, peer_ip, u.miner, &pool_user)
                .await
            {
                Ok(a) => a,
                Err(e) => return vec![err(id, 24, &e)],
            };
            s.account_user = Some(pool_user);
            s.account_id = Some(acq.account_id);
            s.account_guard = Some(acq.guard);
            s.account_status = Some(acq.status_rx);
            // Replace the hub's arrangement-1 upstream feed with this account's own.
            s.router.clear_path(Path::Upstream);
            if let Some(job) = acq.feed_rx.borrow().clone() {
                s.router.record(Path::Upstream, job);
            }
            feeds.upstream = Some(acq.feed_rx);
        }
    }
    let Some(floor) = engine.lock().unwrap().open_worker(
        s.id(),
        peer_ip,
        u.miner,
        split,
        s.account_id,
        cfg.vardiff_target_secs,
        s.serves == Serves::Both,
    ) else {
        return vec![err(id, 24, "one split per miner and account per UTC day")];
    };
    s.diff = s.clamp(s.diff.max(floor), cfg);
    let worker = vec![(u.miner, u.worker.clone())];
    s.workers.insert(user.to_string(), u);
    // The session's first worker: an arrangement-1 SV1 pool's `btcagent` mode
    // registers it under its session id alone (arrangement 2 uses plain SV1).
    if first && s.serves.has(Path::Upstream) && s.account_id.is_none() {
        if let Some(sid) = s.sid() {
            engine.lock().unwrap().downstream_session_opened(sid);
            s.registered = Some(Registration {
                engine: engine.clone(),
                sid,
            });
        }
    }
    s.split = Some(split);
    s.bps = engine.lock().unwrap().split_bps(split);
    let mut out = vec![ok(id, json!(true))];
    // A worker is told the difficulty, whatever the miner was told before.
    s.announced = None;
    match s.router.sent().cloned() {
        // A further worker on the connection: the current job again.
        Some(job) => {
            out.extend(s.notify(&job, false));
            s.report_route(engine, &worker, false);
        }
        None => match s.dispatch(engine, RouteEvent::Start, cfg).1 {
            Some(send) => {
                s.set_job_bounds(&send, cfg);
                out.extend(s.notify(&send.job, send.clean));
                s.report_route(engine, &worker, false);
            }
            None => {
                let d = s.diff;
                out.push(s.announce(d));
            }
        },
    }
    out
}

async fn submit(
    id: &Value,
    params: &[Value],
    s: &mut Session,
    cfg: &StratumCfg,
    batcher: &ShareBatcher,
) -> Vec<String> {
    let user = params.first().and_then(|v| v.as_str()).unwrap_or("");
    let Some(who) = s.workers.get(user).cloned() else {
        return vec![err(id, 24, "Unauthorized worker")];
    };
    let parsed = (|| {
        let job_id = params.get(1)?.as_str()?;
        let en2 = hex::decode(params.get(2)?.as_str()?).ok()?;
        let ntime = hex_u32(params.get(3)?)?;
        let nonce = hex_u32(params.get(4)?)?;
        let vbits = params.get(5).and_then(hex_u32);
        Some((job_id, en2, ntime, nonce, vbits))
    })();
    let Some((job_id, en2, ntime, nonce, vbits)) = parsed else {
        return vec![err(id, 20, "malformed submit")];
    };
    // A share names a job this session sent, and is credited at the
    // difficulty of its header space: a job it never sent (another path's,
    // on a port that does not serve it) is not found.
    let credited = s.credit(job_id);
    // The mask announced with the job the share names: a pool's may be
    // narrower than the negotiated one.
    let mask = s.sent_notify(job_id).map_or(s.version_mask, |(_, m)| m);
    let urgent = s.sent_notify(job_id).is_some_and(|(n, m)| {
        is_urgent_share_at(n, s.job_ceiling(n), &s.en1, &en2, ntime, nonce, vbits, m)
    });
    let sends_of = match credited {
        Some((job, _)) => s.sends_of(job),
        None => format!("not among the {} ids it keeps", s.sent.len()),
    };
    let (dummy_tx, _) = oneshot::channel();
    let req = PendingSubmit {
        who,
        named_job_id: job_id.to_string(),
        credited,
        sends_of,
        current_job_id: s.router.sent().map(|n| n.job_id.clone()),
        current_path: s.router.current().unwrap_or(Path::Federation),
        extranonce1: s.en1.to_vec(),
        extranonce2: en2,
        ntime,
        nonce,
        vbits,
        version_mask: mask,
        urgent,
        reply: dummy_tx,
    };
    let res = batcher.submit(req).await;
    match res {
        Ok(_) => {
            let diff = credited.map_or(s.diff, |(_, d)| d);
            s.window_shares += 1;
            s.window_work += diff;
            s.last_share = Instant::now();
            s.heard = s.last_share;
            if let Some(slot) = &s.slot {
                slot.shared();
            }
            let mut out = vec![ok(id, json!(true))];
            if s.vardiff(cfg, false).is_some() {
                out.extend(s.renotify());
            }
            out
        }
        Err(e) => {
            let (c, m) = e.stratum();
            vec![err(id, c, &m)]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{notify_line, Session};
    use crate::config::StratumCfg;
    use crate::engine::JobNotify;
    use crate::split::{Router, Send, Serves};
    use hubledger::types::Path;
    use serde_json::Value;
    use std::sync::Arc;

    /// `n` shares in the window at the session's difficulty, at once.
    fn busy(s: &mut Session, n: u32) {
        s.window_shares = n;
        s.window_work = n as f64 * s.diff;
    }

    /// Work from the node is never mined above the share chain difficulty, so
    /// a share is credited no more than the share chain pays for it.
    #[test]
    fn session_difficulty_stays_under_the_jobs_ceiling() {
        let cfg = StratumCfg {
            start_difficulty: 1024.0,
            min_difficulty: 1.0,
            max_difficulty: 0.0,
            ..StratumCfg::default()
        };
        let mut s = Session::new(1, &cfg);
        assert_eq!(s.set_ceiling(None, &cfg), None);
        assert_eq!(s.set_ceiling(Some(100.0), &cfg), Some(100.0));
        assert_eq!(s.diff, 100.0);
        // Vardiff wants 4x; the ceiling holds it, so nothing changes.
        busy(&mut s, 64);
        assert_eq!(s.vardiff(&cfg, false), None);
        assert_eq!(s.diff, 100.0);
        // A higher ceiling lifts the cap without raising the difficulty itself.
        assert_eq!(s.set_ceiling(Some(5000.0), &cfg), None);
        assert_eq!(s.diff, 100.0);
    }

    /// A ceiling below the port's floor holds the session at the floor: the
    /// miner is never sent a difficulty its port does not allow (an upstream
    /// pool's channel left idle, lab 2026-10-31).
    #[test]
    fn the_ports_floor_holds_below_the_jobs_ceiling() {
        let cfg = StratumCfg {
            start_difficulty: 1024.0,
            min_difficulty: 16.0,
            max_difficulty: 0.0,
            ..StratumCfg::default()
        };
        let mut s = Session::new(1, &cfg);
        assert_eq!(s.set_ceiling(Some(1.0 / 65536.0), &cfg), Some(16.0));
        assert_eq!(s.diff, 16.0);
        // Vardiff can neither raise it past the ceiling nor lower it past the floor.
        busy(&mut s, 64);
        assert_eq!(s.vardiff(&cfg, false), None);
        assert_eq!(s.vardiff(&cfg, true), None);
        assert_eq!(s.diff, 16.0);
        // The pool's new target lifts the ceiling, and vardiff follows.
        assert_eq!(s.set_ceiling(Some(100_000.0), &cfg), None);
        busy(&mut s, 64);
        assert_eq!(s.vardiff(&cfg, false), Some(64.0));
    }

    /// A job whose header space is its id's: each id another space.
    fn job(id: &str, max_difficulty: Option<f64>) -> Arc<JobNotify> {
        let space = id
            .bytes()
            .fold(7u64, |h, b| h.wrapping_mul(31) ^ u64::from(b));
        spaced(id, space, max_difficulty)
    }

    fn spaced(id: &str, space: u64, max_difficulty: Option<f64>) -> Arc<JobNotify> {
        Arc::new(JobNotify {
            job_id: id.into(),
            prevhash: "00".repeat(32),
            coinb1: String::new(),
            coinb2: String::new(),
            branch: vec![],
            version: "20000000".into(),
            nbits: "1d00ffff".into(),
            ntime: "00000000".into(),
            clean: true,
            max_difficulty,
            space,
            version_mask: None,
            session_ceilings: None,
        })
    }

    fn method(line: &str) -> (String, Value) {
        let v: Value = serde_json::from_str(line).unwrap();
        (
            v["method"].as_str().unwrap().to_string(),
            v["params"].clone(),
        )
    }

    /// TDR 06 §5.3: one session difficulty, capped by the ceiling of the
    /// job's path. A switch to the federation (node work, ceiling 100) sends
    /// `mining.set_difficulty` before the notify; a switch to the upstream
    /// path (no ceiling) lifts the cap for vardiff without raising the
    /// difficulty itself; switches go out unclean.
    #[test]
    fn a_split_session_takes_the_ceiling_of_each_jobs_path() {
        let cfg = StratumCfg {
            path: "split".into(),
            start_difficulty: 1024.0,
            min_difficulty: 1.0,
            max_difficulty: 0.0,
            ..StratumCfg::default()
        };
        let mut s = Session::new(1, &cfg);
        // As `mining.authorize` left it.
        s.announced = Some(1024.0);
        assert_eq!(s.serves, Serves::Both);
        let mut r = Router::new(Serves::Both);
        r.record(Path::Federation, job("f1", Some(100.0)));
        r.record(Path::Upstream, job("u1", None));
        // Upstream first, at the session's own difficulty.
        let up = r.start(5000, [0, 0]).unwrap();
        assert_eq!(up.path, Path::Upstream);
        let out = s.job_lines(&up, &cfg);
        assert_eq!(out.len(), 1);
        assert_eq!(method(&out[0]).0, "mining.notify");
        assert_eq!(s.diff, 1024.0);
        // Federation: the ceiling lowers the difficulty, announced first.
        let fed = r
            .on_job(Path::Federation, job("f2", Some(100.0)), 5000, [0, 10])
            .unwrap();
        assert!(fed.switched && !fed.clean);
        let out = s.job_lines(&fed, &cfg);
        assert_eq!(
            method(&out[0]),
            ("mining.set_difficulty".into(), serde_json::json!([100.0]))
        );
        let (m, p) = method(&out[1]);
        assert_eq!(
            (m.as_str(), p[0].as_str(), &p[8]),
            ("mining.notify", Some("f2"), &Value::Bool(false))
        );
        // Shares in flight on the upstream job count at the difficulty it
        // went out at; those on the federation job at its own.
        assert_eq!(s.diff, 100.0);
        assert_eq!(s.credit("u1").map(|c| c.1), Some(1024.0));
        assert_eq!(s.credit("f2").map(|c| c.1), Some(100.0));
        busy(&mut s, 64);
        assert_eq!(
            s.vardiff(&cfg, false),
            None,
            "the federation's ceiling holds"
        );
        // Back upstream: no ceiling, the difficulty stays until vardiff moves it.
        let up = r
            .on_job(Path::Upstream, job("u2", None), 5000, [10, 0])
            .unwrap();
        assert_eq!(up.path, Path::Upstream);
        let out = s.job_lines(&up, &cfg);
        assert_eq!(out.len(), 1);
        assert_eq!(s.diff, 100.0);
        busy(&mut s, 64);
        assert!(
            s.vardiff(&cfg, false).unwrap() > 100.0,
            "vardiff may rise upstream"
        );
    }

    #[test]
    fn sv1_reserves_only_the_sent_job() {
        use super::RouteEvent;
        use crate::engine::split_auto::test_engine;
        use crate::split::Split;
        let clock = hubledger::util::Clock::starting_at(20400 * 86_400_000);
        let engine = Arc::new(std::sync::Mutex::new(test_engine(
            clock.clone(),
            Default::default(),
        )));
        let cfg = StratumCfg {
            path: "split".into(),
            ..Default::default()
        };
        let mut s = Session::new(1, &cfg);
        let split = Split::Fixed(9000);
        let miner = hubledger::Key32([1; 32]);
        s.subscribed = true;
        s.split = Some(split);
        s.workers.insert(
            "worker".into(),
            crate::engine::Username {
                miner,
                worker: "worker".into(),
                address_script: None,
            },
        );
        engine
            .lock()
            .unwrap()
            .open_worker(
                s.id(),
                "127.0.0.1".parse().unwrap(),
                miner,
                split,
                None,
                1,
                true,
            )
            .unwrap();
        s.router.record(Path::Federation, job("only", None));
        let sent = s.dispatch(&engine, RouteEvent::Start, &cfg).1.unwrap();
        let reservation = || engine.lock().unwrap().reservation(1);
        let first = reservation().unwrap();
        assert_eq!(sent.path, Path::Federation);
        assert_eq!(first.1, sent.path);
        clock.advance_ms(100);
        assert!(s.reroute(&engine, &cfg).is_empty());
        assert_eq!(first, reservation().unwrap());
        assert!(!s
            .on_feed(Path::Upstream, Some(job("new", None)), &engine, &cfg)
            .is_empty());
        assert_eq!(Some(reservation().unwrap().1), s.router.current());
        assert!(reservation().unwrap().0 > first.0);
        engine.lock().unwrap().end_route(s.id(), &[]);
        assert!(reservation().is_none());
    }

    /// TDR 06 §5.4: a split session's `split=auto` routes at the day's
    /// value, read anew on each route: the floor before any day is computed,
    /// then `1 − f_t`, and carrying `1 − f_{t−1}` across midnight while the
    /// new day is pending.
    #[test]
    fn a_split_session_routes_auto_by_the_days_value() {
        use crate::engine::split_auto::test_engine;
        use crate::split::Split;
        use hubledger::split_auto::AutoDay;
        let day = 20_400u64;
        let clock = hubledger::util::Clock::starting_at(day * 86_400_000 + 3_600_000);
        let engine = std::sync::Arc::new(std::sync::Mutex::new(test_engine(
            clock.clone(),
            Default::default(),
        )));
        let cfg = StratumCfg {
            path: "split".into(),
            ..StratumCfg::default()
        };
        let mut s = Session::new(1, &cfg);
        s.split = Some(Split::Auto);
        assert_eq!(s.route(&engine), (9_000, [0, 0]), "the floor, 10%");
        {
            let mut e = engine.lock().unwrap();
            let plan = e.auto_plan().unwrap();
            let value = AutoDay {
                day,
                from_day: day - 2,
                params: plan.params,
                lo: 0,
                hi: 0,
                shares: 1,
                left_out: 0,
                first: None,
                last: None,
                mean_q64: None,
                expected_milli: None,
                f_bps: 2_500,
                upstream_bps: 7_500,
            };
            e.apply_auto(&plan, Ok(Some(value)));
        }
        assert_eq!(s.route(&engine).0, 7_500);
        assert_eq!(s.bps, 7_500);
        // A fixed split is its own whatever the day.
        let mut fixed = Session::new(2, &cfg);
        fixed.split = Some(Split::Fixed(5_000));
        assert_eq!(fixed.route(&engine).0, 5_000);
        clock.advance_ms(86_400_000);
        assert_eq!(
            s.route(&engine).0,
            9_000,
            "a new day starts at the floor while pending"
        );
    }

    #[test]
    fn notify_carries_the_routers_clean_flag() {
        let j = job("a", None);
        let send = Send {
            job: j.clone(),
            path: Path::Upstream,
            clean: false,
            switched: true,
        };
        let (_, p) = method(&notify_line(&send.job, "a", send.clean));
        assert_eq!(p[8], Value::Bool(false));
        assert_eq!(p[0], "a");
        let (_, p) = method(&notify_line(&j, "a", true));
        assert_eq!(p[8], Value::Bool(true));
    }

    /// A session credits one header space at one difficulty, whichever of
    /// its ids a share names. A space goes out at the session's difficulty
    /// the first time; a rise leaves it as it is, for the next space to take;
    /// a fall lowers it, under a new id so the miner takes it at once, and
    /// every earlier id of the space with it. Two engine jobs with one space
    /// are one. Ids are unique within the session.
    #[test]
    fn a_header_space_has_one_difficulty() {
        let cfg = StratumCfg::default();
        let mut s = Session::new(1, &cfg);
        s.diff = 4.0;
        let a = job("2a", None);
        let lines =
            |out: Vec<String>| -> Vec<(String, Value)> { out.iter().map(|l| method(l)).collect() };
        let id = |out: Vec<String>| {
            method(out.last().unwrap()).1[0]
                .as_str()
                .unwrap()
                .to_string()
        };
        let set = |d: f64| ("mining.set_difficulty".to_string(), serde_json::json!([d]));
        let out = lines(s.notify(&a, true));
        assert_eq!(out[0], set(4.0));
        assert_eq!(out[1].1[0], "2a");
        assert_eq!(s.notify(&a, false).len(), 1, "told already");
        // A rise: the space keeps its difficulty, under its id, and the
        // current job is not sent again for it.
        s.diff = 16.0;
        s.router.record(Path::Federation, a.clone());
        s.router.start(0, [0, 0]).unwrap();
        assert!(s.renotify().is_empty(), "a rise waits");
        assert_eq!(id(s.notify(&a, false)), "2a");
        assert_eq!(s.credit("2a"), Some((0x2a, 4.0)));
        // Another space takes it; one more engine job in the first space
        // does not.
        let out = lines(s.notify(&job("2b", None), false));
        assert_eq!(out[0], set(16.0));
        let twin = spaced("2c", a.space, None);
        let out = lines(s.notify(&twin, false));
        assert_eq!(out[0], set(4.0));
        assert_eq!(out[1].1[0], "2c");
        assert_eq!(s.credit("2b"), Some((0x2b, 16.0)));
        assert_eq!(s.credit("2c"), Some((0x2c, 4.0)));
        // A fall goes out at once, the current job under a new id, and the
        // whole space falls: every id of it credits the lower difficulty.
        s.diff = 2.0;
        let out = lines(s.renotify());
        assert_eq!(out[0], set(2.0));
        let a2 = out[1].1[0].as_str().unwrap().to_string();
        assert_eq!(a2, "2a0001");
        for i in ["2a", a2.as_str()] {
            assert_eq!(s.credit(i), Some((0x2a, 2.0)), "{i}");
        }
        assert_eq!(s.credit("2c"), Some((0x2c, 2.0)));
        assert_eq!(
            s.credit("2b"),
            Some((0x2b, 16.0)),
            "another space keeps its own"
        );
        assert!(s.renotify().is_empty(), "sent at it already");
        // Back up: the space stays down.
        s.diff = 8.0;
        assert_eq!(id(s.notify(&a, false)), a2);
        assert_eq!(s.credit("2a"), Some((0x2a, 2.0)));
        // The engine's job 0x2a0001 is another job: it gets an id of its own.
        let b = job("2a0001", None);
        assert_ne!(id(s.notify(&b, false)), a2);
        assert_eq!(s.credit("2d"), None);
        // The oldest ids go first, and a space with its last one.
        for n in 0..super::SENT_KEPT as u64 {
            s.notify(&job(&format!("{:x}", 0x1000 + n), None), false);
        }
        assert_eq!(s.credit(&a2), None);
        assert!(!s.spaces.contains_key(&a.space));
        assert_eq!(s.sent.len(), super::SENT_KEPT);
        assert_eq!(s.spaces.len(), super::SENT_KEPT);
    }

    /// Vardiff goes by the work credited, not the shares: those credited
    /// below the session's difficulty while a rise waits for a new space do
    /// not raise it again.
    #[test]
    fn vardiff_counts_the_work_credited() {
        let cfg = StratumCfg {
            start_difficulty: 16.0,
            min_difficulty: 1.0,
            vardiff_target_secs: 15,
            ..StratumCfg::default()
        };
        let mut s = Session::new(1, &cfg);
        busy(&mut s, 64);
        assert_eq!(s.vardiff(&cfg, false), Some(64.0));
        // Then 16 shares a minute, still credited at 16: 64 is right.
        s.window_shares = 16;
        s.window_work = 16.0 * 16.0;
        s.window_start = std::time::Instant::now() - std::time::Duration::from_secs(60);
        assert_eq!(s.vardiff(&cfg, false), None);
        assert_eq!(s.diff, 64.0);
    }

    /// A line past the limit closes the session before more than the limit is
    /// held; lines below it, split across reads, come out whole.
    #[tokio::test]
    async fn lines_are_read_up_to_a_limit() {
        use super::{read_line, MAX_LINE};
        use tokio::io::AsyncWriteExt;
        let (mut tx, rx) = tokio::io::duplex(1024);
        let mut r = tokio::io::BufReader::new(rx);
        let mut buf = Vec::new();
        tx.write_all(b"{\"id\":1}\n{\"id\"").await.unwrap();
        assert_eq!(
            read_line(&mut r, &mut buf).await.unwrap().unwrap(),
            b"{\"id\":1}"
        );
        tx.write_all(b":2}\n").await.unwrap();
        assert_eq!(
            read_line(&mut r, &mut buf).await.unwrap().unwrap(),
            b"{\"id\":2}"
        );
        let w = tokio::spawn(async move {
            let junk = vec![b'x'; 4096];
            // The reader stops reading, so the writer stalls or fails.
            for _ in 0..1024 {
                if tx.write_all(&junk).await.is_err() {
                    break;
                }
            }
        });
        let e = read_line(&mut r, &mut buf).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        assert!(buf.len() <= MAX_LINE + 1);
        drop(r);
        w.await.unwrap();
        // A stream that ends mid-line ends the session.
        let (mut tx, rx) = tokio::io::duplex(64);
        tx.write_all(b"{\"id\"").await.unwrap();
        drop(tx);
        let mut r = tokio::io::BufReader::new(rx);
        let mut buf = Vec::new();
        assert!(read_line(&mut r, &mut buf).await.unwrap().is_none());
    }

    /// The caps on a listener's connections: per address, an IPv6 /64 as one
    /// address, refused; in all, a new one takes the place of the one longest
    /// without an accepted share, one with none first. A closed connection
    /// frees its place, and the workers it took from the listener's pool.
    #[tokio::test]
    async fn connections_are_capped_in_all_and_per_address() {
        use super::Admission;
        let cfg = StratumCfg {
            max_sessions: 3,
            max_sessions_per_ip: 2,
            ..StratumCfg::default()
        };
        let adm = Admission::new(&cfg);
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let admit = |s: &str| adm.admit(ip(s)).map(|(a, _)| a);
        let closed = |a: &super::Admitted| {
            let a = a.close.clone();
            async move {
                tokio::time::timeout(std::time::Duration::from_millis(20), a.notified())
                    .await
                    .is_ok()
            }
        };
        let a1 = admit("10.0.0.1").unwrap();
        let a2 = admit("::ffff:10.0.0.1").unwrap();
        assert!(admit("10.0.0.1").is_none(), "two from one address");
        let b = admit("2001:db8::1").unwrap();
        // Full: a1 and b have had shares accepted, a2 none, so a2 goes.
        a1.shared();
        b.shared();
        let (c, evicted) = adm.admit(ip("10.0.0.2")).unwrap();
        assert!(evicted);
        assert!(closed(&a2).await, "the one with no share");
        assert!(!closed(&a1).await && !closed(&b).await);
        assert_eq!(adm.open(), 3);
        // Then the newest, c, which has none; with c sharing, the one whose
        // last share is oldest, a1.
        let d = admit("10.0.0.3").unwrap();
        assert!(closed(&c).await);
        d.shared();
        b.shared();
        let _e = admit("10.0.0.4").unwrap();
        assert!(closed(&a1).await);
        assert!(!closed(&b).await && !closed(&d).await);
        // An evicted connection's place is free already: dropping it frees
        // nothing more.
        drop((a1, a2, c));
        assert_eq!(adm.open(), 3);
        drop(b);
        assert_eq!(adm.open(), 2);
        let _b2 = admit("2001:db8::ffff:2").unwrap();
        let b3 = admit("2001:db8::3");
        assert!(b3.is_some(), "one /64 holds two");
        assert!(admit("2001:db8::4").is_none(), "but not three");
        // Workers past each connection's first come from a pool of four a place.
        let pool = Admission::new(&StratumCfg {
            max_sessions: 1,
            ..StratumCfg::default()
        });
        let (p, _) = pool.admit(ip("10.0.0.9")).unwrap();
        assert!((0..super::EXTRA_WORKERS_PER_SESSION).all(|_| p.add_worker()));
        assert!(!p.add_worker());
        drop(p);
        let (p, _) = pool.admit(ip("10.0.0.9")).unwrap();
        assert!(p.add_worker(), "a closed connection's workers go back");
        // No caps.
        let adm = Admission::new(&StratumCfg {
            max_sessions: 0,
            max_sessions_per_ip: 0,
            ..StratumCfg::default()
        });
        let all: Vec<_> = (0..100).map(|_| admit_any(&adm, ip("10.0.0.1"))).collect();
        assert_eq!(adm.open(), all.len());
        assert!(all.iter().all(|a| a.add_worker()));
    }

    fn admit_any(adm: &Arc<super::Admission>, ip: std::net::IpAddr) -> super::Admitted {
        adm.admit(ip).unwrap().0
    }

    /// Candidate Bitcoin blocks (`nbits`) and hub/pool shares (`max_difficulty`) are
    /// flagged urgent off the engine lock, and the group-commit batcher flushes them
    /// immediately without waiting for `group_commit_ms`.
    #[tokio::test]
    async fn urgent_shares_bypass_group_commit_coalescing() {
        use super::{is_urgent_share, run_share_batcher, PendingSubmit, ShareBatcher};
        use crate::engine::Username;
        use hubledger::btc::{self, TxOut};
        use hubledger::target::{from_compact, meets, target_from_difficulty, to_compact};
        use hubledger::Key32;
        use std::sync::Weak;
        use std::time::{Duration, Instant};

        let btc_bits = to_compact(target_from_difficulty(1.0 / 256.0));
        let prev_hash = [0x11u8; 32];
        let version = 0x2000_0000u32;
        let ntime = 1_760_000_000u32;
        let (coinb1, coinb2) = btc::coinbase_parts(
            100,
            &[TxOut {
                value: 5_000_000_000,
                script: vec![
                    0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
                    20,
                ],
            }],
        );
        let mut notify = JobNotify {
            job_id: "1".into(),
            prevhash: btc::stratum_prevhash(&prev_hash),
            coinb1: hex::encode(&coinb1),
            coinb2: hex::encode(&coinb2),
            branch: vec![],
            version: format!("{version:08x}"),
            nbits: format!("{btc_bits:08x}"),
            ntime: format!("{ntime:08x}"),
            clean: true,
            max_difficulty: None,
            space: 1,
            version_mask: None,
            session_ceilings: None,
        };
        let en1 = [1u8, 2, 3, 4];
        let en2 = [5u8, 6, 7, 8];

        let coinbase = btc::assemble_coinbase(&coinb1, &en1, &en2, &coinb2);
        let merkle_root = btc::merkle_root_from_branch(&btc::txid(&coinbase), &[]);
        let grind = |want: &dyn Fn(&[u8; 32]) -> bool| -> u32 {
            for nonce in 0..u32::MAX {
                let h = btc::Header {
                    version,
                    prev_hash,
                    merkle_root,
                    time: ntime,
                    bits: btc_bits,
                    nonce,
                }
                .hash();
                if want(&h) {
                    return nonce;
                }
            }
            unreachable!()
        };

        let btc_target = from_compact(btc_bits);
        let ceil_diff = 1.0 / 2048.0;
        let ceil_target = target_from_difficulty(ceil_diff);
        let normal_nonce = grind(&|h| !meets(h, ceil_target) && !meets(h, btc_target));
        let ceil_nonce = grind(&|h| meets(h, ceil_target) && !meets(h, btc_target));
        let block_nonce = grind(&|h| meets(h, btc_target));

        // Standalone job (no max_difficulty): only a Bitcoin block is urgent.
        assert!(!is_urgent_share(
            &notify,
            &en1,
            &en2,
            ntime,
            normal_nonce,
            None,
            0
        ));
        assert!(!is_urgent_share(
            &notify, &en1, &en2, ntime, ceil_nonce, None, 0
        ));
        assert!(is_urgent_share(
            &notify,
            &en1,
            &en2,
            ntime,
            block_nonce,
            None,
            0
        ));

        // Federated / SV2 job with max_difficulty: both ceiling shares and blocks are urgent.
        notify.max_difficulty = Some(ceil_diff);
        assert!(!is_urgent_share(
            &notify,
            &en1,
            &en2,
            ntime,
            normal_nonce,
            None,
            0
        ));
        assert!(is_urgent_share(
            &notify, &en1, &en2, ntime, ceil_nonce, None, 0
        ));
        assert!(is_urgent_share(
            &notify,
            &en1,
            &en2,
            ntime,
            block_nonce,
            None,
            0
        ));

        let mk_req = move |urgent: bool| {
            let (dummy_tx, _) = tokio::sync::oneshot::channel();
            PendingSubmit {
                who: Username {
                    miner: Key32([2; 32]),
                    worker: "rig".into(),
                    address_script: None,
                },
                named_job_id: "1".into(),
                credited: None,
                sends_of: String::new(),
                current_job_id: None,
                current_path: Path::Federation,
                extranonce1: en1.to_vec(),
                extranonce2: en2.to_vec(),
                ntime,
                nonce: 0,
                vbits: None,
                version_mask: 0,
                urgent,
                reply: dummy_tx,
            }
        };

        // 1) A single urgent submission flushes immediately (well under 200 ms).
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let batcher = ShareBatcher { tx };
        tokio::spawn(run_share_batcher(Weak::new(), rx, 200));
        let t0 = Instant::now();
        let _ = batcher.submit(mk_req(true)).await;
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "urgent share waited for coalescing window: {:?}",
            t0.elapsed()
        );

        // 2) An urgent submission arriving while a normal share is waiting wakes and flushes both.
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let batcher = ShareBatcher { tx };
        tokio::spawn(run_share_batcher(Weak::new(), rx, 200));
        let b1 = batcher.clone();
        let b2 = batcher.clone();
        let t1 = Instant::now();
        let normal_task = tokio::spawn(async move { b1.submit(mk_req(false)).await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let urgent_task = tokio::spawn(async move { b2.submit(mk_req(true)).await });
        let _ = normal_task.await.unwrap();
        let _ = urgent_task.await.unwrap();
        assert!(
            t1.elapsed() < Duration::from_millis(100),
            "urgent arrival did not break normal coalescing sleep: {:?}",
            t1.elapsed()
        );

        // 3) A lone normal submission waits out the 200 ms coalescing window.
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let batcher = ShareBatcher { tx };
        tokio::spawn(run_share_batcher(Weak::new(), rx, 200));
        let t2 = Instant::now();
        let _ = batcher.submit(mk_req(false)).await;
        assert!(
            t2.elapsed() >= Duration::from_millis(180),
            "normal share skipped coalescing window: {:?}",
            t2.elapsed()
        );
    }

    #[tokio::test]
    async fn sv1_authorize_refuses_overflow_en1_on_upstream_and_split_ports() {
        use crate::chain::{ChainBackend, Template};
        use crate::config::HubConfig;
        use crate::engine::Engine;
        use hubledger::btc::TxOut;
        use hubledger::hash::Hash32;
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::{Arc, Mutex};

        struct DummyChain;
        impl ChainBackend for DummyChain {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                anyhow::bail!("unused")
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                Ok((1, [0u8; 32]))
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                Ok(None)
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("unused")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                Ok(None)
            }
        }

        let hub_cfg = HubConfig::from_toml(
            r#"
            [identity]
            hub_nsec = "0000000000000000000000000000000000000000000000000000000000000003"
            payout_script = "0014751e76e8199196d454941c45d1b3a323f1433bd6"
            [[stratum]]
            listen = "127.0.0.1:3333"
            path = "split"
            [split]
            default = 50
            "#,
        )
        .unwrap();
        let key = hub_cfg.hub_key().unwrap();
        let engine = Arc::new(Mutex::new(
            Engine::new(hub_cfg, key, Arc::new(DummyChain), None, None).unwrap(),
        ));
        let addr = hubledger::btc::script_to_address(
            &hex::decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap(),
            "regtest",
        )
        .unwrap();
        let params = vec![
            serde_json::json!(format!("{addr}.rig1")),
            serde_json::json!("x"),
        ];

        // Overflow En1Slot (0x0001_0000, sid() == None) is refused on upstream and split ports.
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for path in ["upstream", "split"] {
            let cfg = StratumCfg {
                path: path.into(),
                ..StratumCfg::default()
            };
            let mut s = Session::new(0x0001_0000, &cfg);
            let mut feeds = super::Feeds {
                federation: None,
                upstream: None,
            };
            assert!(s.sid().is_none());
            let out = super::authorize(
                &serde_json::json!(1),
                &params,
                peer_ip,
                &mut s,
                &engine,
                &cfg,
                &mut feeds,
            )
            .await;
            let resp: Value = serde_json::from_str(&out[0]).unwrap();
            assert!(
                resp["error"].is_array()
                    && resp["error"][1]
                        .as_str()
                        .unwrap_or("")
                        .contains("capacity exhausted"),
                "{path} must refuse overflow En1Slot: {resp}"
            );
            assert!(s.workers.is_empty());
            assert!(s.registered.is_none());
        }

        // Federation-only port still accepts overflow En1Slot.
        let fed_cfg = StratumCfg {
            path: "federation".into(),
            ..StratumCfg::default()
        };
        let mut s = Session::new(0x0001_0000, &fed_cfg);
        let mut feeds = super::Feeds {
            federation: None,
            upstream: None,
        };
        let out = super::authorize(
            &serde_json::json!(1),
            &params,
            peer_ip,
            &mut s,
            &engine,
            &fed_cfg,
            &mut feeds,
        )
        .await;
        let resp: Value = serde_json::from_str(&out[0]).unwrap();
        assert_eq!(resp["result"], serde_json::json!(true), "{resp}");
    }

    #[test]
    fn slot_pool_reserves_u16_headroom_for_upstream_ports() {
        use super::{SlotPool, FIRST_SLOT, LAST_SLOT, TOTAL_U16_SLOTS, UPSTREAM_U16_RESERVE};
        let mut pool = SlotPool::new(FIRST_SLOT);
        let fed_cap = TOTAL_U16_SLOTS - UPSTREAM_U16_RESERVE;
        assert_eq!(pool.free_u16(), TOTAL_U16_SLOTS);

        // Federation-only allocations may draw u16 slots down to UPSTREAM_U16_RESERVE.
        let mut fed_slots = Vec::with_capacity(fed_cap);
        for _ in 0..fed_cap {
            let (en1, slot) = pool.alloc(false);
            assert!(slot.is_some());
            assert!(en1 >= u32::from(FIRST_SLOT) && en1 <= u32::from(LAST_SLOT));
            fed_slots.push(slot.unwrap());
        }
        assert_eq!(pool.free_u16(), UPSTREAM_U16_RESERVE);

        // Additional federation-only allocations switch immediately to overflow en1 (>= 0x0001_0000)
        // and never consume the reserved upstream headroom.
        for i in 0..32u32 {
            let (en1, slot) = pool.alloc(false);
            assert!(slot.is_none());
            assert_eq!(en1, 0x0001_0000 + i);
        }
        assert_eq!(pool.free_u16(), UPSTREAM_U16_RESERVE);

        // Upstream / split ports still receive all UPSTREAM_U16_RESERVE u16 slots.
        let mut up_slots = Vec::with_capacity(UPSTREAM_U16_RESERVE);
        for _ in 0..UPSTREAM_U16_RESERVE {
            let (en1, slot) = pool.alloc(true);
            assert!(slot.is_some());
            assert!(en1 >= u32::from(FIRST_SLOT) && en1 <= u32::from(LAST_SLOT));
            up_slots.push(slot.unwrap());
        }
        assert_eq!(pool.free_u16(), 0);

        // Past total exhaustion, upstream also overflows (refused by caller).
        let (en1, slot) = pool.alloc(true);
        assert!(slot.is_none());
        assert!(en1 >= 0x0001_0000);

        // Releasing a slot restores free_u16 accurately and lets upstream reclaim it.
        pool.set(up_slots.pop().unwrap(), false);
        assert_eq!(pool.free_u16(), 1);
        assert!(pool.alloc(false).1.is_none());
        assert!(pool.alloc(true).1.is_some());
        assert_eq!(pool.free_u16(), 0);
    }

    /// S1 regression: Arrangement 2 account `Upstream` jobs floor session
    /// difficulty at `pool_ceiling / 32` (respecting `min_difficulty` when
    /// `pool_ceiling >= min_difficulty`), so `pool_diff / local_diff <= 32`
    /// holds by construction while leaving Federation jobs unfloored.
    #[test]
    fn account_upstream_job_floors_difficulty_at_pool_ceiling_div_32() {
        let cfg = StratumCfg {
            path: "split".into(),
            start_difficulty: 16.0,
            min_difficulty: 1.0,
            max_difficulty: 0.0,
            ..StratumCfg::default()
        };
        let mut s = Session::new(1, &cfg);
        s.account_id = Some(hubledger::Key32([0x42; 32]));
        s.announced = Some(16.0);

        let mut r = Router::new(Serves::Both);
        r.record(Path::Federation, job("f1", None));
        r.record(Path::Upstream, job("u1", Some(32_768.0)));

        // Account upstream job with pool_diff = 32_768 -> floored at 1_024!
        let up = r.start(5_000, [0, 0]).unwrap();
        assert_eq!(up.path, Path::Upstream);
        let out = s.job_lines(&up, &cfg);
        assert_eq!(
            method(&out[0]),
            ("mining.set_difficulty".into(), serde_json::json!([1024.0]))
        );
        assert_eq!(s.diff, 1024.0);

        // Idle vardiff halving must NOT drop below the pool_ceiling / 32 floor.
        s.set_last_share_for_test(
            std::time::Instant::now()
                - std::time::Duration::from_secs(cfg.vardiff_target_secs * 10),
        );
        assert_eq!(s.vardiff(&cfg, true), None);
        assert_eq!(s.diff, 1024.0);

        // Switching back to Federation (unfloored) restores pre-floor difficulty 16.0!
        let fed = r
            .on_job(Path::Federation, job("f2", None), 5_000, [0, 10])
            .unwrap();
        assert_eq!(fed.path, Path::Federation);
        let out = s.job_lines(&fed, &cfg);
        assert_eq!(
            method(&out[0]),
            ("mining.set_difficulty".into(), serde_json::json!([16.0]))
        );
        assert_eq!(s.diff, 16.0);

        // Respects min_difficulty when pool_ceiling >= min_difficulty and pool_ceiling/32 < min_difficulty.
        let low_up = Send {
            path: Path::Upstream,
            job: job("u2", Some(16.0)),
            clean: false,
            switched: true,
        };
        s.diff = 0.5;
        s.set_job_bounds(&low_up, &cfg);
        assert_eq!(s.diff, 1.0);

        // Even when port max_difficulty < pool_ceiling / 32, account floor holds.
        let capped_cfg = StratumCfg {
            max_difficulty: 64.0,
            ..cfg
        };
        let high_up = Send {
            path: Path::Upstream,
            job: job("u3", Some(32_768.0)),
            clean: false,
            switched: true,
        };
        s.set_job_bounds(&high_up, &capped_cfg);
        assert_eq!(s.diff, 1024.0);
    }

    /// P-M6: `Session::dispatch` must apply the chosen job's path bounds
    /// (ceiling/floor) before computing the reservation quantum, so the
    /// reserved work reflects the difficulty actually sent to the miner.
    #[test]
    fn p_m6_dispatch_applies_job_bounds_before_reserving_quantum() {
        use super::RouteEvent;
        use crate::engine::split_auto::test_engine;
        use crate::split::Split;

        let clock = hubledger::util::Clock::starting_at(20400 * 86_400_000);
        let engine = Arc::new(std::sync::Mutex::new(test_engine(
            clock,
            Default::default(),
        )));
        let cfg = StratumCfg {
            path: "split".into(),
            start_difficulty: 1024.0,
            min_difficulty: 1.0,
            max_difficulty: 0.0,
            ..Default::default()
        };
        let mut s = Session::new(1, &cfg);
        let split = Split::Fixed(5000);
        let miner = hubledger::Key32([9; 32]);
        s.subscribed = true;
        s.split = Some(split);
        engine
            .lock()
            .unwrap()
            .open_worker(
                s.id(),
                "127.0.0.1".parse().unwrap(),
                miner,
                split,
                None,
                1,
                true,
            )
            .unwrap();

        // Dispatch a Federation job with ceiling 64.0 while session diff starts at 1024.0.
        s.router
            .record(Path::Federation, job("fed-cap", Some(64.0)));
        let sent = s.dispatch(&engine, RouteEvent::Start, &cfg).1.unwrap();
        assert_eq!(sent.path, Path::Federation);
        assert_eq!(s.diff, 64.0, "dispatch must clamp diff to job ceiling");

        let expected_weight = hubledger::target::share_weight(hubledger::target::to_compact(
            crate::stratum::target_from_difficulty(64.0),
        ));
        let refresh = engine
            .lock()
            .unwrap()
            .cfg
            .bitcoind
            .template_refresh_secs
            .clamp(1, 300);
        let expected_quantum = (u128::from(expected_weight) * u128::from(refresh)).max(1);
        let (_, path, quantum) = engine.lock().unwrap().reservation(1).unwrap();
        assert_eq!(path, Path::Federation);
        assert_eq!(
            quantum, expected_quantum,
            "reservation quantum must reflect post-bound difficulty (64), not pre-bound (1024)"
        );
    }

    /// P-M6: the path is chosen by what a job of each would be mined at, as the reservation is
    /// made: a federation job held to a sixteenth of the session's difficulty takes the split past
    /// its half by far less than the upstream job beside it. Choosing changes nothing by itself.
    #[test]
    fn p_m6_the_path_is_chosen_by_the_bounds_of_its_job() {
        use super::RouteEvent;
        use crate::engine::split_auto::test_engine;
        use crate::split::Split;

        let clock = hubledger::util::Clock::starting_at(20400 * 86_400_000);
        let engine = Arc::new(std::sync::Mutex::new(test_engine(
            clock,
            Default::default(),
        )));
        let cfg = StratumCfg {
            path: "split".into(),
            start_difficulty: 1024.0,
            min_difficulty: 1.0,
            max_difficulty: 0.0,
            ..Default::default()
        };
        let split = Split::Fixed(5000);
        let paths = [(Some(64.0), None), (None, Some(64.0)), (None, None)].map(|(fed, up)| {
            let mut s = Session::new(1, &cfg);
            s.subscribed = true;
            s.split = Some(split);
            let ip = "127.0.0.1".parse().unwrap();
            let miner = hubledger::Key32([9; 32]);
            (engine.lock().unwrap())
                .open_worker(s.id(), ip, miner, split, None, 1, true)
                .unwrap();
            s.router.record(Path::Federation, job("fed", fed));
            s.router.record(Path::Upstream, job("up", up));
            let weights = s.route_weights(&RouteEvent::Start, &cfg);
            assert_eq!(s.diff, 1024.0, "only looked at");
            let sent = s.dispatch(&engine, RouteEvent::Start, &cfg).1.unwrap();
            assert_eq!(s.route_weight(), weights[sent.path.byte() as usize]);
            let (diff, reserved) = (s.diff, engine.lock().unwrap().reservation(1).unwrap());
            assert_eq!(reserved.1, sent.path);
            // Nothing is sent: neither the difficulty nor the reservation moves.
            assert!(s.dispatch(&engine, RouteEvent::Tick, &cfg).1.is_none());
            assert_eq!(s.diff, diff);
            assert_eq!(engine.lock().unwrap().reservation(1).unwrap(), reserved);
            engine.lock().unwrap().close_worker(1);
            sent.path
        });
        // At equal sizes a half goes upstream first.
        assert_eq!(paths, [Path::Federation, Path::Upstream, Path::Upstream]);
    }
}
