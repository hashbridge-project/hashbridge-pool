//! Arrangement 2 (B#6, TDR 06 step 7, amendment 53): isolated per-account
//! upstream links to the hub's primary pool.
//!
//! Each active `pool_user` gets its own upstream session to the primary pool
//! (never a backup pool, and never multiplexed onto the hub's arrangement-1
//! `LinkState`):
//!
//! - **SV2 primary:** one `sv2_link::connect` with `user_identity = pool_user`,
//!   declaring the hub's cached template with no `HBR1` root (`build_job_set`
//!   with `root = None`), no upstream snapshot, and no ledger credit.
//! - **SV1 primary:** one `sv1_link::connect` with `AgentMode::Off`,
//!   `user_identity = pool_user`, password `"x"`, serving the pool's own jobs
//!   with no snapshot and no ledger credit.
//! - **Isolation:** no code path here writes `Engine.sv2` (the hub's own
//!   arrangement-1 link, outages, failover, or pool periods).
//! - **Outages:** while an account link is not `Active`, its downstream
//!   sessions route immediately to the federation (no solo window, which would
//!   credit the arrangement-1 ledger). Intervals are recorded in
//!   `account_outages`.
//! - **Privacy:** `pool_user` never appears in public endpoints, metric labels,
//!   or info/warn-level logs; logs identify accounts by `account_id.short()`.

use crate::chain::{ChainBackend, Template};
use crate::engine::{Engine, Job, JobNotify, Sv1Block, Sv1Job, Sv2Job, JOB_CLEANED};
use crate::state::{AccountOutageRow, AccountPoolShareRow, PoolVerdict};
use crate::sv2_upstream::{self, Flushed, Handed, JobSet, OnFailure, Outbound, MINER_EXTRANONCE};
use crate::SharedEngine;
use anyhow::{anyhow, Result};
use hubledger::account::pool_account_id;
use hubledger::btc;
use hubledger::outage;
use hubledger::target::{difficulty_from_target, target_from_difficulty, to_compact, U256};
use hubledger::types::Path;
use hubledger::{Hash32, Key32};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sv1_link::{AgentMode, Event as Sv1Event, PoolJob, SessionInfo, Sv1Handle};
use sv2_link::client::{ChannelInfo, Event as Sv2Event, JobRequest, Share as Sv2Share};
use tokio::sync::{mpsc, watch, Notify};

/// How long a pool-refused `pool_user` is remembered so repeated authorizes
/// do not reach the pool (10 minutes).
pub const REFUSED_CACHE_TTL_MS: u64 = 600_000;
/// Maximum cached refused names (oldest dropped).
pub const REFUSED_CACHE_MAX: usize = 64;
/// Maximum non-`Active` accounts one client IP (IPv6 `/64`) may hold at once.
pub const MAX_PENDING_PER_IP: usize = 2;
/// Maximum live accounts one client IP (IPv6 `/64`) may hold at once when
/// `allowed_miner_accounts` is empty.
pub const MAX_ACCOUNTS_PER_IP_OPEN: usize = 4;
/// Maximum reconnect backoff (10 minutes).
pub const RETRY_MAX_SECS: u64 = 600;
/// Maximum time a caller waits on a shared `TemplateCache` fetch before retrying.
const TEMPLATE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
/// Rolling window for per-account observed hashrate used to size SV2 `nominal_hashrate`
/// on account channel opens/reconnects (5 minutes).
const ACCOUNT_HASHRATE_WINDOW_MS: u64 = 300_000;
const DAY_MS: u64 = 86_400_000;

/// Only genuine SV2 identity rejections belong in the 10-minute refusal cache;
/// transient codes (rate limits, channel limits, temporary pool errors) fall
/// back to `Down` with reconnect backoff.
pub(crate) fn is_sv2_identity_refusal(code: &str) -> bool {
    matches!(
        code.to_ascii_lowercase().as_str(),
        "invalid-user-identity" | "unknown-user" | "unknown-user-identity"
    )
}

/// Resolves immediately if `rx` is already `true` or its sender was dropped;
/// otherwise waits until `true` is sent or the sender drops.
async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

/// Normalize client IP for per-address bounds (IPv4 or IPv6 `/64`).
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

/// Lifecycle state of a single per-account upstream link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountStatus {
    Pending,
    Active,
    Down { retry_at_ms: u64 },
    Refused { until_ms: u64, code: String },
}

impl AccountStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            AccountStatus::Pending => "pending",
            AccountStatus::Active => "active",
            AccountStatus::Down { .. } => "down",
            AccountStatus::Refused { .. } => "refused",
        }
    }
}

/// Broadcast state change for waiting `authorize`/`open_channel` callers and
/// live downstream sessions subscribed to this account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountSignal {
    Pending,
    Active,
    Down,
    Refused(String),
}

/// Outbound message queued for an account's own upstream session.
#[derive(Debug, Clone)]
pub enum AccountOutgoing {
    Solution {
        sv2_job: u64,
        share: Sv2Share,
    },
    /// One that is a block is never dropped for want of room, whether or not its `Solution` is
    /// still beside it.
    Share {
        sv2_job: u64,
        tag: u64,
        share: Sv2Share,
        is_block: bool,
    },
    Sv1Share {
        tag: u64,
        share: sv1_link::Sv1Share,
    },
}

/// An in-flight SV2 custom job declaration for one miner account.
#[derive(Debug, Clone)]
pub struct AccountDeclaring {
    pub session: u64,
    pub template: Template,
    pub set: JobSet,
    pub sv2_job: Option<u64>,
    /// The entry's `declared_tip` and `min_ntime` before it, for one the session does not take.
    pub before: (Option<Hash32>, Option<(Hash32, u32)>),
}

/// Per-account plain SV1 session state (`AgentMode::Off`).
#[derive(Debug, Clone)]
pub struct AccountSv1Link {
    pub difficulty: f64,
    pub version_mask: u32,
    pub extranonce2_size: usize,
    pub up: Instant,
    pub job_height: u32,
    pub last_job: Option<Instant>,
    pub behind_since: Option<Instant>,
    /// Jobs of the session, issued to miners or not, that cleaned those before them
    /// ([`Sv1Job::clean_gen`]).
    pub clean_gen: u64,
}

/// Cached pool refusal for a `pool_user`.
#[derive(Debug, Clone)]
struct RefusedEntry {
    code: String,
    until_ms: u64,
    seq: u64,
}

/// One active (or connecting/idle) miner pool account link.
pub struct AccountEntry {
    pub epoch: u64,
    pub pool_user: String,
    pub account_id: Key32,
    pub pool_name: String,
    pub state: AccountStatus,
    pub sessions: usize,
    pub idle_since_ms: Option<u64>,
    pub feed_tx: watch::Sender<Option<Arc<JobNotify>>>,
    pub status_tx: watch::Sender<AccountSignal>,
    pub cancel_tx: watch::Sender<bool>,
    pub task_running: bool,
    pub session_seq: u64,
    pub channel: Option<ChannelInfo>,
    pub sv1: Option<AccountSv1Link>,
    pub declaring: Option<AccountDeclaring>,
    pub declared_tip: Option<Hash32>,
    pub upstream_tip: Option<Hash32>,
    pub min_ntime: Option<(Hash32, u32)>,
    pub next_ms: u64,
    pub redeclare: bool,
    pub stale_retries: u32,
    pub outbox: Vec<AccountOutgoing>,
    pub pending: HashMap<u64, AccountPoolShareRow>,
    /// Of `pending`, those held back until `submitblock` was called for the block they are:
    /// never sent.
    pub deferred: HashSet<u64>,
    /// Block-level shares of the SV1 session, by tag, until the pool's verdict or the session's
    /// end: also those credited to nobody, which `pending` does not have.
    pub sv1_blocks: BTreeMap<u64, Sv1Block>,
    pub next_tag: u64,
    pub outage: Option<AccountOutageRow>,
    pub day_outages: Vec<outage::OutageSpan>,
    /// Rolling `(accepted_ms, share_weight)` samples for per-account observed hashrate.
    pub recent_work: VecDeque<(u64, u64)>,
    pub skim_counter: u64,
    pub initiated_by: Option<IpAddr>,
    pub owner_ip: IpAddr,
}

impl AccountEntry {
    /// Nobody mines on it, and the pool owes no word on a block: its session is the only way
    /// there for one.
    fn may_be_evicted(&self) -> bool {
        self.sessions == 0 && self.sv1_blocks.is_empty()
    }
}

impl std::fmt::Debug for AccountEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountEntry")
            .field("epoch", &self.epoch)
            .field("account_id", &self.account_id.short())
            .field("pool_name", &self.pool_name)
            .field("state", &self.state)
            .field("sessions", &self.sessions)
            .field("idle_since_ms", &self.idle_since_ms)
            .field("session_seq", &self.session_seq)
            .finish()
    }
}

/// Shared single-flight template cache for SV2 account links, keeping 16
/// concurrent accounts from making 16 `getblocktemplate` calls per tip/refresh.
#[derive(Default)]
pub struct TemplateCache {
    inner: Mutex<TemplateCacheInner>,
}

#[derive(Default)]
struct TemplateCacheInner {
    cached: Option<CachedTemplate>,
    in_flight: Option<(u64, watch::Receiver<bool>)>,
    next_flight: u64,
}

struct CachedTemplate {
    fetched_at: Instant,
    prev_hash: Hash32,
    template: Arc<Template>,
}

struct FlightGuard<'a> {
    cache: &'a TemplateCache,
    tx: watch::Sender<bool>,
    flight_id: u64,
    done: bool,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if !self.done {
            let mut g = self.cache.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.in_flight
                .as_ref()
                .is_some_and(|(id, _)| *id == self.flight_id)
            {
                g.in_flight = None;
            }
            drop(g);
            let _ = self.tx.send(true);
        }
    }
}

impl TemplateCache {
    pub async fn get(
        &self,
        chain: &Arc<dyn ChainBackend>,
        expected_tip: Option<Hash32>,
        max_age: Duration,
        force_fresh: bool,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<Arc<Template>> {
        let started = Instant::now();
        loop {
            if *cancel_rx.borrow() {
                return Err(anyhow!("account cancelled before template fetch"));
            }
            enum Step {
                Hit(Arc<Template>),
                Wait(watch::Receiver<bool>),
                Fetch(u64, watch::Sender<bool>),
            }
            let step = {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(c) = &g.cached {
                    let fresh_enough = if force_fresh {
                        c.fetched_at >= started
                    } else {
                        c.fetched_at.elapsed() < max_age
                    };
                    let tip_ok = expected_tip.is_none_or(|t| c.prev_hash == t);
                    if fresh_enough && tip_ok {
                        Step::Hit(c.template.clone())
                    } else if let Some((_, rx)) = &g.in_flight {
                        Step::Wait(rx.clone())
                    } else {
                        g.next_flight += 1;
                        let id = g.next_flight;
                        let (tx, rx) = watch::channel(false);
                        g.in_flight = Some((id, rx));
                        Step::Fetch(id, tx)
                    }
                } else if let Some((_, rx)) = &g.in_flight {
                    Step::Wait(rx.clone())
                } else {
                    g.next_flight += 1;
                    let id = g.next_flight;
                    let (tx, rx) = watch::channel(false);
                    g.in_flight = Some((id, rx));
                    Step::Fetch(id, tx)
                }
            };
            match step {
                Step::Hit(t) => return Ok(t),
                Step::Wait(mut rx) => {
                    tokio::select! {
                        _ = wait_cancelled(cancel_rx) => {
                            return Err(anyhow!("account cancelled while waiting for template"));
                        }
                        r = tokio::time::timeout(TEMPLATE_WAIT_TIMEOUT, async {
                            if !*rx.borrow() {
                                let _ = rx.changed().await;
                            }
                        }) => {
                            if r.is_err() {
                                return Err(anyhow!("timed out waiting for shared template fetch"));
                            }
                        }
                    }
                    continue;
                }
                Step::Fetch(flight_id, tx) => {
                    let mut guard = FlightGuard {
                        cache: self,
                        tx: tx.clone(),
                        flight_id,
                        done: false,
                    };
                    let c = chain.clone();
                    let fetch_fut = tokio::task::spawn_blocking(move || c.template());
                    let res = tokio::select! {
                        _ = wait_cancelled(cancel_rx) => {
                            return Err(anyhow!("account cancelled during template fetch"));
                        }
                        r = tokio::time::timeout(TEMPLATE_WAIT_TIMEOUT, fetch_fut) => {
                            match r {
                                Ok(inner) => inner,
                                Err(_) => return Err(anyhow!("template fetch timed out")),
                            }
                        }
                    };
                    let out = match res {
                        Ok(Ok(t)) => {
                            let t = Arc::new(t);
                            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                            g.cached = Some(CachedTemplate {
                                fetched_at: Instant::now(),
                                prev_hash: t.prev_hash,
                                template: t.clone(),
                            });
                            if g.in_flight.as_ref().is_some_and(|(id, _)| *id == flight_id) {
                                g.in_flight = None;
                            }
                            guard.done = true;
                            drop(g);
                            let _ = tx.send(true);
                            Ok(t)
                        }
                        Ok(Err(e)) => Err(e),
                        Err(e) => Err(anyhow!("template fetch task: {e}")),
                    };
                    return out;
                }
            }
        }
    }
}

/// All arrangement-2 per-account links held on [`Engine`], strictly isolated
/// from `Engine.sv2`.
#[derive(Default)]
pub struct AccountLinks {
    pub links: HashMap<String, AccountEntry>,
    pub by_id: HashMap<Key32, String>,
    next_epoch: u64,
    next_session_seq: u64,
    refused: HashMap<String, RefusedEntry>,
    refused_seq: u64,
    /// Open `account_outages` rows for accounts refused while sessions were still
    /// attached, keyed by `(pool_user, epoch)` -> `(outage_id, remaining_sessions)`.
    refused_outages: HashMap<(String, u64), (i64, usize)>,
    pending_per_ip: HashMap<IpAddr, HashSet<String>>,
    pub template_cache: Arc<TemplateCache>,
}

impl std::fmt::Debug for AccountLinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountLinks")
            .field("active_links", &self.links.len())
            .field("refused_cached", &self.refused.len())
            .finish()
    }
}

impl AccountLinks {
    /// Record nothing of what the account's pool says of `shares`.
    pub(crate) fn forget_verdicts(&mut self, account_id: &Key32, shares: &HashSet<Key32>) {
        let pool_user = self.by_id.get(account_id);
        if let Some(entry) = pool_user.and_then(|pu| self.links.get_mut(pu)) {
            entry
                .pending
                .retain(|_, row| !shares.contains(&row.share_hash));
        }
    }

    pub fn active_count(&self) -> usize {
        self.links
            .values()
            .filter(|a| a.state == AccountStatus::Active)
            .count()
    }

    pub fn live_status(&self, account_id: &Key32) -> &'static str {
        self.by_id
            .get(account_id)
            .and_then(|u| self.links.get(u))
            .map_or("idle", |a| a.state.as_str())
    }

    fn release_pending_ip(&mut self, pool_user: &str, ip: Option<IpAddr>) {
        if let Some(ip) = ip {
            if let Some(set) = self.pending_per_ip.get_mut(&ip) {
                set.remove(pool_user);
                if set.is_empty() {
                    self.pending_per_ip.remove(&ip);
                }
            }
        }
    }

    fn record_refused(&mut self, pool_user: String, code: String, now_ms: u64) {
        self.refused.retain(|_, v| v.until_ms > now_ms);
        if !self.refused.contains_key(&pool_user) && self.refused.len() >= REFUSED_CACHE_MAX {
            if let Some(oldest) = self
                .refused
                .iter()
                .min_by_key(|(_, v)| v.seq)
                .map(|(k, _)| k.clone())
            {
                self.refused.remove(&oldest);
            }
        }
        self.refused_seq += 1;
        let seq = self.refused_seq;
        self.refused.insert(
            pool_user,
            RefusedEntry {
                code,
                until_ms: now_ms.saturating_add(REFUSED_CACHE_TTL_MS),
                seq,
            },
        );
    }

    fn cached_refusal(&mut self, pool_user: &str, now_ms: u64) -> Option<String> {
        self.refused.retain(|_, v| v.until_ms > now_ms);
        self.refused.get(pool_user).map(|e| e.code.clone())
    }
}

/// RAII lease on an account link held by a downstream SV1 session or SV2
/// channel; dropping it decrements `sessions` and starts the idle timer when
/// the last session leaves. Keyed by `(pool_user, epoch)` so a stale guard
/// from a refused/evicted generation never touches a later entry.
pub struct AccountGuard {
    engine: SharedEngine,
    pool_user: String,
    epoch: u64,
    pub account_id: Key32,
}

impl Drop for AccountGuard {
    fn drop(&mut self) {
        if let Ok(mut e) = self.engine.lock() {
            e.account_session_released(&self.pool_user, self.epoch);
        }
    }
}

/// What [`acquire_and_wait`] returns to a downstream session/channel.
pub struct AccountAcquire {
    pub guard: AccountGuard,
    pub account_id: Key32,
    pub feed_rx: watch::Receiver<Option<Arc<JobNotify>>>,
    pub status_rx: watch::Receiver<AccountSignal>,
}

struct AcquirePlan {
    epoch: u64,
    account_id: Key32,
    feed_rx: watch::Receiver<Option<Arc<JobNotify>>>,
    status_rx: watch::Receiver<AccountSignal>,
    cancel_rx: watch::Receiver<bool>,
    spawn: bool,
    open_secs: u64,
}

/// Acquire an arrangement-2 account link for `pool_user`, spawning its isolated
/// upstream task if needed, and wait off the engine lock up to
/// `miner_account_open_secs` for the primary pool's answer.
///
/// - `Active`: returns `Ok(AccountAcquire)`.
/// - Refused by the pool (or cached refusal): drops lease and returns `Err`.
/// - Timed out or `Down`: returns `Ok(AccountAcquire)` so the session mines
///   the federation until the account link comes up.
pub async fn acquire_and_wait(
    engine: &SharedEngine,
    peer_ip: IpAddr,
    miner_npub: Key32,
    pool_user: &str,
) -> std::result::Result<AccountAcquire, String> {
    let plan = {
        let mut e = engine.lock().unwrap();
        e.account_acquire(peer_ip, miner_npub, pool_user)?
    };
    let guard = AccountGuard {
        engine: engine.clone(),
        pool_user: pool_user.to_string(),
        epoch: plan.epoch,
        account_id: plan.account_id,
    };
    if plan.spawn {
        tokio::spawn(run_account_task(
            engine.clone(),
            pool_user.to_string(),
            plan.epoch,
            plan.cancel_rx,
        ));
    }
    let mut status_rx = plan.status_rx;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(plan.open_secs);
    loop {
        let cur = status_rx.borrow().clone();
        match cur {
            AccountSignal::Active | AccountSignal::Down => {
                return Ok(AccountAcquire {
                    guard,
                    account_id: plan.account_id,
                    feed_rx: plan.feed_rx,
                    status_rx,
                });
            }
            AccountSignal::Refused(code) => {
                drop(guard);
                return Err(format!("upstream account refused by pool: {code}"));
            }
            AccountSignal::Pending => {
                match tokio::time::timeout_at(deadline, status_rx.changed()).await {
                    Ok(Ok(())) => continue,
                    Ok(Err(_)) => {
                        // Task closed; check final signal once.
                        if let AccountSignal::Refused(code) = status_rx.borrow().clone() {
                            drop(guard);
                            return Err(format!("upstream account refused by pool: {code}"));
                        }
                        return Ok(AccountAcquire {
                            guard,
                            account_id: plan.account_id,
                            feed_rx: plan.feed_rx,
                            status_rx,
                        });
                    }
                    Err(_) => {
                        // Timed out waiting for pool: authorize anyway; session
                        // mines federation until account link becomes Active.
                        return Ok(AccountAcquire {
                            guard,
                            account_id: plan.account_id,
                            feed_rx: plan.feed_rx,
                            status_rx,
                        });
                    }
                }
            }
        }
    }
}

async fn on_engine<T: Send + 'static>(
    engine: &SharedEngine,
    f: impl FnOnce(&mut Engine) -> T + Send + 'static,
) -> Result<T> {
    let e = engine.clone();
    Ok(tokio::task::spawn_blocking(move || f(&mut e.lock().unwrap())).await?)
}

fn target_of(d: f64) -> (U256, u32) {
    let t = target_from_difficulty(d);
    (t, to_compact(t))
}

fn sv1_account_config(
    cfg: &crate::config::UpstreamCfg,
    primary: &crate::config::PoolCfg,
    pool_user: &str,
) -> sv1_link::ClientConfig {
    let mut c = sv1_link::ClientConfig::new(primary.pool.clone(), pool_user.to_string());
    c.password = "x".into();
    c.agent_mode = AgentMode::Off;
    c.version_rolling_mask = Some(crate::engine::VERSION_ROLLING_MASK);
    let secs = Duration::from_secs;
    c.connect_timeout = secs(cfg.connect_timeout_secs);
    c.reply_timeout = secs(cfg.reply_timeout_secs);
    c.share_ack_timeout = secs(cfg.share_ack_timeout_secs);
    c
}

/// Supervise one miner account's isolated upstream session to the primary pool
/// until it is refused, evicted, or closed after its idle timeout.
async fn run_account_task(
    engine: SharedEngine,
    pool_user: String,
    epoch: u64,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let setup = on_engine(&engine, {
        let u_name = pool_user.clone();
        move |e| {
            let up = e.cfg.upstream.clone()?;
            let primary = up.pools().into_iter().next()?;
            let entry = e.accounts.links.get(&u_name).filter(|a| a.epoch == epoch)?;
            Some((
                up,
                primary,
                entry.account_id,
                e.cfg.bitcoind.tip_poll_ms,
                e.cfg.bitcoind.template_refresh_secs,
                e.accounts.template_cache.clone(),
                e.chain_backend(),
                e.tip_wake.clone(),
            ))
        }
    })
    .await;
    let Ok(Some((up, primary, account_id, poll_ms, refresh_secs, template_cache, chain, tip_wake))) =
        setup
    else {
        return;
    };
    let mut backoff = up.retry_secs.max(1);
    let short_id = account_id.short();

    loop {
        if *cancel_rx.borrow() {
            break;
        }
        let alive = on_engine(&engine, {
            let pu = pool_user.clone();
            move |e| e.account_is_alive(&pu, epoch)
        })
        .await;
        if !matches!(alive, Ok(true)) {
            break;
        }

        let started = Instant::now();
        let outcome: Result<(), String> = if primary.protocol == "sv1" {
            let cfg = sv1_account_config(&up, &primary, &pool_user);
            let connect_fut = sv1_link::connect(cfg);
            let res = tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => break,
                r = connect_fut => r,
            };
            match res {
                Ok((h, events, info)) => {
                    let sid = on_engine(&engine, {
                        let pu = pool_user.clone();
                        move |e| e.account_sv1_link_up(&pu, epoch, &info)
                    })
                    .await;
                    match sid {
                        Ok(Some(session_seq)) => {
                            let r = run_sv1_account_session(
                                &engine,
                                &pool_user,
                                epoch,
                                session_seq,
                                h,
                                events,
                                poll_ms,
                                &mut cancel_rx,
                            )
                            .await;
                            match r {
                                AccountSessionEnd::Closed => break,
                                AccountSessionEnd::Down(why) => Err(why),
                            }
                        }
                        _ => {
                            h.close();
                            break;
                        }
                    }
                }
                Err(sv1_link::Error::AuthRefused(code)) => {
                    tracing::info!(account = %short_id, %code, "primary SV1 pool refused miner account");
                    let _ = on_engine(&engine, {
                        let pu = pool_user.clone();
                        move |e| e.account_refused(&pu, epoch, &code)
                    })
                    .await;
                    return;
                }
                Err(e) => Err(format!("connect: {e}")),
            }
        } else {
            let (max_target, acct_nominal_hashrate) = match on_engine(&engine, {
                let pu = pool_user.clone();
                move |e| (e.upstream_max_target(), e.account_nominal_hashrate(&pu))
            })
            .await
            {
                Ok(v) => v,
                Err(_) => break,
            };
            let mut primary_acct = primary.clone();
            primary_acct.user_identity = pool_user.clone();
            let mut cfg = match sv2_upstream::client_config(&up, &primary_acct, max_target) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(account = %short_id, "account SV2 config failed: {e:#}");
                    break;
                }
            };
            // Never open a per-account SV2 channel with the hub-wide `[upstream]
            // nominal_hashrate` (S1): a 50 PH/s hub opening an account channel for
            // one 100 TH/s miner would ask the pool for a 50 PH/s initial target.
            cfg.nominal_hashrate = acct_nominal_hashrate;
            let connect_fut = sv2_link::connect(cfg);
            let res = tokio::select! {
                _ = wait_cancelled(&mut cancel_rx) => break,
                r = connect_fut => r,
            };
            match res {
                Ok((h, events)) => {
                    let info = h.channel_info();
                    let sid = on_engine(&engine, {
                        let pu = pool_user.clone();
                        move |e| e.account_sv2_link_up(&pu, epoch, info)
                    })
                    .await;
                    match sid {
                        Ok(Some(session_seq)) => {
                            let r = run_sv2_account_session(
                                &engine,
                                &pool_user,
                                epoch,
                                session_seq,
                                h,
                                events,
                                poll_ms,
                                refresh_secs,
                                &template_cache,
                                &chain,
                                &tip_wake,
                                &mut cancel_rx,
                            )
                            .await;
                            match r {
                                AccountSessionEnd::Closed => break,
                                AccountSessionEnd::Down(why) => Err(why),
                            }
                        }
                        _ => {
                            h.close();
                            break;
                        }
                    }
                }
                Err(sv2_link::Error::ChannelRefused(code)) if is_sv2_identity_refusal(&code) => {
                    tracing::info!(account = %short_id, %code, "primary SV2 pool refused miner account");
                    let _ = on_engine(&engine, {
                        let pu = pool_user.clone();
                        move |e| e.account_refused(&pu, epoch, &code)
                    })
                    .await;
                    return;
                }
                Err(sv2_link::Error::ChannelRefused(code)) => {
                    Err(format!("channel refused (transient): {code}"))
                }
                Err(e) => Err(format!("connect: {e}")),
            }
        };

        let Err(why) = outcome else {
            break;
        };
        tracing::warn!(account = %short_id, "miner account upstream link down: {why}");
        if started.elapsed() > Duration::from_secs(60) {
            backoff = up.retry_secs.max(1);
        }
        let sleep_secs = backoff;
        let still_alive = on_engine(&engine, {
            let pu = pool_user.clone();
            move |e| e.account_down(&pu, epoch, &why, sleep_secs * 1000)
        })
        .await;
        if !matches!(still_alive, Ok(true)) {
            break;
        }
        let sleep = tokio::time::sleep(Duration::from_secs(sleep_secs));
        tokio::select! {
            _ = wait_cancelled(&mut cancel_rx) => break,
            _ = sleep => {}
        }
        backoff = (backoff.saturating_mul(2)).min(RETRY_MAX_SECS);
    }

    let _ = on_engine(&engine, move |e| e.account_task_finished(&pool_user, epoch)).await;
}

enum AccountSessionEnd {
    Closed,
    Down(String),
}

fn send_sv1_account_out(
    h: &Sv1Handle,
    out: Vec<AccountOutgoing>,
) -> std::result::Result<Vec<u64>, ()> {
    let mut refused = Vec::new();
    for o in out {
        if let AccountOutgoing::Sv1Share { tag, share } = o {
            match h.submit_share(tag, share) {
                Ok(()) => {}
                Err(sv1_link::Error::QueueFull) => refused.push(tag),
                Err(_) => return Err(()),
            }
        }
    }
    Ok(refused)
}

#[allow(clippy::too_many_arguments)]
async fn run_sv1_account_session(
    engine: &SharedEngine,
    pool_user: &str,
    epoch: u64,
    session_seq: u64,
    h: Sv1Handle,
    mut events: mpsc::Receiver<Sv1Event>,
    poll_ms: u64,
    cancel_rx: &mut watch::Receiver<bool>,
) -> AccountSessionEnd {
    let mut out_tick = tokio::time::interval(Duration::from_millis(50));
    out_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut tick = tokio::time::interval(Duration::from_millis(poll_ms.clamp(50, 500)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let res = loop {
        tokio::select! {
            _ = wait_cancelled(cancel_rx) => break AccountSessionEnd::Closed,
            ev = events.recv() => {
                let Some(ev) = ev else {
                    break AccountSessionEnd::Down("the session's events ended".into());
                };
                if let Sv1Event::Disconnected { reason } = ev {
                    break AccountSessionEnd::Down(reason);
                }
                let pu = pool_user.to_string();
                let ok = on_engine(engine, move |e| e.account_sv1_event(&pu, epoch, session_seq, ev)).await;
                if ok.is_err() {
                    break AccountSessionEnd::Closed;
                }
            }
            _ = out_tick.tick() => {
                let pu = pool_user.to_string();
                let out = match on_engine(engine, move |e| e.take_account_out(&pu, epoch, session_seq)).await {
                    Ok(o) => o,
                    Err(_) => break AccountSessionEnd::Closed,
                };
                match send_sv1_account_out(&h, out) {
                    Ok(refused) if !refused.is_empty() => {
                        let pu = pool_user.to_string();
                        let _ = on_engine(engine, move |e| e.account_drop_shares(&pu, epoch, &refused, "queue-full")).await;
                    }
                    Ok(_) => {}
                    Err(()) => break AccountSessionEnd::Down("the session ended".into()),
                }
            }
            _ = tick.tick() => {
                let pu = pool_user.to_string();
                match on_engine(engine, move |e| e.account_sv1_tick(&pu, epoch, session_seq)).await {
                    Ok(AccountTick::Keep) => {}
                    Ok(AccountTick::Close) | Err(_) => break AccountSessionEnd::Closed,
                    Ok(AccountTick::Watchdog(why)) => break AccountSessionEnd::Down(why),
                }
            }
        }
    };
    h.close();
    res
}

/// Hand a session what is queued for it. `Err` when it has ended; else the tags of shares it had
/// no room for, and what is to be handed over again ([`Handed::Again`]).
fn send_sv2_account_out(
    h: &sv2_link::Sv2Handle,
    out: Vec<AccountOutgoing>,
) -> std::result::Result<(Vec<u64>, Vec<AccountOutgoing>), ()> {
    let mut to = Outbound::new(h);
    let (mut refused, mut again) = (Vec::new(), Vec::new());
    for o in out {
        let handed = match &o {
            AccountOutgoing::Solution { sv2_job, share } => to.solution(*sv2_job, share)?,
            AccountOutgoing::Share {
                sv2_job,
                tag,
                share,
                is_block,
            } => {
                let handed = to.share(*sv2_job, *tag, share, *is_block)?;
                if handed == Handed::Refused {
                    refused.push(*tag);
                }
                handed
            }
            AccountOutgoing::Sv1Share { .. } => Handed::Taken,
        };
        if handed == Handed::Again {
            again.push(o);
        }
    }
    Ok((refused, again))
}

enum AccountTick {
    Keep,
    Close,
    Watchdog(String),
}

#[allow(clippy::too_many_arguments)]
async fn run_sv2_account_session(
    engine: &SharedEngine,
    pool_user: &str,
    epoch: u64,
    session_seq: u64,
    h: sv2_link::Sv2Handle,
    mut events: mpsc::Receiver<Sv2Event>,
    poll_ms: u64,
    refresh_secs: u64,
    template_cache: &Arc<TemplateCache>,
    chain: &Arc<dyn ChainBackend>,
    tip_wake: &Arc<Notify>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> AccountSessionEnd {
    let mut out_tick = tokio::time::interval(Duration::from_millis(50));
    out_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut tick = tokio::time::interval(Duration::from_millis(poll_ms.clamp(50, 500)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let cache_ttl = Duration::from_secs(refresh_secs.clamp(1, 30)).min(Duration::from_secs(2));

    // Trigger first declaration immediately.
    let mut check_due = true;
    let res = loop {
        if *cancel_rx.borrow() {
            break AccountSessionEnd::Closed;
        }
        if check_due {
            check_due = false;
            let (pu, to) = (pool_user.to_string(), h.clone());
            let due = match on_engine(engine, move |e| {
                match e.account_sv2_flush(&to, &pu, epoch, session_seq) {
                    Flushed::Sent => Some(e.account_sv2_job_due(&pu, epoch, session_seq)),
                    // A block still to go is for the job set before this one: that waits.
                    Flushed::Held => Some(AccountDue::Idle),
                    Flushed::Ended => None,
                }
            })
            .await
            {
                Ok(Some(d)) => d,
                Ok(None) => break AccountSessionEnd::Down("the session ended".into()),
                Err(_) => break AccountSessionEnd::Closed,
            };
            match due {
                AccountDue::Close => break AccountSessionEnd::Closed,
                AccountDue::Idle => {}
                AccountDue::Declare {
                    expected_tip,
                    force_fresh,
                } => {
                    let tmpl = match template_cache
                        .get(chain, expected_tip, cache_ttl, force_fresh, cancel_rx)
                        .await
                    {
                        Ok(t) => t,
                        Err(e) => {
                            if *cancel_rx.borrow() {
                                break AccountSessionEnd::Closed;
                            }
                            tracing::warn!("account template fetch failed: {e:#}");
                            continue;
                        }
                    };
                    let (pu, to) = (pool_user.to_string(), h.clone());
                    let declared = on_engine(engine, move |e| {
                        e.account_sv2_declare(&to, &pu, epoch, session_seq, (*tmpl).clone())
                    })
                    .await;
                    match declared {
                        Ok(Ok(Flushed::Sent | Flushed::Held)) => {}
                        Ok(Ok(Flushed::Ended)) => {
                            break AccountSessionEnd::Down("the session ended".into());
                        }
                        Ok(Err(why)) => {
                            break AccountSessionEnd::Down(format!("build job set: {why:#}"));
                        }
                        Err(_) => break AccountSessionEnd::Closed,
                    }
                }
            }
        }

        tokio::select! {
            _ = wait_cancelled(cancel_rx) => break AccountSessionEnd::Closed,
            ev = events.recv() => {
                let Some(ev) = ev else {
                    break AccountSessionEnd::Down("the session's events ended".into());
                };
                if let Sv2Event::Disconnected { reason } = ev {
                    break AccountSessionEnd::Down(reason);
                }
                let live_tip = if matches!(ev, Sv2Event::JobActive { .. } | Sv2Event::JobFailed { .. })
                {
                    let c = chain.clone();
                    tokio::task::spawn_blocking(move || c.tip().ok().map(|t| t.1))
                        .await
                        .ok()
                        .flatten()
                } else {
                    None
                };
                let pu = pool_user.to_string();
                let ev_res = on_engine(engine, move |e| {
                    e.account_sv2_event(&pu, epoch, session_seq, ev, live_tip)
                })
                .await;
                match ev_res {
                    Ok(Sv2EvAction::Continue) => {}
                    Ok(Sv2EvAction::Redeclare) => check_due = true,
                    Ok(Sv2EvAction::Down(why)) => break AccountSessionEnd::Down(why),
                    Err(_) => break AccountSessionEnd::Closed,
                }
            }
            _ = out_tick.tick() => {
                let (pu, to) = (pool_user.to_string(), h.clone());
                let flushed = on_engine(engine, move |e| {
                    e.account_sv2_flush(&to, &pu, epoch, session_seq)
                })
                .await;
                match flushed {
                    Ok(Flushed::Sent | Flushed::Held) => {}
                    Ok(Flushed::Ended) => {
                        break AccountSessionEnd::Down("the session ended".into());
                    }
                    Err(_) => break AccountSessionEnd::Closed,
                }
            }
            _ = async { tokio::select! { _ = tick.tick() => {}, _ = tip_wake.notified() => {} } } => {
                check_due = true;
            }
        }
    };
    h.close();
    res
}

enum AccountDue {
    Idle,
    Close,
    Declare {
        expected_tip: Option<Hash32>,
        force_fresh: bool,
    },
}

enum Sv2EvAction {
    Continue,
    Redeclare,
    Down(String),
}

// ---- Engine hooks for Arrangement 2 (strictly isolated from Engine.sv2) ----

impl Engine {
    /// Whether arrangement 2 is configured AND the currently in-force terms
    /// version permits miner accounts (`arrangements = [1, 2]`).
    pub fn miner_accounts_in_force(&self) -> bool {
        self.cfg
            .upstream
            .as_ref()
            .is_some_and(|u| u.allow_miner_accounts)
            && self
                .terms_at(self.now())
                .is_some_and(|v| v.terms.allows_miner_accounts())
    }

    /// Primary pool's configured name, when `[upstream]` is set.
    pub fn primary_pool_name(&self) -> Option<String> {
        self.cfg
            .upstream
            .as_ref()
            .and_then(|u| u.pools().into_iter().next())
            .map(|p| p.name)
    }

    /// Record accepted Arrangement 2 share weight for `account_id` so SV2
    /// reconnects advertise this account's observed hashrate rather than the
    /// hub-wide `[upstream] nominal_hashrate`.
    pub(crate) fn record_account_work(
        &mut self,
        account_id: &Key32,
        accepted_ms: u64,
        share_weight: u64,
    ) {
        let Some(pu) = self.accounts.by_id.get(account_id).cloned() else {
            return;
        };
        let Some(entry) = self.accounts.links.get_mut(&pu) else {
            return;
        };
        entry.recent_work.push_back((accepted_ms, share_weight));
        while entry
            .recent_work
            .front()
            .is_some_and(|(t, _)| accepted_ms.saturating_sub(*t) > ACCOUNT_HASHRATE_WINDOW_MS)
        {
            entry.recent_work.pop_front();
        }
    }

    /// Per-account SV2 `nominal_hashrate` (H/s) for opening or reconnecting an
    /// Arrangement 2 channel (`S1`): uses this account's recent observed
    /// hashrate when non-zero, else derives a single-worker initial hashrate
    /// from the hub's upstream-capable Stratum settings
    /// (`start_difficulty * 2^32 / vardiff_target_secs`), never the hub-wide
    /// `[upstream] nominal_hashrate`.
    pub(crate) fn account_nominal_hashrate(&self, pool_user: &str) -> f32 {
        let now = self.now();
        let target_secs = self
            .cfg
            .stratum
            .iter()
            .filter(|s| crate::config::HubConfig::serves(s).has(Path::Upstream))
            .map(|s| s.vardiff_target_secs.max(1))
            .min()
            .unwrap_or_else(|| {
                crate::config::StratumCfg::default()
                    .vardiff_target_secs
                    .max(1)
            });

        if let Some(entry) = self.accounts.links.get(pool_user) {
            let mut sum_weight = 0.0f64;
            let mut oldest: Option<u64> = None;
            for &(t, wt) in &entry.recent_work {
                if now.saturating_sub(t) <= ACCOUNT_HASHRATE_WINDOW_MS {
                    sum_weight += wt as f64;
                    oldest = Some(oldest.map_or(t, |o| o.min(t)));
                }
            }
            if let Some(oldest_t) = oldest.filter(|_| sum_weight > 0.0) {
                let span_secs = (now.saturating_sub(oldest_t) as f64 / 1000.0).clamp(
                    target_secs as f64,
                    (ACCOUNT_HASHRATE_WINDOW_MS / 1000) as f64,
                );
                let observed = (sum_weight / 65_536.0) * 4_294_967_296.0 / span_secs;
                if observed.is_finite() && observed > 0.0 {
                    return (observed as f32).clamp(1.0, f32::MAX);
                }
            }
        }

        let initial = self
            .cfg
            .stratum
            .iter()
            .filter(|s| crate::config::HubConfig::serves(s).has(Path::Upstream))
            .map(|s| {
                let d = s.start_difficulty.max(s.min_difficulty);
                d * 4_294_967_296.0 / (s.vardiff_target_secs.max(1) as f64)
            })
            .filter(|r| r.is_finite() && *r > 0.0)
            .fold(f64::INFINITY, f64::min);

        let fallback = if initial.is_finite() && initial > 0.0 {
            initial
        } else {
            let def = crate::config::StratumCfg::default();
            def.start_difficulty.max(def.min_difficulty) * 4_294_967_296.0
                / (def.vardiff_target_secs.max(1) as f64)
        };
        (fallback as f32).clamp(1.0, f32::MAX)
    }

    /// True while account `account_id` is NOT `Active`, causing its downstream
    /// sessions to route immediately to the federation (no solo window).
    pub fn account_routes_federation(&self, account_id: &Key32) -> bool {
        self.accounts
            .by_id
            .get(account_id)
            .and_then(|u| self.accounts.links.get(u))
            .is_none_or(|a| a.state != AccountStatus::Active)
    }

    /// Whether work at `now` is inside an account outage within the daily 6 h cap.
    pub(crate) fn account_outage_left_out(&mut self, account_id: &Key32, now: u64) -> bool {
        let Some(pu) = self.accounts.by_id.get(account_id).cloned() else {
            return false;
        };
        let Some(acct) = self.accounts.links.get_mut(&pu) else {
            return false;
        };
        let today = now / DAY_MS * DAY_MS;
        acct.day_outages
            .retain(|o| o.end_ms.is_none_or(|e| e > today));
        if acct.day_outages.is_empty() {
            return false;
        }
        let spans = outage::left_out(
            &acct.day_outages,
            outage::MAX_OUTAGE_SECS_PER_DAY * 1000,
            now.saturating_add(1),
        );
        outage::is_left_out(&spans, now)
    }

    /// Acquire or create a per-account upstream link under the engine lock.
    fn account_acquire(
        &mut self,
        peer_ip: IpAddr,
        miner_npub: Key32,
        pool_user: &str,
    ) -> std::result::Result<AcquirePlan, String> {
        let Some(u) = self.cfg.upstream.clone() else {
            return Err("miner pool accounts are not available on this hub; use x".into());
        };
        if !u.allow_miner_accounts {
            return Err("miner pool accounts are not available on this hub; use x".into());
        }
        let now = self.now();
        if !self
            .terms_at(now)
            .is_some_and(|v| v.terms.allows_miner_accounts())
        {
            return Err(
                "miner pool accounts are not yet in force in the hub's upstream terms; \
                 try again after the terms version takes effect"
                    .into(),
            );
        }
        if !u.miner_account_allowed(pool_user) {
            return Err("this pool account is not allowed on this hub".into());
        }
        if let Some(code) = self.accounts.cached_refusal(pool_user, now) {
            return Err(format!("upstream account refused by pool: {code}"));
        }
        let primary_name = u
            .pools()
            .into_iter()
            .next()
            .map(|p| p.name)
            .ok_or_else(|| "no primary upstream pool configured".to_string())?;
        let account_id = pool_account_id(&primary_name, pool_user);

        if let Some(entry) = self.accounts.links.get_mut(pool_user) {
            entry.sessions += 1;
            entry.idle_since_ms = None;
            let spawn = !entry.task_running;
            if spawn {
                entry.task_running = true;
            }
            let epoch = entry.epoch;
            let feed_rx = entry.feed_tx.subscribe();
            let status_rx = entry.status_tx.subscribe();
            let cancel_rx = entry.cancel_tx.subscribe();
            let r = self
                .store
                .touch_miner_account(&miner_npub, &account_id, &primary_name, now);
            self.check_store("miner account", r);
            return Ok(AcquirePlan {
                epoch,
                account_id,
                feed_rx,
                status_rx,
                cancel_rx,
                spawn,
                open_secs: u.miner_account_open_secs,
            });
        }

        // New account: enforce per-IP pending cap (at most 2 non-Active accounts).
        let ip_key = client_key(peer_ip);
        let pending_n = self
            .accounts
            .pending_per_ip
            .get(&ip_key)
            .map_or(0, HashSet::len);
        if pending_n >= MAX_PENDING_PER_IP {
            return Err(
                "too many pending miner accounts from this address: try again later".into(),
            );
        }

        // L9: when the allowlist is empty, cap live accounts per client IP (/64)
        // so one address cannot monopolize all `max_miner_accounts` slots.
        if u.allowed_miner_accounts.is_empty() {
            let ip_live = self
                .accounts
                .links
                .values()
                .filter(|a| a.owner_ip == ip_key)
                .count();
            if ip_live >= MAX_ACCOUNTS_PER_IP_OPEN {
                let ip_victim = self
                    .accounts
                    .links
                    .iter()
                    .filter(|(_, a)| a.owner_ip == ip_key && a.may_be_evicted())
                    .min_by_key(|(_, a)| a.idle_since_ms.unwrap_or(0))
                    .map(|(k, _)| k.clone());
                match ip_victim {
                    Some(v) => self.evict_account(&v, "evicted for per-IP capacity"),
                    None => {
                        return Err(
                            "too many miner accounts from this address: try again later".into()
                        );
                    }
                }
            }
        }

        // Enforce `max_miner_accounts`, evicting the longest-idle link with 0 sessions.
        if self.accounts.links.len() >= u.max_miner_accounts {
            let victim = self
                .accounts
                .links
                .iter()
                .filter(|(_, a)| a.may_be_evicted())
                .min_by_key(|(_, a)| a.idle_since_ms.unwrap_or(0))
                .map(|(k, _)| k.clone());
            match victim {
                Some(v) => {
                    self.evict_account(&v, "evicted for capacity");
                }
                None => {
                    return Err("miner account capacity exhausted: try again later".into());
                }
            }
        }

        self.accounts.next_epoch += 1;
        let epoch = self.accounts.next_epoch;
        let (feed_tx, feed_rx) = watch::channel(None);
        let (status_tx, status_rx) = watch::channel(AccountSignal::Pending);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let today = now / DAY_MS * DAY_MS;
        let day_outages = self
            .store
            .account_outages(&account_id, today, u64::MAX)
            .unwrap_or_default()
            .into_iter()
            .map(|o| outage::OutageSpan {
                start_ms: o.start_ms,
                end_ms: o.end_ms,
            })
            .collect();
        let entry = AccountEntry {
            epoch,
            pool_user: pool_user.to_string(),
            account_id,
            pool_name: primary_name.clone(),
            state: AccountStatus::Pending,
            sessions: 1,
            idle_since_ms: None,
            feed_tx,
            status_tx,
            cancel_tx,
            task_running: true,
            session_seq: 0,
            channel: None,
            sv1: None,
            declaring: None,
            declared_tip: None,
            upstream_tip: None,
            min_ntime: None,
            next_ms: 0,
            redeclare: true,
            stale_retries: 0,
            outbox: Vec::new(),
            pending: HashMap::new(),
            deferred: HashSet::new(),
            sv1_blocks: BTreeMap::new(),
            next_tag: 1,
            outage: None,
            day_outages,
            recent_work: VecDeque::new(),
            skim_counter: 0,
            initiated_by: Some(ip_key),
            owner_ip: ip_key,
        };
        self.accounts
            .pending_per_ip
            .entry(ip_key)
            .or_default()
            .insert(pool_user.to_string());
        self.accounts
            .by_id
            .insert(account_id, pool_user.to_string());
        self.accounts.links.insert(pool_user.to_string(), entry);
        let r = self
            .store
            .touch_miner_account(&miner_npub, &account_id, &primary_name, now);
        self.check_store("miner account", r);
        tracing::info!(account = %account_id.short(), "opening miner account upstream link");
        Ok(AcquirePlan {
            epoch,
            account_id,
            feed_rx,
            status_rx,
            cancel_rx,
            spawn: true,
            open_secs: u.miner_account_open_secs,
        })
    }

    pub(crate) fn account_session_released(&mut self, pool_user: &str, epoch: u64) {
        let now = self.now();
        if let Some(entry) = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
        {
            entry.sessions = entry.sessions.saturating_sub(1);
            if entry.sessions == 0 {
                entry.idle_since_ms = Some(now);
            }
            return;
        }
        // M3: if this session belonged to an account refused while live, close
        // the refusal outage once the last attached session disconnects.
        let key = (pool_user.to_string(), epoch);
        let close_oid = if let Some((oid, rem)) = self.accounts.refused_outages.get_mut(&key) {
            *rem = rem.saturating_sub(1);
            if *rem == 0 {
                Some(*oid)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(oid) = close_oid {
            self.accounts.refused_outages.remove(&key);
            if oid > 0 {
                let r = self.store.close_account_outage(Some(oid), now).map(|_| ());
                self.check_store("account outage", r);
            }
        }
    }

    /// Evict any idle account link whose idle timeout (`miner_account_idle_secs`)
    /// has elapsed on the engine's clock. Called from `Engine::tick()`.
    pub(crate) fn sweep_idle_accounts(&mut self) {
        let Some(idle_ms) = self
            .cfg
            .upstream
            .as_ref()
            .map(|u| u.miner_account_idle_secs.saturating_mul(1000))
        else {
            return;
        };
        let now = self.now();
        let expired: Vec<String> = self
            .accounts
            .links
            .iter()
            .filter(|(_, a)| {
                a.may_be_evicted()
                    && a.idle_since_ms
                        .is_some_and(|t| now.saturating_sub(t) >= idle_ms)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for pu in expired {
            self.evict_account(&pu, "idle timeout");
        }
    }

    fn evict_account(&mut self, pool_user: &str, why: &str) {
        let Some(mut entry) = self.accounts.links.remove(pool_user) else {
            return;
        };
        let now = self.now();
        self.accounts.by_id.remove(&entry.account_id);
        self.accounts
            .release_pending_ip(pool_user, entry.initiated_by);
        let _ = entry.cancel_tx.send(true);
        if let Some(o) = entry.outage.take() {
            let r = self.store.close_account_outage(Some(o.id), now).map(|_| ());
            self.check_store("account outage", r);
        }
        self.fail_account_pending(&mut entry, "account-closed");
        self.remove_account_jobs(entry.account_id);
        tracing::info!(account = %entry.account_id.short(), why, "closed miner account upstream link");
    }

    fn account_is_alive(&self, pool_user: &str, epoch: u64) -> bool {
        self.storage_error.is_none()
            && self
                .accounts
                .links
                .get(pool_user)
                .is_some_and(|e| e.epoch == epoch)
    }

    fn account_task_finished(&mut self, pool_user: &str, epoch: u64) {
        if let Some(entry) = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
        {
            entry.task_running = false;
        }
    }

    fn account_refused(&mut self, pool_user: &str, epoch: u64, code: &str) {
        let now = self.now();
        if self
            .accounts
            .links
            .get(pool_user)
            .is_none_or(|e| e.epoch != epoch)
        {
            return;
        }
        self.accounts
            .record_refused(pool_user.to_string(), code.to_string(), now);
        if let Some(mut entry) = self.accounts.links.remove(pool_user) {
            let _ = entry
                .status_tx
                .send(AccountSignal::Refused(code.to_string()));
            self.accounts.by_id.remove(&entry.account_id);
            self.accounts
                .release_pending_ip(pool_user, entry.initiated_by);
            let _ = entry.cancel_tx.send(true);
            if entry.sessions > 0 {
                // M3: keep an account outage open until the attached sessions
                // finish disconnecting upon seeing AccountSignal::Refused so
                // no live session can mine federation without an outage record.
                let oid = match entry.outage.take() {
                    Some(o) => o.id,
                    None => {
                        let reason = format!("account refused: {code}");
                        self.metrics.account_outages += 1;
                        match self
                            .store
                            .open_account_outage(&entry.account_id, now, &reason)
                        {
                            Ok(id) => id,
                            Err(e) => {
                                self.storage_failed("account outage", e);
                                0
                            }
                        }
                    }
                };
                self.accounts
                    .refused_outages
                    .insert((pool_user.to_string(), epoch), (oid, entry.sessions));
            } else if let Some(o) = entry.outage.take() {
                let r = self.store.close_account_outage(Some(o.id), now).map(|_| ());
                self.check_store("account outage", r);
            }
            self.fail_account_pending(&mut entry, "account-refused");
            self.remove_account_jobs(entry.account_id);
        }
    }

    pub(crate) fn account_down(
        &mut self,
        pool_user: &str,
        epoch: u64,
        reason: &str,
        retry_in_ms: u64,
    ) -> bool {
        let now = self.now();
        let Some(entry) = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
        else {
            return false;
        };
        entry.channel = None;
        entry.sv1 = None;
        entry.declaring = None;
        let blocks = Self::end_account_sv1_blocks(entry, reason);
        entry.state = AccountStatus::Down {
            retry_at_ms: now.saturating_add(retry_in_ms),
        };
        let _ = entry.status_tx.send(AccountSignal::Down);
        let account_id = entry.account_id;
        let need_outage = entry.outage.is_none();
        if need_outage {
            let id = match self.store.open_account_outage(&account_id, now, reason) {
                Ok(id) => id,
                Err(e) => {
                    self.storage_failed("account outage", e);
                    0
                }
            };
            if let Some(entry) = self
                .accounts
                .links
                .get_mut(pool_user)
                .filter(|e| e.epoch == epoch)
            {
                entry.outage = Some(AccountOutageRow {
                    id,
                    account_id,
                    start_ms: now,
                    end_ms: None,
                    reason: reason.to_string(),
                });
                entry.day_outages.push(outage::OutageSpan {
                    start_ms: now,
                    end_ms: None,
                });
            }
            self.metrics.account_outages += 1;
        }
        // Fail any pending shares without touching Engine.sv2!
        let mut to_write = Vec::new();
        if let Some(entry) = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
        {
            for o in entry.outbox.drain(..) {
                let tag = match o {
                    AccountOutgoing::Share { tag, .. } | AccountOutgoing::Sv1Share { tag, .. } => {
                        tag
                    }
                    AccountOutgoing::Solution { .. } => continue,
                };
                if let Some(mut row) = entry.pending.remove(&tag) {
                    row.verdict = PoolVerdict::Dropped;
                    row.code = Some("link-down".into());
                    row.updated_ms = now;
                    to_write.push(row);
                }
            }
            for (tag, mut row) in entry.pending.drain() {
                row.verdict = if entry.deferred.remove(&tag) {
                    PoolVerdict::Dropped
                } else {
                    PoolVerdict::Unconfirmed
                };
                row.code = Some("link-down".into());
                row.updated_ms = now;
                to_write.push(row);
            }
        }
        if !to_write.is_empty() {
            let r = self.store.set_account_pool_verdicts(&to_write);
            self.check_store("account pool share", r);
        }
        self.account_sv1_blocks_done(&blocks);
        true
    }

    /// The SV1 session of `entry` is over (`why`), and with it what could be sent of its blocks:
    /// their share hashes, for [`Self::account_sv1_blocks_done`].
    fn end_account_sv1_blocks(entry: &mut AccountEntry, why: &str) -> Vec<Key32> {
        for o in &entry.outbox {
            let AccountOutgoing::Sv1Share { tag, .. } = o else {
                continue;
            };
            if let Some(b) = entry.sv1_blocks.get(tag) {
                tracing::error!(
                    block = %btc::display_hex(&b.share_hash.0),
                    account = %entry.account_id.short(),
                    why,
                    "a block found on a miner's own pool account was not sent: its session ended"
                );
            }
        }
        let blocks = std::mem::take(&mut entry.sv1_blocks);
        blocks.into_values().map(|b| b.share_hash).collect()
    }

    /// Nothing more is to be sent of these blocks of miners' own SV1 accounts.
    fn account_sv1_blocks_done(&mut self, blocks: &[Key32]) {
        // A database that failed is not written again. The next start clears them.
        if !blocks.is_empty() && self.storage_error.is_none() {
            let r = self.store.finish_account_sv1_blocks(blocks);
            self.check_store("account block", r);
        }
    }

    /// The pool's last word on the shares of these tags, or the hub's: their blocks are done.
    fn account_sv1_tags_done(&mut self, pool_user: &str, epoch: u64, tags: &[u64]) {
        let links = &mut self.accounts.links;
        let Some(entry) = links.get_mut(pool_user).filter(|e| e.epoch == epoch) else {
            return;
        };
        let done = tags.iter().filter_map(|t| entry.sv1_blocks.remove(t));
        let done: Vec<Key32> = done.map(|b| b.share_hash).collect();
        self.account_sv1_blocks_done(&done);
    }

    /// [`Engine::sv1_requeue`] on a miner's own account: queue its block-level share `tag` again
    /// on the session it was found on, if the hub's own side had no room for it (`code`).
    fn account_sv1_requeue(&mut self, pool_user: &str, epoch: u64, tag: u64, code: &str) -> bool {
        if !matches!(code, "queue-full" | "in-flight-full") {
            return false;
        }
        let links = &mut self.accounts.links;
        let Some(entry) = links.get_mut(pool_user).filter(|e| e.epoch == epoch) else {
            return false;
        };
        let clean_gen = entry.sv1.as_ref().map(|l| l.clean_gen);
        let Some(b) = entry
            .sv1_blocks
            .get_mut(&tag)
            .filter(|b| b.is_live(entry.session_seq, clean_gen))
        else {
            return false;
        };
        b.retry = true;
        tracing::warn!(
            share = %b.share_hash.short(),
            account = %entry.account_id.short(),
            code,
            "sending a miner's SV1 pool account a block-level share again"
        );
        let share = b.share.clone();
        // Ahead of the shares that filled the queue.
        let again = AccountOutgoing::Sv1Share { tag, share };
        entry.outbox.insert(0, again);
        true
    }

    fn fail_account_pending(&mut self, entry: &mut AccountEntry, code: &str) {
        let now = self.now();
        let blocks = Self::end_account_sv1_blocks(entry, code);
        self.account_sv1_blocks_done(&blocks);
        entry.outbox.clear();
        let rows: Vec<AccountPoolShareRow> = entry
            .pending
            .drain()
            .map(|(_, mut row)| {
                row.verdict = PoolVerdict::Dropped;
                row.code = Some(code.into());
                row.updated_ms = now;
                row
            })
            .collect();
        if !rows.is_empty() {
            let r = self.store.set_account_pool_verdicts(&rows);
            self.check_store("account pool share", r);
        }
    }

    fn account_mark_active(&mut self, pool_user: &str, epoch: u64) {
        let now = self.now();
        let (ip, outage_id, account_id) = match self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
        {
            Some(entry) => {
                let was_active = entry.state == AccountStatus::Active;
                entry.state = AccountStatus::Active;
                let ip = entry.initiated_by.take();
                let oid = entry.outage.take().map(|o| o.id);
                if oid.is_some() {
                    if let Some(d) = entry.day_outages.last_mut().filter(|d| d.end_ms.is_none()) {
                        d.end_ms = Some(now);
                    }
                }
                if !was_active {
                    let _ = entry.status_tx.send(AccountSignal::Active);
                }
                (ip, oid, entry.account_id)
            }
            None => return,
        };
        self.accounts.release_pending_ip(pool_user, ip);
        if let Some(oid) = outage_id {
            let r = self.store.close_account_outage(Some(oid), now).map(|_| ());
            self.check_store("account outage", r);
            tracing::info!(account = %account_id.short(), "miner account outage over: active again");
        }
    }

    fn take_account_out(
        &mut self,
        pool_user: &str,
        epoch: u64,
        session_seq: u64,
    ) -> Vec<AccountOutgoing> {
        let links = &mut self.accounts.links;
        let Some(entry) = links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch && e.session_seq == session_seq)
        else {
            return Vec::new();
        };
        let mut out = std::mem::take(&mut entry.outbox);
        // Those queued again whose job the pool has cleaned since are given up.
        let clean_gen = entry.sv1.as_ref().map(|l| l.clean_gen);
        let mut dead = Vec::new();
        out.retain(|o| {
            let AccountOutgoing::Sv1Share { tag, .. } = o else {
                return true;
            };
            let block = entry.sv1_blocks.get(tag);
            let gone = block.is_some_and(|b| b.is_dead_retry(session_seq, clean_gen));
            if gone {
                dead.push(*tag);
            }
            !gone
        });
        if !dead.is_empty() {
            self.account_drop_shares(pool_user, epoch, &dead, JOB_CLEANED);
        }
        out
    }

    fn account_drop_shares(&mut self, pool_user: &str, epoch: u64, tags: &[u64], reason: &str) {
        let now = self.now();
        let mut tags = tags.to_vec();
        tags.retain(|&tag| !self.account_sv1_requeue(pool_user, epoch, tag, reason));
        let mut rows = Vec::new();
        if let Some(entry) = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
        {
            for &tag in &tags {
                if let Some(mut row) = entry.pending.remove(&tag) {
                    row.verdict = PoolVerdict::Dropped;
                    row.code = Some(reason.into());
                    row.updated_ms = now;
                    rows.push(row);
                }
            }
        }
        if !rows.is_empty() {
            let r = self.store.set_account_pool_verdicts(&rows);
            self.check_store("account pool share", r);
        }
        self.account_sv1_tags_done(pool_user, epoch, &tags);
    }

    fn account_share_final(
        &mut self,
        pool_user: &str,
        epoch: u64,
        tag: u64,
        verdict: PoolVerdict,
        code: Option<String>,
        ack_seq: Option<u32>,
    ) {
        let now = self.now();
        let row = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
            .and_then(|e| e.pending.remove(&tag));
        self.account_sv1_tags_done(pool_user, epoch, &[tag]);
        let Some(mut row) = row else {
            return;
        };
        row.verdict = verdict;
        row.code = code.map(|c| c.chars().take(128).collect());
        row.ack_seq = ack_seq;
        row.updated_ms = now;
        let r = self.store.set_account_pool_verdict(&row);
        self.check_store("account pool share", r);
    }

    fn account_shares_final_batch(
        &mut self,
        pool_user: &str,
        epoch: u64,
        tags: impl IntoIterator<Item = u64>,
        verdict: PoolVerdict,
        code: Option<&str>,
        ack_seq: Option<u32>,
    ) {
        let now = self.now();
        let tags: Vec<u64> = tags.into_iter().collect();
        self.account_sv1_tags_done(pool_user, epoch, &tags);
        let mut rows = Vec::new();
        if let Some(entry) = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
        {
            for tag in tags {
                if let Some(mut row) = entry.pending.remove(&tag) {
                    row.verdict = verdict;
                    row.code = code.map(|c| c.chars().take(128).collect());
                    row.ack_seq = ack_seq;
                    row.updated_ms = now;
                    rows.push(row);
                }
            }
        }
        if !rows.is_empty() {
            let r = self.store.set_account_pool_verdicts(&rows);
            self.check_store("account pool share", r);
        }
    }

    // ---- SV2 per-account hooks ----

    fn account_sv2_link_up(
        &mut self,
        pool_user: &str,
        epoch: u64,
        info: ChannelInfo,
    ) -> Option<u64> {
        let seq = self.accounts.next_session_seq + 1;
        let entry = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)?;
        self.accounts.next_session_seq = seq;
        entry.session_seq = seq;
        entry.channel = Some(info);
        entry.sv1 = None;
        entry.declaring = None;
        entry.redeclare = true;
        entry.stale_retries = 0;
        tracing::info!(account = %entry.account_id.short(), "miner account SV2 link connected");
        Some(seq)
    }

    fn account_sv2_job_due(&mut self, pool_user: &str, epoch: u64, session_seq: u64) -> AccountDue {
        // A hub whose database failed asks for no job and keeps the session: a block found on the
        // jobs it has still goes to the JDS and the pool ([`Self::emergency_account_sv2_block`]).
        if self.storage_error.is_some() {
            return AccountDue::Idle;
        }
        self.sweep_idle_accounts();
        let Some(entry) = self
            .accounts
            .links
            .get(pool_user)
            .filter(|e| e.epoch == epoch)
        else {
            return AccountDue::Close;
        };
        if entry.session_seq != session_seq || entry.channel.is_none() || entry.declaring.is_some()
        {
            return AccountDue::Idle;
        }
        let now = self.now();
        let hub_tip = self.cached_tip().map(|t| t.1);
        // P-H13: Compare against the last declared (or active) tip rather than
        // treating `upstream_tip == None` as a constant tip change, so
        // `retry_secs` backoff is preserved after an initial declaration failure.
        let last_tip = entry.declared_tip.or(entry.upstream_tip);
        let tip_moved = hub_tip.is_some() && last_tip.is_some() && last_tip != hub_tip;
        if entry.redeclare || tip_moved || now >= entry.next_ms {
            let force_fresh = last_tip.is_none() || entry.stale_retries > 0;
            // The pool is asked for no job the hub would not issue.
            if self.check_ledger_open().is_err() {
                return AccountDue::Idle;
            }
            AccountDue::Declare {
                expected_tip: if force_fresh { None } else { hub_tip },
                force_fresh,
            }
        } else {
            AccountDue::Idle
        }
    }

    /// Hand the account's session what is queued for it, as [`Self::upstream_flush`] does.
    fn account_sv2_flush(
        &mut self,
        h: &sv2_link::Sv2Handle,
        pool_user: &str,
        epoch: u64,
        session_seq: u64,
    ) -> Flushed {
        let out = self.take_account_out(pool_user, epoch, session_seq);
        let Ok((refused, again)) = send_sv2_account_out(h, out) else {
            return Flushed::Ended;
        };
        let held = !again.is_empty();
        self.account_drop_shares(pool_user, epoch, &refused, "queue-full");
        self.account_out_again(pool_user, epoch, session_seq, again);
        if held {
            Flushed::Held
        } else {
            Flushed::Sent
        }
    }

    /// Declare a job set on `template`, in one hold of the engine's lock with what goes before
    /// it, as [`Self::upstream_declare`] does.
    fn account_sv2_declare(
        &mut self,
        h: &sv2_link::Sv2Handle,
        pool_user: &str,
        epoch: u64,
        session_seq: u64,
        template: Template,
    ) -> Result<Flushed> {
        let flushed = self.account_sv2_flush(h, pool_user, epoch, session_seq);
        if flushed != Flushed::Sent {
            return Ok(flushed);
        }
        if let Some(req) =
            self.account_sv2_prepare_declare(pool_user, epoch, session_seq, template)?
        {
            match h.declare_job(req) {
                Ok(job) => self.account_sv2_set_declaring_id(pool_user, epoch, session_seq, job),
                Err(sv2_link::Error::QueueFull) => {
                    self.account_sv2_declare_refused(pool_user, epoch, session_seq)
                }
                Err(_) => return Ok(Flushed::Ended),
            }
        }
        Ok(Flushed::Sent)
    }

    fn account_sv2_prepare_declare(
        &mut self,
        pool_user: &str,
        epoch: u64,
        session_seq: u64,
        mut template: Template,
    ) -> Result<Option<JobRequest>> {
        let Some(entry) = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
        else {
            return Ok(None);
        };
        if entry.session_seq != session_seq || entry.declaring.is_some() {
            return Ok(None);
        }
        let Some(ch) = entry.channel.clone() else {
            return Ok(None);
        };
        let min_ntime =
            sv2_upstream::min_ntime(entry.min_ntime, &template.prev_hash, template.curtime);
        // No HBR1 root committed: arrangement 2 keeps no ledger snapshot.
        let set = sv2_upstream::build_job_set(&template, &ch, None, min_ntime)?;
        template.mintime = template.mintime.max(min_ntime);
        template.curtime = template.curtime.max(min_ntime);
        let before = (entry.declared_tip, entry.min_ntime);
        entry.min_ntime = Some((template.prev_hash, min_ntime));
        entry.declared_tip = Some(template.prev_hash);
        entry.redeclare = false;
        let req = set.request.clone();
        entry.declaring = Some(AccountDeclaring {
            session: session_seq,
            template,
            set,
            sv2_job: None,
            before,
        });
        Ok(Some(req))
    }

    /// The session had no room for the job set, which never reached the pool: the one before it is
    /// still the pool's latest, and another is built at the next tick.
    fn account_sv2_declare_refused(&mut self, pool_user: &str, epoch: u64, session_seq: u64) {
        let entry = self.accounts.links.get_mut(pool_user);
        let Some(entry) = entry.filter(|e| e.epoch == epoch && e.session_seq == session_seq) else {
            return;
        };
        if let Some(d) = entry.declaring.take() {
            (entry.declared_tip, entry.min_ntime) = d.before;
            entry.redeclare = true;
        }
    }

    /// The session had no room for these yet: they go out before anything queued since.
    fn account_out_again(
        &mut self,
        pool_user: &str,
        epoch: u64,
        session_seq: u64,
        again: Vec<AccountOutgoing>,
    ) {
        let entry = self.accounts.links.get_mut(pool_user);
        let entry = entry.filter(|e| e.epoch == epoch && e.session_seq == session_seq);
        if let Some(entry) = entry.filter(|e| e.channel.is_some()) {
            entry.outbox.splice(0..0, again);
        }
    }

    fn account_sv2_set_declaring_id(
        &mut self,
        pool_user: &str,
        epoch: u64,
        session_seq: u64,
        sv2_job: u64,
    ) {
        if let Some(entry) = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
        {
            if let Some(d) = entry
                .declaring
                .as_mut()
                .filter(|d| d.session == session_seq)
            {
                d.sv2_job = Some(sv2_job);
            }
        }
    }

    fn account_sv2_event(
        &mut self,
        pool_user: &str,
        epoch: u64,
        session_seq: u64,
        ev: Sv2Event,
        live_tip: Option<Hash32>,
    ) -> Sv2EvAction {
        let now = self.now();
        let cached_tip = self.cached_tip();
        let retry_ms = self
            .cfg
            .upstream
            .as_ref()
            .map_or(5_000, |u| u.retry_secs.max(1) * 1000);
        let may_issue = !matches!(ev, Sv2Event::JobActive { .. })
            || self.may_issue_job("a miner account's job");
        let Some(entry) = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
        else {
            return Sv2EvAction::Down("account removed".into());
        };
        if entry.session_seq != session_seq {
            return Sv2EvAction::Continue;
        }
        match ev {
            Sv2Event::ExtranoncePrefixChanged {
                prefix,
                full_extranonce_len,
            } => {
                if let Some(ch) = entry.channel.as_mut() {
                    let new_size = full_extranonce_len.saturating_sub(prefix.len());
                    if new_size < MINER_EXTRANONCE {
                        return Sv2EvAction::Down(format!(
                            "pool shrank extranonce_size to {new_size} (< {MINER_EXTRANONCE})"
                        ));
                    }
                    ch.extranonce_prefix = prefix;
                    ch.extranonce_size = new_size;
                    entry.redeclare = true;
                }
                Sv2EvAction::Redeclare
            }
            Sv2Event::PoolOutputsChanged { outputs } => {
                if let Some(ch) = entry.channel.as_mut() {
                    if outputs.is_empty() {
                        return Sv2EvAction::Down("pool returned empty coinbase outputs".into());
                    }
                    ch.pool_outputs = outputs;
                    entry.redeclare = true;
                }
                Sv2EvAction::Redeclare
            }
            Sv2Event::ChannelError { code } => {
                tracing::debug!(
                    account = %entry.account_id.short(),
                    %code,
                    "account SV2 channel error"
                );
                Sv2EvAction::Continue
            }
            Sv2Event::TargetChanged { target } => {
                if let Some(ch) = entry.channel.as_mut() {
                    ch.target = target;
                }
                Sv2EvAction::Continue
            }
            Sv2Event::JobDeclared { .. } => Sv2EvAction::Continue,
            Sv2Event::JobActive {
                job,
                pool_job_id,
                target,
            } => {
                let matches = entry
                    .declaring
                    .as_ref()
                    .is_some_and(|d| d.session == session_seq && d.sv2_job == Some(job));
                if !matches {
                    return Sv2EvAction::Continue;
                }
                let d = entry.declaring.take().expect("checked");
                // Declared before the ledger was frozen, and taken by the pool after.
                if !may_issue {
                    entry.redeclare = true;
                    return Sv2EvAction::Continue;
                }
                // P-M6 + L1: The hub's node left the job set's tip while it was
                // in flight; do not publish stale work or overwrite
                // `upstream_tip`. Count redeclares against `stale_retries`
                // (which forces a fresh template bypass on the next attempt and
                // enters `retry_ms` backoff once exhausted so a lagging cache
                // cannot spin at RTT speed).
                let latest_tip = live_tip.or_else(|| cached_tip.map(|(_, t)| t));
                if latest_tip.is_some_and(|t| t != d.template.prev_hash) {
                    tracing::debug!(
                        account = %entry.account_id.short(),
                        sv2_job = job,
                        stale_retries = entry.stale_retries,
                        "account pool took a job set on a tip the hub's node has left"
                    );
                    if entry.stale_retries < crate::sv2_upstream::STALE_TIP_RETRIES {
                        entry.stale_retries += 1;
                        entry.redeclare = true;
                        return Sv2EvAction::Redeclare;
                    }
                    entry.stale_retries = 0;
                    entry.next_ms = now.saturating_add(retry_ms);
                    return Sv2EvAction::Continue;
                }
                let ch_id = entry.channel.as_ref().map_or(0, |c| c.channel_id);
                let pool_name = entry.pool_name.clone();
                let account_id = entry.account_id;
                let clean = entry.upstream_tip != Some(d.template.prev_hash);
                let pool_target = U256::from_little_endian(&target);
                let pool_bits = to_compact(pool_target);
                let min_ntime = d.set.request.min_ntime;
                let branch = btc::merkle_branch(&d.template.txids);
                let prev_hash = d.template.prev_hash;
                let job_id = self.next_job_id;
                self.next_job_id += 1;
                let j = Job {
                    job_id,
                    path: Path::Upstream,
                    account: Some(account_id),
                    template_id: 0,
                    snapshot_seq: 0,
                    fed_bits: d.template.bits,
                    template: d.template,
                    coinb1: d.set.coinb1,
                    coinb2: d.set.coinb2,
                    branch,
                    federated: false,
                    clean,
                    node: None,
                    sv2: Some(Sv2Job {
                        session: session_seq,
                        pool: pool_name,
                        sv2_job: job,
                        pool_job_id,
                        channel_id: ch_id,
                        pool_target,
                        pool_bits,
                        fixed: d.set.fixed,
                        min_ntime,
                    }),
                    sv1: None,
                };
                let max_diff = sv2_link::coinbase::target_to_difficulty(&target);
                let notify = JobNotify {
                    max_difficulty: Some(max_diff),
                    ..Self::notify_for(&j)
                };
                self.insert_job(j);
                let refresh_ms = self.cfg.bitcoind.template_refresh_secs * 1000;
                if let Some(entry) = self
                    .accounts
                    .links
                    .get_mut(pool_user)
                    .filter(|e| e.epoch == epoch)
                {
                    entry.upstream_tip = Some(prev_hash);
                    entry.next_ms = now + refresh_ms;
                    entry.stale_retries = 0;
                    let _ = entry.feed_tx.send(Some(Arc::new(notify)));
                }
                self.account_mark_active(pool_user, epoch);
                Sv2EvAction::Continue
            }
            Sv2Event::JobFailed { job, code, .. } => {
                // P-M6: Ignore late/unmatched `JobFailed` from an older
                // declaration so it cannot trigger a false outage against an
                // already-active or newer in-flight job.
                let Some(d_prev) = entry
                    .declaring
                    .as_ref()
                    .filter(|d| d.session == session_seq && d.sv2_job == Some(job))
                    .map(|d| d.template.prev_hash)
                else {
                    tracing::debug!(
                        account = %entry.account_id.short(),
                        sv2_job = job,
                        %code,
                        "ignoring late/unmatched account SV2 JobFailed"
                    );
                    return Sv2EvAction::Continue;
                };
                entry.declaring = None;
                let latest_tip = live_tip.or_else(|| cached_tip.map(|(_, t)| t));
                let hub_tip_moved = latest_tip.is_some_and(|t| t != d_prev);
                match sv2_upstream::on_failure(&code, hub_tip_moved, entry.stale_retries) {
                    OnFailure::Redeclare => {
                        entry.redeclare = true;
                        Sv2EvAction::Redeclare
                    }
                    OnFailure::RetryNewTip => {
                        entry.stale_retries += 1;
                        entry.redeclare = true;
                        Sv2EvAction::Redeclare
                    }
                    OnFailure::Outage => {
                        entry.stale_retries = 0;
                        entry.next_ms = now.saturating_add(retry_ms);
                        entry.state = AccountStatus::Down {
                            retry_at_ms: entry.next_ms,
                        };
                        let _ = entry.status_tx.send(AccountSignal::Down);
                        let account_id = entry.account_id;
                        let need_outage = entry.outage.is_none();
                        if need_outage {
                            let reason = format!("job failed: {code}");
                            let id = match self.store.open_account_outage(&account_id, now, &reason)
                            {
                                Ok(id) => id,
                                Err(e) => {
                                    self.storage_failed("account outage", e);
                                    0
                                }
                            };
                            if let Some(entry) = self.accounts.links.get_mut(pool_user) {
                                entry.outage = Some(AccountOutageRow {
                                    id,
                                    account_id,
                                    start_ms: now,
                                    end_ms: None,
                                    reason,
                                });
                                entry.day_outages.push(outage::OutageSpan {
                                    start_ms: now,
                                    end_ms: None,
                                });
                            }
                            self.metrics.account_outages += 1;
                        }
                        Sv2EvAction::Continue
                    }
                }
            }
            Sv2Event::ShareSubmitted { tag, seq, .. } => {
                let row = if let Some(row) = entry.pending.get_mut(&tag) {
                    row.seq = Some(seq);
                    row.verdict = PoolVerdict::Submitted;
                    row.updated_ms = now;
                    Some(row.clone())
                } else {
                    None
                };
                if let Some(row) = row {
                    let r = self.store.set_account_pool_verdict(&row);
                    self.check_store("account pool share", r);
                }
                Sv2EvAction::Continue
            }
            Sv2Event::SharesAccepted {
                shares, last_seq, ..
            } => {
                self.account_shares_final_batch(
                    pool_user,
                    epoch,
                    shares.into_iter().map(|(tag, _)| tag),
                    PoolVerdict::Accepted,
                    None,
                    Some(last_seq),
                );
                Sv2EvAction::Continue
            }
            Sv2Event::ShareRejected { tag, code, .. } => {
                self.account_share_final(
                    pool_user,
                    epoch,
                    tag,
                    PoolVerdict::Rejected,
                    Some(code),
                    None,
                );
                Sv2EvAction::Continue
            }
            Sv2Event::SharesUnconfirmed { shares } => {
                self.account_shares_final_batch(
                    pool_user,
                    epoch,
                    shares.into_iter().map(|(tag, _)| tag),
                    PoolVerdict::Unconfirmed,
                    Some("no-verdict"),
                    None,
                );
                Sv2EvAction::Continue
            }
            Sv2Event::ShareDropped { tag, reason, .. } => {
                self.account_share_final(
                    pool_user,
                    epoch,
                    tag,
                    PoolVerdict::Dropped,
                    Some(reason),
                    None,
                );
                Sv2EvAction::Continue
            }
            Sv2Event::SolutionPushed { .. } | Sv2Event::SolutionNotPushed { .. } => {
                Sv2EvAction::Continue
            }
            Sv2Event::Disconnected { reason } => Sv2EvAction::Down(reason),
        }
    }

    // ---- SV1 per-account hooks ----

    fn account_sv1_link_up(
        &mut self,
        pool_user: &str,
        epoch: u64,
        info: &SessionInfo,
    ) -> Option<u64> {
        let seq = self.accounts.next_session_seq + 1;
        let entry = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)?;
        self.accounts.next_session_seq = seq;
        entry.session_seq = seq;
        entry.channel = None;
        entry.declaring = None;
        entry.sv1 = Some(AccountSv1Link {
            difficulty: info.difficulty,
            version_mask: info.version_mask,
            extranonce2_size: info.extranonce2_size,
            up: Instant::now(),
            job_height: 0,
            last_job: None,
            behind_since: None,
            clean_gen: 0,
        });
        // A session takes no block of another.
        let blocks = Self::end_account_sv1_blocks(entry, "another session");
        tracing::info!(account = %entry.account_id.short(), "miner account SV1 link connected");
        self.account_sv1_blocks_done(&blocks);
        Some(seq)
    }

    fn account_sv1_tick(&mut self, pool_user: &str, epoch: u64, session_seq: u64) -> AccountTick {
        // A hub whose database failed keeps the session: a block found on its jobs still goes to
        // the pool ([`Self::emergency_account_sv1_block`]).
        if self.storage_error.is_none() {
            self.sweep_idle_accounts();
        }
        let Some(u) = self.cfg.upstream.as_ref() else {
            return AccountTick::Close;
        };
        let limit = crate::sv1_upstream::job_timeout(u);
        let hub_h = self.cached_tip().map(|t| t.0);
        let Some(entry) = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch && e.session_seq == session_seq)
        else {
            return AccountTick::Close;
        };
        let Some(l) = entry.sv1.as_mut() else {
            return AccountTick::Keep;
        };
        let behind = l.job_height > 0 && hub_h.is_some_and(|h| h >= l.job_height);
        if l.last_job.is_none() && l.up.elapsed() >= limit {
            return AccountTick::Watchdog(format!(
                "no job from the SV1 pool within {} s",
                limit.as_secs()
            ));
        }
        if !behind {
            l.behind_since = None;
            return AccountTick::Keep;
        }
        let since = *l.behind_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= limit {
            return AccountTick::Watchdog(format!(
                "the SV1 pool's jobs stayed behind the hub's tip for {} s",
                limit.as_secs()
            ));
        }
        AccountTick::Keep
    }

    fn account_sv1_event(&mut self, pool_user: &str, epoch: u64, session_seq: u64, ev: Sv1Event) {
        let now = self.now();
        let Some(entry) = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
        else {
            return;
        };
        if entry.session_seq != session_seq || entry.sv1.is_none() {
            return;
        }
        let account_id = entry.account_id;
        match ev {
            Sv1Event::JobActive(pj) => self.account_sv1_job(pool_user, epoch, session_seq, pj),
            Sv1Event::DifficultyChanged { difficulty } => {
                if let Some(l) = entry.sv1.as_mut() {
                    l.difficulty = difficulty;
                }
                if difficulty.is_finite() && difficulty > 0.0 {
                    let (t, bits) = target_of(difficulty);
                    let ids: Vec<u64> = self
                        .jobs
                        .iter()
                        .filter(|(_, j)| {
                            j.account == Some(account_id)
                                && j.sv1.as_ref().is_some_and(|s| s.session == session_seq)
                        })
                        .map(|(id, _)| *id)
                        .collect();
                    for id in ids {
                        let mut job = (*self.jobs[&id]).clone();
                        if let Some(s) = job.sv1.as_mut() {
                            if t < s.pool_target {
                                s.pool_target = t;
                                s.pool_bits = bits;
                                self.jobs.insert(id, Arc::new(job));
                            }
                        }
                    }
                }
            }
            Sv1Event::VersionMaskChanged { mask } => {
                if let Some(l) = entry.sv1.as_mut() {
                    l.version_mask = mask;
                }
                // Reissue newest job for this account if its mask narrowed.
                let newest = self
                    .jobs
                    .values()
                    .rev()
                    .find(|j| {
                        j.account == Some(account_id)
                            && j.sv1.as_ref().is_some_and(|s| s.session == session_seq)
                    })
                    .cloned();
                if let Some(j) = newest {
                    let mut job = (*j).clone();
                    if let Some(s) = job.sv1.as_mut() {
                        let new_mask = s.version_mask & mask;
                        if new_mask != s.version_mask {
                            s.version_mask = new_mask;
                            job.job_id = self.next_job_id;
                            self.next_job_id += 1;
                            job.clean = false;
                            let notify = JobNotify {
                                max_difficulty: Some(difficulty_from_target(s.pool_target)),
                                version_mask: Some(new_mask),
                                ..Self::notify_for(&job)
                            };
                            self.insert_job(job);
                            if let Some(entry) = self
                                .accounts
                                .links
                                .get_mut(pool_user)
                                .filter(|e| e.epoch == epoch)
                            {
                                let _ = entry.feed_tx.send(Some(Arc::new(notify)));
                            }
                        }
                    }
                }
            }
            Sv1Event::SessionDifficultyChanged { .. } => {}
            Sv1Event::ShareSubmitted { tag, seq } => {
                let row = if let Some(row) = entry.pending.get_mut(&tag) {
                    row.seq = Some(seq as u32);
                    row.verdict = PoolVerdict::Submitted;
                    row.updated_ms = now;
                    Some(row.clone())
                } else {
                    None
                };
                if let Some(row) = row {
                    let r = self.store.set_account_pool_verdict(&row);
                    self.check_store("account pool share", r);
                }
            }
            Sv1Event::ShareAccepted { tag, seq } => {
                self.account_share_final(
                    pool_user,
                    epoch,
                    tag,
                    PoolVerdict::Accepted,
                    None,
                    Some(seq as u32),
                );
            }
            Sv1Event::ShareRejected { tag, code, .. } => {
                self.account_share_final(
                    pool_user,
                    epoch,
                    tag,
                    PoolVerdict::Rejected,
                    Some(code),
                    None,
                );
            }
            Sv1Event::SharesUnconfirmed { tags } => {
                self.account_shares_final_batch(
                    pool_user,
                    epoch,
                    tags,
                    PoolVerdict::Unconfirmed,
                    Some("no-verdict"),
                    None,
                );
            }
            Sv1Event::ShareDropped { tag, reason } => {
                if self.account_sv1_requeue(pool_user, epoch, tag, &reason) {
                    return;
                }
                self.account_share_final(
                    pool_user,
                    epoch,
                    tag,
                    PoolVerdict::Dropped,
                    Some(reason),
                    None,
                );
            }
            Sv1Event::Disconnected { .. } => {}
        }
    }

    fn account_sv1_job(&mut self, pool_user: &str, epoch: u64, session_seq: u64, pj: PoolJob) {
        let links = &mut self.accounts.links;
        let Some(entry) = links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch && e.session_seq == session_seq)
        else {
            return;
        };
        // Counted whether or not the hub can issue the job: the pool has cleaned those before it,
        // and takes no block on them again.
        let clean = pj.clean_jobs || entry.upstream_tip != Some(pj.prev_hash);
        let clean_gen = entry.sv1.as_mut().map_or(0, |l| {
            l.clean_gen += u64::from(clean);
            l.clean_gen
        });
        if !self.may_issue_job("a miner account's job") {
            return;
        }
        let height = btc::coinbase_height(&pj.pool_coinb1).unwrap_or(0);
        let hub_h = self.cached_tip().map(|t| t.0);
        let (account_id, pool_name) = match self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch && e.session_seq == session_seq)
        {
            Some(entry) => {
                if let Some(l) = entry.sv1.as_mut() {
                    l.job_height = height;
                }
                if height > 0 && hub_h.is_some_and(|h| h >= height) {
                    return;
                }
                (entry.account_id, entry.pool_name.clone())
            }
            None => return,
        };
        let (pool_target, pool_bits) = target_of(pj.difficulty);
        let template = Template {
            height,
            prev_hash: pj.prev_hash,
            version: pj.version,
            bits: pj.nbits,
            curtime: pj.ntime,
            mintime: pj.ntime.saturating_sub(600),
            coinbase_value: 0,
            txids: Vec::new(),
            wtxids: Vec::new(),
            txs: Vec::new(),
            witness_commitment: None,
        };
        let job_id = self.next_job_id;
        self.next_job_id += 1;
        let job = Job {
            job_id,
            path: Path::Upstream,
            account: Some(account_id),
            template_id: 0,
            snapshot_seq: 0,
            fed_bits: pj.nbits,
            template,
            coinb1: pj.hub_coinb1.clone(),
            coinb2: pj.hub_coinb2.clone(),
            branch: pj.merkle_branch.clone(),
            federated: false,
            clean,
            node: None,
            sv2: None,
            sv1: Some(Sv1Job {
                session: session_seq,
                pool: pool_name,
                pool_job_id: pj.pool_job_id.clone(),
                pool_job_num: crate::engine::sv1::pool_job_num(&pj.pool_job_id, pj.short_job_id),
                short_job_id: pj.short_job_id,
                en2_pad_len: pj.en2_pad_len,
                job_ntime: pj.ntime,
                job_version: pj.version,
                version_mask: pj.version_mask,
                pool_target,
                pool_bits,
                session_targets: Arc::new(HashMap::new()),
                clean_gen,
            }),
        };
        let notify = JobNotify {
            max_difficulty: Some(pj.difficulty),
            version_mask: Some(pj.version_mask),
            ..Self::notify_for(&job)
        };
        self.insert_job(job);
        if let Some(entry) = self
            .accounts
            .links
            .get_mut(pool_user)
            .filter(|e| e.epoch == epoch)
        {
            entry.upstream_tip = Some(pj.prev_hash);
            if let Some(l) = entry.sv1.as_mut() {
                l.last_job = Some(Instant::now());
                l.behind_since = None;
            }
            let _ = entry.feed_tx.send(Some(Arc::new(notify)));
        }
        self.account_mark_active(pool_user, epoch);
    }

    // ---- Share stale check & forwarding for account jobs ----

    pub(crate) fn account_job_stale(&self, account_id: Key32, job: &Job) -> bool {
        let Some(pu) = self.accounts.by_id.get(&account_id) else {
            return true;
        };
        let Some(entry) = self.accounts.links.get(pu) else {
            return true;
        };
        let prev = job.template.prev_hash;
        if entry.upstream_tip.is_some_and(|t| t != prev) {
            return true;
        }
        if let Some(s) = &job.sv2 {
            if entry.declared_tip.is_some_and(|t| t != prev)
                || s.session != entry.session_seq
                || entry.channel.is_none()
            {
                return true;
            }
            use std::ops::Bound::{Excluded, Unbounded};
            let superseded = self
                .jobs
                .range((Excluded(job.job_id), Unbounded))
                .filter(|(_, j)| {
                    j.account == Some(account_id) && j.template.prev_hash == job.template.prev_hash
                })
                .filter_map(|(_, j)| j.sv2.as_ref())
                .any(|n| n.session == s.session && n.min_ntime != s.min_ntime);
            if superseded {
                return true;
            }
        }
        if let Some(s) = &job.sv1 {
            let link = entry.sv1.as_ref();
            if s.session != entry.session_seq || link.is_none_or(|l| s.clean_gen < l.clean_gen) {
                return true;
            }
        }
        false
    }

    /// Length of an account's SV2 outbox (used by Q7 to defer block-level account SV2
    /// dispatches until Attempt 1 to `bitcoind` finishes).
    pub(crate) fn account_sv2_outbox_len(&self, account_id: Key32) -> usize {
        self.accounts
            .by_id
            .get(&account_id)
            .and_then(|pu| self.accounts.links.get(pu))
            .map_or(0, |e| e.outbox.len())
    }

    /// Drain newly pushed account SV2 outbox items from `from_len..` to defer them onto
    /// `PendingBlockSubmit` until Attempt 1 to `bitcoind` finishes (Q7).
    pub(crate) fn pop_account_sv2_outbox_tail(
        &mut self,
        account_id: Key32,
        from_len: usize,
    ) -> Vec<AccountOutgoing> {
        let Some(pu) = self.accounts.by_id.get(&account_id).cloned() else {
            return Vec::new();
        };
        let Some(entry) = self.accounts.links.get_mut(&pu) else {
            return Vec::new();
        };
        if from_len >= entry.outbox.len() {
            return Vec::new();
        }
        let held: Vec<AccountOutgoing> = entry.outbox.drain(from_len..).collect();
        entry.deferred.extend(held.iter().filter_map(|o| match o {
            AccountOutgoing::Share { tag, .. } => Some(*tag),
            _ => None,
        }));
        held
    }

    /// Release deferred account SV2 `Solution` / `Share` items after Attempt 1 to `bitcoind`
    /// finishes (Q7).
    pub(crate) fn release_deferred_account_sv2(
        &mut self,
        prev_hash: Hash32,
        deferred: Option<(Key32, u64, Vec<AccountOutgoing>)>,
    ) {
        let Some((account_id, session, items)) = deferred else {
            return;
        };
        if items.is_empty() {
            return;
        }
        let Some(pu) = self.accounts.by_id.get(&account_id).cloned() else {
            return;
        };
        let now = self.now();
        let mut dropped_rows = Vec::new();
        {
            let Some(entry) = self.accounts.links.get_mut(&pu) else {
                return;
            };
            for item in &items {
                if let AccountOutgoing::Share { tag, .. } = item {
                    entry.deferred.remove(tag);
                }
            }
            let tip_moved = entry.declared_tip.is_some_and(|t| t != prev_hash);
            if entry.session_seq == session && entry.channel.is_some() && !tip_moved {
                entry.outbox.extend(items);
                return;
            }
            let why = if tip_moved { "stale-tip" } else { "link-down" };
            // R6: A deferred share that was never sent must end `Dropped`, not `Unconfirmed`.
            for item in items {
                if let AccountOutgoing::Share { tag, .. } = item {
                    if let Some(mut row) = entry.pending.remove(&tag) {
                        row.verdict = PoolVerdict::Dropped;
                        row.code = Some(why.into());
                        row.updated_ms = now;
                        dropped_rows.push(row);
                    }
                }
            }
        }
        for row in dropped_rows {
            let r = self.store.set_account_pool_verdict(&row);
            self.check_store("account_pool_share", r);
        }
    }

    /// Queue a pool-target share on an account's SV2 link (before local
    /// accounting, ordering invariant 3) and return the `account_pool_shares`
    /// row (when `meets_pool`) to be committed atomically with `account_receipts`
    /// in the share group-commit transaction.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn queue_account_sv2_share(
        &mut self,
        account_id: Key32,
        npub: Key32,
        job: &Job,
        s: &Sv2Job,
        share_hash: Key32,
        share: Sv2Share,
        meets_pool: bool,
        meets_bitcoin: bool,
        track_pending: bool,
    ) -> Option<AccountPoolShareRow> {
        let now = self.now();
        let skim = self.cfg.cheats.skim_account;
        let pu = self.accounts.by_id.get(&account_id)?.clone();
        let mut diverted: Option<Sv2Share> = None;
        let row = {
            let entry = self.accounts.links.get_mut(&pu)?;
            if meets_bitcoin && s.session == entry.session_seq && entry.channel.is_some() {
                entry.outbox.push(AccountOutgoing::Solution {
                    sv2_job: s.sv2_job,
                    share: share.clone(),
                });
            }
            if !track_pending {
                // P-H12: Uncredited block-level share — forward the block share
                // to the pool (Invariant 1c) without inserting into
                // `entry.pending` so no orphan `account_pool_shares` row can be
                // written without an `AccountReceipt`. So does one the database
                // could not take: the block is the miner's all the same.
                if meets_bitcoin && s.session == entry.session_seq && entry.channel.is_some() {
                    let tag = entry.next_tag;
                    entry.next_tag += 1;
                    entry.outbox.push(AccountOutgoing::Share {
                        sv2_job: s.sv2_job,
                        tag,
                        share,
                        is_block: true,
                    });
                }
                return None;
            }
            if !meets_pool {
                return None;
            }
            let tag = entry.next_tag;
            entry.next_tag += 1;
            let mut row = AccountPoolShareRow {
                share_hash,
                account_id,
                npub,
                job_id: job.job_id,
                pool_job_id: s.pool_job_id,
                channel_id: s.channel_id,
                target: s.pool_bits,
                seq: None,
                verdict: PoolVerdict::Pending,
                code: None,
                ack_seq: None,
                block: meets_bitcoin,
                created_ms: now,
                updated_ms: now,
                pool: s.pool.clone(),
            };
            if skim {
                entry.skim_counter += 1;
                if entry.skim_counter % 4 == 0 {
                    // Cheat `skim_account` (L5): divert every 4th pool-target share
                    // away from the miner's account onto the hub's own primary
                    // upstream outbox while reporting it as accepted so Rule 11(b)
                    // catches the divergence against the pool's statement.
                    diverted = Some(share);
                    row.verdict = PoolVerdict::Accepted;
                    row
                } else if s.session != entry.session_seq || entry.channel.is_none() {
                    row.verdict = PoolVerdict::Dropped;
                    row.code = Some("link-down".into());
                    row
                } else {
                    entry.outbox.push(AccountOutgoing::Share {
                        sv2_job: s.sv2_job,
                        tag,
                        share,
                        is_block: meets_bitcoin,
                    });
                    entry.pending.insert(tag, row.clone());
                    row
                }
            } else if s.session != entry.session_seq || entry.channel.is_none() {
                row.verdict = PoolVerdict::Dropped;
                row.code = Some("link-down".into());
                row
            } else {
                entry.outbox.push(AccountOutgoing::Share {
                    sv2_job: s.sv2_job,
                    tag,
                    share,
                    is_block: meets_bitcoin,
                });
                entry.pending.insert(tag, row.clone());
                row
            }
        };
        // Only touched under `CheatFlags::skim_account` (never on honest hubs).
        if let Some(share) = diverted {
            if self.upstream_active_pool().0 == 0 && self.sv2.channel.is_some() {
                if let Some(hub_sv2_job) = self
                    .current_job_on(Path::Upstream)
                    .and_then(|j| j.sv2.as_ref().map(|js| js.sv2_job))
                {
                    let hub_tag = self.sv2.next_tag;
                    self.sv2.next_tag += 1;
                    self.sv2.outbox.push(crate::sv2_upstream::Outgoing::Share {
                        sv2_job: hub_sv2_job,
                        tag: hub_tag,
                        share,
                        is_block: false,
                    });
                }
            }
        }
        Some(row)
    }

    /// Queue a pool-target share on an account's SV1 link (before local
    /// accounting, ordering invariant 3) and return the `account_pool_shares`
    /// row (when `meets_pool`) to be committed atomically with `account_receipts`
    /// in the share group-commit transaction. A block-level one is on disk
    /// (`sv1_submits`) before the miner is answered.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn queue_account_sv1_share(
        &mut self,
        account_id: Key32,
        npub: Key32,
        job: &Job,
        s: &Sv1Job,
        share_hash: Key32,
        share: sv1_link::Sv1Share,
        meets_pool: bool,
        meets_bitcoin: bool,
        target_bits: u32,
        track_pending: bool,
    ) -> Option<AccountPoolShareRow> {
        let now = self.now();
        let skim = self.cfg.cheats.skim_account;
        let pu = self.accounts.by_id.get(&account_id)?.clone();
        let mut diverted: Option<sv1_link::Sv1Share> = None;
        let mut block = meets_bitcoin.then(|| Sv1Block {
            share: share.clone(),
            share_hash,
            session: s.session,
            clean_gen: s.clean_gen,
            retry: false,
        });
        let entry = self.accounts.links.get_mut(&pu)?;
        let (epoch, tag) = (entry.epoch, entry.next_tag);
        let row = if !track_pending || !meets_pool {
            if !meets_bitcoin || s.session != entry.session_seq || entry.sv1.is_none() {
                return None;
            }
            entry.next_tag += 1;
            entry.outbox.push(AccountOutgoing::Sv1Share { tag, share });
            None
        } else {
            entry.next_tag += 1;
            let mut row = AccountPoolShareRow {
                share_hash,
                account_id,
                npub,
                job_id: job.job_id,
                pool_job_id: s.pool_job_num,
                channel_id: 0,
                target: target_bits,
                seq: None,
                verdict: PoolVerdict::Pending,
                code: None,
                ack_seq: None,
                block: meets_bitcoin,
                created_ms: now,
                updated_ms: now,
                pool: s.pool.clone(),
            };
            let row = if skim {
                entry.skim_counter += 1;
                if entry.skim_counter % 4 == 0 {
                    diverted = Some(share);
                    block = None;
                    row.verdict = PoolVerdict::Accepted;
                    row
                } else if s.session != entry.session_seq || entry.sv1.is_none() {
                    block = None;
                    row.verdict = PoolVerdict::Dropped;
                    row.code = Some("link-down".into());
                    row
                } else {
                    entry.outbox.push(AccountOutgoing::Sv1Share { tag, share });
                    entry.pending.insert(tag, row.clone());
                    row
                }
            } else if s.session != entry.session_seq || entry.sv1.is_none() {
                block = None;
                row.verdict = PoolVerdict::Dropped;
                row.code = Some("link-down".into());
                row
            } else {
                entry.outbox.push(AccountOutgoing::Sv1Share { tag, share });
                entry.pending.insert(tag, row.clone());
                row
            };
            Some(row)
        };
        if let Some(b) = block {
            // In memory first: a block goes to the pool whether or not the database takes it.
            entry.sv1_blocks.insert(tag, b.clone());
            if self.storage_error.is_none() {
                let r = self.store.put_account_sv1_block(
                    &share_hash,
                    (&account_id, epoch),
                    b.session,
                    &b.share,
                    now,
                );
                if r.is_err() {
                    // It gets no receipt, so no `account_pool_shares` row either (P-H12).
                    if let Some(entry) = self.accounts.links.get_mut(&pu) {
                        entry.pending.remove(&tag);
                    }
                }
                self.check_store("account block", r);
            }
        }
        // Only touched under `CheatFlags::skim_account` (never on honest hubs).
        if let Some(share) = diverted {
            if self.upstream_active_pool().0 == 0 && self.sv2.sv1.is_some() {
                let hub_tag = self.sv2.next_tag;
                self.sv2.next_tag += 1;
                self.sv2
                    .outbox
                    .push(crate::sv2_upstream::Outgoing::Sv1Share {
                        tag: hub_tag,
                        share,
                    });
            }
        }
        row
    }

    /// A block found on a miner's own SV2 account by a hub whose database failed: what the JDS and
    /// the pool are to have of it once `bitcoind` was given it, credited to nobody and written
    /// nowhere. Nothing if the session it was found on has ended.
    pub(crate) fn emergency_account_sv2_block(
        &mut self,
        account_id: Key32,
        job: &Job,
        s: &Sv2Job,
        share_hash: Key32,
        share: Sv2Share,
    ) -> Option<(Key32, u64, Vec<AccountOutgoing>)> {
        let before = self.account_sv2_outbox_len(account_id);
        let nobody = Key32::default();
        self.queue_account_sv2_share(
            account_id, nobody, job, s, share_hash, share, false, true, false,
        );
        let held = self.pop_account_sv2_outbox_tail(account_id, before);
        (!held.is_empty()).then_some((account_id, s.session, held))
    }

    /// A block found on a miner's own SV1 account by a hub whose database failed: to the
    /// session it was found on, once, credited to nobody and written nowhere.
    pub(crate) fn emergency_account_sv1_block(
        &mut self,
        account_id: Key32,
        job: &Job,
        s: &Sv1Job,
        share_hash: Key32,
        share: sv1_link::Sv1Share,
    ) {
        let pu = self.accounts.by_id.get(&account_id);
        let Some(entry) = pu.and_then(|pu| self.accounts.links.get(pu)) else {
            return;
        };
        if entry
            .sv1_blocks
            .values()
            .any(|b| b.share_hash == share_hash)
        {
            return;
        }
        tracing::error!(
            block = %btc::display_hex(&share_hash.0),
            account = %account_id.short(),
            "sending a miner's own pool a block the database could not record"
        );
        let nobody = Key32::default();
        self.queue_account_sv1_share(
            account_id, nobody, job, s, share_hash, share, false, true, 0, false,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::ChainBackend;
    use crate::config::HubConfig;
    use hubledger::btc::TxOut;
    use hubledger::keys::SigningKey;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use sv1_link::NegotiatedMode;

    struct SlowChain {
        calls: AtomicUsize,
        delay: Duration,
    }

    impl ChainBackend for SlowChain {
        fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn tip(&self) -> Result<(u32, Hash32)> {
            Ok((100, [0x11; 32]))
        }
        fn template(&self) -> Result<Template> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.delay);
            Ok(Template {
                height: 101 + n as u32,
                prev_hash: [0x11; 32],
                version: 0x2000_0000,
                bits: 0x207f_ffff,
                curtime: 1_700_000_000 + n as u32,
                mintime: 1_700_000_000,
                coinbase_value: 5_000_000_000,
                txids: vec![],
                wtxids: vec![],
                txs: vec![],
                witness_commitment: None,
            })
        }
        fn submit_block(&self, _block_hex: &[u8]) -> Result<Option<String>> {
            Ok(None)
        }
        fn sign_payments(
            &self,
            _from_script: &[u8],
            _outputs: &[TxOut],
        ) -> Result<(Hash32, Vec<u8>)> {
            Ok(([0; 32], vec![]))
        }
        fn coinbase_at(&self, _height: u32) -> Result<Option<(Hash32, Vec<TxOut>)>> {
            Ok(None)
        }
    }

    /// M5 regression: 32 concurrent callers racing `TemplateCache::get` coalesce
    /// onto a single `template()` call without losing wakeups, and a cancelled
    /// waiter unblocks immediately.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn template_cache_concurrent_stress_and_cancel() {
        let cache = Arc::new(TemplateCache::default());
        let slow = Arc::new(SlowChain {
            calls: AtomicUsize::new(0),
            delay: Duration::from_millis(15),
        });
        let chain: Arc<dyn ChainBackend> = slow.clone();

        for round in 0..5 {
            let mut handles = Vec::new();
            for i in 0..32usize {
                let cache = cache.clone();
                let chain = chain.clone();
                let (cancel_tx, mut cancel_rx) = watch::channel(false);
                if round == 2 && i == 0 {
                    let _ = cancel_tx.send(true);
                }
                handles.push(tokio::spawn(async move {
                    let _keep = cancel_tx;
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        cache.get(
                            &chain,
                            Some([0x11; 32]),
                            Duration::from_secs(2),
                            round % 2 == 1,
                            &mut cancel_rx,
                        ),
                    )
                    .await
                    .expect("TemplateCache::get hung (lost wakeup!)")
                }));
            }
            let mut ok = 0usize;
            let mut cancelled = 0usize;
            for h in handles {
                match h.await.unwrap() {
                    Ok(_) => ok += 1,
                    Err(_) => cancelled += 1,
                }
            }
            if round == 2 {
                assert_eq!(cancelled, 1);
                assert_eq!(ok, 31);
            } else {
                assert_eq!(ok, 32);
            }
        }
        // Single-flight coalescing: far fewer backend calls than 5 * 32 = 160.
        let calls = slow.calls.load(Ordering::SeqCst);
        assert!(
            calls <= 15,
            "expected single-flight coalescing, got {calls}"
        );
    }

    #[test]
    fn sv2_identity_refusal_codes_are_narrow() {
        assert!(is_sv2_identity_refusal("invalid-user-identity"));
        assert!(is_sv2_identity_refusal("INVALID-USER-IDENTITY"));
        assert!(is_sv2_identity_refusal("unknown-user"));
        assert!(is_sv2_identity_refusal("unknown-user-identity"));
        assert!(!is_sv2_identity_refusal("channel-capacity-exhausted"));
        assert!(!is_sv2_identity_refusal("rate-limited"));
        assert!(!is_sv2_identity_refusal("max-target-out-of-range"));
    }

    /// M3 + M4 regression: rapid refuse -> re-acquire isolates account epochs so
    /// stale `AccountGuard` drops and stale task hooks never corrupt the newer
    /// entry's `sessions`, `task_running`, or `session_seq`, and a live refusal
    /// keeps an `account_outages` row open until the refused generation's
    /// attached session guard drops.
    #[test]
    fn epoch_isolation_on_rapid_refuse_and_reacquire() {
        let cfg = HubConfig::from_toml(
            r#"
[identity]
payout_address = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"

[network]
chain = "regtest"

[split]
default = 50

[[stratum]]
listen = "127.0.0.1:3333"
path = "split"

[upstream]
name = "sim-primary"
protocol = "sv1"
pool = "127.0.0.1:3334"
user_identity = "hub.arr1"
allow_miner_accounts = true
max_miner_accounts = 8
"#,
        )
        .unwrap();

        let key = SigningKey::from_seed("epoch-test-hub");
        let chain: Arc<dyn ChainBackend> = Arc::new(SlowChain {
            calls: AtomicUsize::new(0),
            delay: Duration::from_millis(1),
        });
        let clock = hubledger::util::Clock::starting_at(1_700_000_000_000);
        let mut eng = Engine::with_clock(cfg, key, chain, None, None, clock.clone()).unwrap();
        // Publish and activate terms permitting arrangement 2.
        eng.sync_terms().unwrap();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let miner = Key32([0xaa; 32]);

        // Epoch 1 acquire + link up.
        let p1 = eng.account_acquire(ip, miner, "alice.rig").unwrap();
        assert_eq!(p1.epoch, 1);
        let s1 = eng
            .account_sv1_link_up(
                "alice.rig",
                p1.epoch,
                &SessionInfo {
                    difficulty: 1.0,
                    version_mask: 0,
                    extranonce2_size: 8,
                    mode: NegotiatedMode::StandardSv1,
                    extranonce1: vec![0; 4],
                },
            )
            .unwrap();
        assert_eq!(s1, 1);

        // Pool refuses epoch 1 while 1 session is still attached -> M3 opens outage,
        // sticky cancel flips to true, and refusal is cached.
        eng.account_refused("alice.rig", p1.epoch, "invalid-user-identity");
        assert!(*p1.cancel_rx.borrow(), "cancel_rx must be sticky true");
        assert!(!eng.account_is_alive("alice.rig", p1.epoch));
        let outages = eng
            .store
            .account_outages(&p1.account_id, 0, u64::MAX)
            .unwrap();
        assert_eq!(outages.len(), 1);
        assert!(
            outages[0].end_ms.is_none(),
            "refusal outage must stay open while session is attached"
        );

        // Advance clock past refusal cache TTL and re-acquire as Epoch 2 BEFORE
        // epoch 1's stale guard/task finishes!
        clock.advance_ms((REFUSED_CACHE_TTL_MS + 1_000) as i64);
        let p2 = eng.account_acquire(ip, miner, "alice.rig").unwrap();
        assert_eq!(p2.epoch, 2);
        let s2 = eng
            .account_sv1_link_up(
                "alice.rig",
                p2.epoch,
                &SessionInfo {
                    difficulty: 1.0,
                    version_mask: 0,
                    extranonce2_size: 8,
                    mode: NegotiatedMode::StandardSv1,
                    extranonce1: vec![0; 4],
                },
            )
            .unwrap();
        assert_eq!(s2, 2, "session_seq must be globally monotonic, not reset");

        // Stale Epoch 1 task hooks and AccountGuard drop MUST NOT touch Epoch 2!
        assert!(!eng.account_is_alive("alice.rig", p1.epoch));
        eng.account_task_finished("alice.rig", p1.epoch);
        assert!(
            eng.accounts.links["alice.rig"].task_running,
            "stale task_finished must not clear epoch 2 task_running"
        );
        eng.account_session_released("alice.rig", p1.epoch);
        assert_eq!(
            eng.accounts.links["alice.rig"].sessions, 1,
            "stale AccountGuard drop must not decrement epoch 2 sessions"
        );
        // Meanwhile, releasing epoch 1's session closed epoch 1's refusal outage!
        let outages = eng
            .store
            .account_outages(&p1.account_id, 0, u64::MAX)
            .unwrap();
        assert_eq!(outages.len(), 1);
        assert!(
            outages[0].end_ms.is_some(),
            "refusal outage must close once epoch 1's last session releases"
        );

        // Stale epoch 1 refusal must not evict epoch 2.
        eng.account_refused("alice.rig", p1.epoch, "invalid-user-identity");
        assert!(eng.account_is_alive("alice.rig", p2.epoch));
    }

    /// S1 regression: per-account SV2 `nominal_hashrate` never inherits a
    /// 50 PH/s hub-wide `[upstream] nominal_hashrate`; it starts from a
    /// single-worker Stratum default and switches to that account's observed
    /// hashrate once shares arrive.
    #[test]
    fn account_nominal_hashrate_uses_observed_or_single_worker_default() {
        let cfg = HubConfig::from_toml(
            r#"
[identity]
payout_address = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"

[network]
chain = "regtest"

[split]
default = 50

[[stratum]]
listen = "127.0.0.1:3333"
path = "split"
start_difficulty = 1024.0
min_difficulty = 1.0
vardiff_target_secs = 15

[upstream]
name = "sim-primary"
protocol = "sv1"
pool = "127.0.0.1:3334"
user_identity = "hub.arr1"
nominal_hashrate = 5e16
allow_miner_accounts = true
"#,
        )
        .unwrap();

        let key = SigningKey::from_seed("acct-hr-hub");
        let chain: Arc<dyn ChainBackend> = Arc::new(SlowChain {
            calls: AtomicUsize::new(0),
            delay: Duration::from_millis(1),
        });
        let clock = hubledger::util::Clock::starting_at(1_700_000_000_000);
        let mut eng = Engine::with_clock(cfg, key, chain, None, None, clock.clone()).unwrap();
        eng.sync_terms().unwrap();

        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let miner = Key32([0xbb; 32]);
        let plan = eng.account_acquire(ip, miner, "alice.s19").unwrap();

        // Before any shares: single-worker initial target (~293.2 GH/s), NOT 50 PH/s!
        let init_hr = eng.account_nominal_hashrate("alice.s19");
        let expected_init = (1024.0 * 4_294_967_296.0 / 15.0) as f32;
        assert!(
            (init_hr - expected_init).abs() / expected_init < 1e-4,
            "expected ~{expected_init}, got {init_hr}"
        );
        assert!(
            init_hr < 1e12,
            "must not inherit 50 PH/s hub nominal_hashrate"
        );

        // Record 60s of shares at ~100 TH/s (~23,283 diff/s -> 4 shares of diff 349,250 every 15s).
        // weight = diff * 65536; 100e12 * 60 / 2^32 = 1_396_983.86 diff total -> 5 samples over 60s.
        let wt_per_share = (279_397u64) * 65_536;
        let t0 = clock.now_ms();
        for i in 0..5u64 {
            let ts = t0 + i * 15_000;
            clock.advance_ms(if i == 0 { 0 } else { 15_000 });
            eng.record_account_work(&plan.account_id, ts, wt_per_share);
        }
        let obs_hr = eng.account_nominal_hashrate("alice.s19");
        assert!(
            obs_hr > 9.0e13 && obs_hr < 1.1e14,
            "expected ~100 TH/s observed account hashrate, got {obs_hr}"
        );
    }

    /// Y3 / B11: Per-account rejection codes from both `account_share_final` and
    /// `account_shares_final_batch` are truncated to 128 chars before storing.
    #[test]
    fn b11_per_account_rejection_code_is_truncated_to_128_chars() {
        let cfg = HubConfig::from_toml(
            r#"
[identity]
payout_address = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"

[network]
chain = "regtest"

[split]
default = 50

[[stratum]]
listen = "127.0.0.1:3333"
path = "split"

[upstream]
name = "sim-primary"
protocol = "sv1"
pool = "127.0.0.1:3334"
user_identity = "hub.arr1"
allow_miner_accounts = true
"#,
        )
        .unwrap();

        let key = SigningKey::from_seed("acct-b11-hub");
        let chain: Arc<dyn ChainBackend> = Arc::new(SlowChain {
            calls: AtomicUsize::new(0),
            delay: Duration::from_millis(1),
        });
        let clock = hubledger::util::Clock::starting_at(1_700_000_000_000);
        let mut eng = Engine::with_clock(cfg, key, chain, None, None, clock.clone()).unwrap();
        eng.sync_terms().unwrap();

        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let miner = Key32([0xcc; 32]);
        let plan = eng.account_acquire(ip, miner, "bob.rig").unwrap();

        let make_row = |byte: u8| AccountPoolShareRow {
            share_hash: Key32([byte; 32]),
            account_id: plan.account_id,
            npub: miner,
            job_id: 1,
            pool_job_id: 1,
            channel_id: 0,
            target: 0x207f_ffff,
            seq: None,
            verdict: PoolVerdict::Pending,
            code: None,
            ack_seq: None,
            block: false,
            created_ms: clock.now_ms(),
            updated_ms: clock.now_ms(),
            pool: "sim-primary".into(),
        };
        for tag in [1, 2] {
            let row = make_row(tag);
            crate::store::Store::write_account_pool_share(eng.store.conn(), &row).unwrap();
            let entry = eng.accounts.links.get_mut("bob.rig").unwrap();
            entry.pending.insert(u64::from(tag), row);
        }

        let long_single = format!("single-{}", "x".repeat(500));
        let long_batch = format!("batch-{}", "y".repeat(500));
        eng.account_share_final(
            "bob.rig",
            plan.epoch,
            1,
            PoolVerdict::Rejected,
            Some(long_single),
            None,
        );
        eng.account_shares_final_batch(
            "bob.rig",
            plan.epoch,
            [2],
            PoolVerdict::Rejected,
            Some(&long_batch),
            None,
        );

        let rows = eng
            .store
            .account_pool_shares(&miner, 0, u64::MAX / 2)
            .unwrap();
        assert_eq!(rows.len(), 2);
        for row in &rows {
            let code = row.code.as_deref().expect("rejection code stored");
            assert_eq!(
                code.chars().count(),
                128,
                "stored account rejection code must be truncated to 128 chars, got {}",
                code.chars().count()
            );
        }
    }

    /// B9: a miner account's job keeps no snapshot, and is a job all the same. While the ledger
    /// is frozen none is issued, though the pool took the job set, or sent its SV1 job, first.
    #[test]
    fn b9_a_frozen_ledger_issues_no_account_job() {
        let cfg = HubConfig::from_toml(
            r#"
[identity]
payout_address = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"

[network]
chain = "regtest"

[split]
default = 50

[[stratum]]
listen = "127.0.0.1:3333"
path = "split"

[upstream]
name = "sim-primary"
protocol = "sv1"
pool = "127.0.0.1:3334"
user_identity = "hub.arr1"
allow_miner_accounts = true
"#,
        )
        .unwrap();
        for frozen in [false, true] {
            let chain = Arc::new(SlowChain {
                calls: AtomicUsize::new(0),
                delay: Duration::ZERO,
            });
            let clock = hubledger::util::Clock::starting_at(1_700_000_000_000);
            let key = SigningKey::from_seed("frozen-account-hub");
            let mut e =
                Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock).unwrap();
            e.sync_terms().unwrap();
            let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
            let (user, npub) = ("alice.rig", Key32([0xaa; 32]));
            let p = e.account_acquire(ip, npub, user).unwrap();
            let info = ChannelInfo {
                channel_id: 1,
                extranonce_prefix: vec![0; 4],
                extranonce_size: 16,
                target: [0xff; 32],
                group_channel_id: 0,
                pool_outputs: vec![sv2_link::coinbase::TxOut {
                    value: 0,
                    script: vec![0x51],
                }],
                pool_flags: 0,
                jds_flags: 0,
            };
            let s = e.account_sv2_link_up(user, p.epoch, info).unwrap();
            let due = e.account_sv2_job_due(user, p.epoch, s);
            assert!(matches!(due, AccountDue::Declare { .. }));
            let mut t = chain.template().unwrap();
            t.witness_commitment = Some(crate::chain::witness_commitment_script(&[]));
            e.account_sv2_prepare_declare(user, p.epoch, s, t)
                .unwrap()
                .unwrap();
            e.accounts
                .links
                .get_mut(user)
                .unwrap()
                .declaring
                .as_mut()
                .unwrap()
                .sv2_job = Some(7);
            if frozen {
                e.freeze_payments("a test".into(), true);
            }
            let taken = Sv2Event::JobActive {
                job: 7,
                pool_job_id: 70,
                target: [0xff; 32],
            };
            e.account_sv2_event(user, p.epoch, s, taken, None);
            assert_eq!(e.jobs.is_empty(), frozen, "SV2");
            if frozen {
                let due = e.account_sv2_job_due(user, p.epoch, s);
                assert!(matches!(due, AccountDue::Idle), "nor another declared");
            }

            e.jobs.clear();
            let info = SessionInfo {
                difficulty: 1.0,
                version_mask: 0,
                extranonce2_size: 8,
                mode: NegotiatedMode::StandardSv1,
                extranonce1: vec![0; 4],
            };
            let s = e.account_sv1_link_up(user, p.epoch, &info).unwrap();
            let sent = PoolJob {
                pool_job_id: "1".into(),
                short_job_id: Some(1),
                prevhash_stratum: "00".repeat(32),
                prev_hash: [7; 32],
                pool_coinb1: vec![1, 2, 3],
                pool_coinb2: vec![4, 5, 6],
                hub_coinb1: vec![1, 2, 3, 0xaa],
                hub_coinb2: vec![4, 5, 6],
                en2_pad_len: 0,
                merkle_branch: vec![],
                version: 0x2000_0000,
                nbits: 0x207f_ffff,
                ntime: 1_700_000_000,
                clean_jobs: true,
                difficulty: 1.0,
                version_mask: 0,
            };
            e.account_sv1_event(user, p.epoch, s, Sv1Event::JobActive(sent));
            assert_eq!(e.jobs.is_empty(), frozen, "SV1");
        }
    }

    fn test_account_engine(clock: hubledger::util::Clock) -> (Engine, Arc<SlowChain>) {
        let cfg = HubConfig::from_toml(
            r#"
[identity]
payout_address = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"

[network]
chain = "regtest"

[split]
default = 50

[[stratum]]
listen = "127.0.0.1:3333"
path = "split"

[upstream]
name = "sim-primary"
protocol = "sv1"
pool = "127.0.0.1:3334"
user_identity = "hub.arr1"
allow_miner_accounts = true
retry_secs = 15
"#,
        )
        .unwrap();
        let chain = Arc::new(SlowChain {
            calls: AtomicUsize::new(0),
            delay: Duration::ZERO,
        });
        let key = SigningKey::from_seed("acct-reg-tests");
        let mut e = Engine::with_clock(cfg, key, chain.clone(), None, None, clock).unwrap();
        e.sync_terms().unwrap();
        (e, chain)
    }

    fn test_sv2_channel_info() -> ChannelInfo {
        ChannelInfo {
            channel_id: 1,
            extranonce_prefix: vec![0; 4],
            extranonce_size: 16,
            target: [0xff; 32],
            group_channel_id: 0,
            pool_outputs: vec![sv2_link::coinbase::TxOut {
                value: 0,
                script: vec![0x51],
            }],
            pool_flags: 0,
            jds_flags: 0,
        }
    }

    /// P-H13: After an initial SV2 account declaration fails while
    /// `upstream_tip` is still `None`, `account_sv2_job_due` must preserve
    /// `retry_secs` backoff instead of firing `tip_moved = true` every tick.
    #[test]
    fn p_h13_account_sv2_backoff_preserved_while_upstream_tip_is_none() {
        let clock = hubledger::util::Clock::starting_at(1_700_000_000_000);
        let (mut e, chain) = test_account_engine(clock.clone());
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (user, npub) = ("backoff.rig", Key32([0x11; 32]));
        let tip1 = [0x11; 32];
        let tip2 = [0x22; 32];
        e.record_tip_read(Ok((100, tip1))).unwrap();

        let p = e.account_acquire(ip, npub, user).unwrap();
        let s = e
            .account_sv2_link_up(user, p.epoch, test_sv2_channel_info())
            .unwrap();
        assert!(matches!(
            e.account_sv2_job_due(user, p.epoch, s),
            AccountDue::Declare {
                force_fresh: true,
                ..
            }
        ));

        let mut tmpl = chain.template().unwrap();
        tmpl.prev_hash = tip1;
        tmpl.witness_commitment = Some(crate::chain::witness_commitment_script(&[]));
        e.account_sv2_prepare_declare(user, p.epoch, s, tmpl)
            .unwrap()
            .unwrap();
        e.account_sv2_set_declaring_id(user, p.epoch, s, 1);

        // Initial declaration fails -> enters backoff (`retry_secs = 15`), upstream_tip is still None.
        let act = e.account_sv2_event(
            user,
            p.epoch,
            s,
            Sv2Event::JobFailed {
                job: 1,
                stage: sv2_link::client::JobStage::Declare,
                code: "invalid-job".into(),
            },
            Some(tip1),
        );
        assert!(matches!(act, Sv2EvAction::Continue));
        assert!(e.accounts.links[user].upstream_tip.is_none());

        // Still on tip1 and before retry_secs expires -> MUST stay Idle!
        clock.advance_ms(5_000);
        assert!(
            matches!(e.account_sv2_job_due(user, p.epoch, s), AccountDue::Idle),
            "retry_secs backoff must not be bypassed while upstream_tip is None"
        );

        // Once retry_secs elapses, retry is due without hammering force_fresh.
        clock.advance_ms(11_000);
        assert!(matches!(
            e.account_sv2_job_due(user, p.epoch, s),
            AccountDue::Declare {
                expected_tip: Some(t),
                force_fresh: false,
            } if t == tip1
        ));

        // If tip genuinely changes during backoff, immediately declare on the new tip.
        let mut tmpl = chain.template().unwrap();
        tmpl.prev_hash = tip1;
        tmpl.witness_commitment = Some(crate::chain::witness_commitment_script(&[]));
        e.account_sv2_prepare_declare(user, p.epoch, s, tmpl)
            .unwrap()
            .unwrap();
        e.account_sv2_set_declaring_id(user, p.epoch, s, 2);
        e.account_sv2_event(
            user,
            p.epoch,
            s,
            Sv2Event::JobFailed {
                job: 2,
                stage: sv2_link::client::JobStage::Declare,
                code: "invalid-job".into(),
            },
            Some(tip1),
        );
        assert!(matches!(
            e.account_sv2_job_due(user, p.epoch, s),
            AccountDue::Idle
        ));
        e.record_tip_read(Ok((101, tip2))).unwrap();
        assert!(matches!(
            e.account_sv2_job_due(user, p.epoch, s),
            AccountDue::Declare {
                expected_tip: Some(t),
                force_fresh: false,
            } if t == tip2
        ));
    }

    /// A job set the account's session has no room for never reaches the pool: the entry is as it
    /// was, no outage opens, and another is due at once. A hub whose database failed keeps the
    /// session, for the blocks still found on the jobs it has, and asks for no more of them.
    #[test]
    fn an_account_job_set_with_no_room_is_declared_again() {
        let clock = hubledger::util::Clock::starting_at(1_700_000_000_000);
        let (mut e, chain) = test_account_engine(clock);
        let (user, npub) = ("full.rig", Key32([0x33; 32]));
        let (tip1, tip2) = ([0x11; 32], [0x22; 32]);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let p = e.account_acquire(ip, npub, user).unwrap();
        let s = e
            .account_sv2_link_up(user, p.epoch, test_sv2_channel_info())
            .unwrap();
        e.record_tip_read(Ok((101, tip2))).unwrap();
        let before = (Some(tip1), Some((tip1, 1_700_000_000)));
        let entry = e.accounts.links.get_mut(user).unwrap();
        (entry.declared_tip, entry.min_ntime) = before;
        entry.redeclare = false;

        let mut tmpl = chain.template().unwrap();
        tmpl.prev_hash = tip2;
        tmpl.witness_commitment = Some(crate::chain::witness_commitment_script(&[]));
        e.account_sv2_prepare_declare(user, p.epoch, s, tmpl)
            .unwrap()
            .unwrap();
        assert_eq!(e.accounts.links[user].declared_tip, Some(tip2));
        e.account_sv2_declare_refused(user, p.epoch, s + 1);
        assert!(e.accounts.links[user].declaring.is_some(), "another's");
        e.account_sv2_declare_refused(user, p.epoch, s);
        let entry = &e.accounts.links[user];
        assert!(entry.declaring.is_none() && entry.outage.is_none());
        assert_eq!((entry.declared_tip, entry.min_ntime), before);
        assert!(matches!(
            e.account_sv2_job_due(user, p.epoch, s),
            AccountDue::Declare { .. }
        ));

        let solution = |nonce: u32| AccountOutgoing::Solution {
            sv2_job: 1,
            share: Sv2Share {
                nonce,
                ntime: 1,
                version: 1,
                extranonce: vec![],
            },
        };
        e.accounts.links.get_mut(user).unwrap().outbox = vec![solution(2)];
        e.account_out_again(user, p.epoch, s, vec![solution(1)]);
        e.account_out_again(user, p.epoch, s + 1, vec![solution(9)]);
        let nonces = |out: &[AccountOutgoing]| -> Vec<u32> {
            out.iter()
                .map(|o| match o {
                    AccountOutgoing::Solution { share, .. } => share.nonce,
                    _ => unreachable!(),
                })
                .collect()
        };
        assert_eq!(nonces(&e.accounts.links[user].outbox), [1, 2]);

        e.storage_error = Some("disk full".into());
        assert!(matches!(
            e.account_sv2_job_due(user, p.epoch, s),
            AccountDue::Idle
        ));
        let out = e.take_account_out(user, p.epoch, s);
        assert_eq!(nonces(&out), [1, 2], "still sent");
    }

    /// A miner's own account finds a block with one place left in its session's queue, or none. The
    /// share is held as its solution is, credited or not, and a job set due meanwhile waits: the
    /// session has the solution while its job is the latest declared, then the share, then the set.
    #[tokio::test]
    async fn an_account_job_set_waits_for_a_block_still_to_go() {
        use crate::sv2_upstream::test_session::{share, TestSession};
        for (free, tracked) in [(0, true), (1, true), (1, false)] {
            let (mut e, chain) =
                test_account_engine(hubledger::util::Clock::starting_at(1_700_000_000_000));
            let (user, npub) = ("held.rig", Key32([0x33; 32]));
            let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
            let mut tmpl = chain.template().unwrap();
            tmpl.witness_commitment = Some(crate::chain::witness_commitment_script(&[]));
            let tip = tmpl.prev_hash;
            e.record_tip_read(Ok((tmpl.height - 1, tip))).unwrap();
            let mut t = TestSession::start(&tmpl).await;
            let h = t.h.clone();
            let p = e.account_acquire(ip, npub, user).unwrap();
            let s = e
                .account_sv2_link_up(user, p.epoch, h.channel_info())
                .unwrap();
            let declare = |e: &mut Engine, tmpl: &Template| {
                e.account_sv2_declare(&h, user, p.epoch, s, tmpl.clone())
                    .unwrap()
            };
            assert_eq!(declare(&mut e, &tmpl), Flushed::Sent);
            let first = e.accounts.links[user].declaring.as_ref().unwrap();
            let first = first.sv2_job.unwrap();
            while e.accounts.links[user].declaring.is_some() {
                let ev = tokio::time::timeout(Duration::from_secs(10), t.events.recv());
                let ev = ev.await.expect("no event").expect("the session ended");
                e.account_sv2_event(user, p.epoch, s, ev, Some(tip));
            }
            let job = e.jobs.values().next_back().expect("a job").clone();
            let sv2 = job.sv2.as_ref().unwrap();
            assert_eq!(sv2.sv2_job, first);

            t.fill(free);
            let (id, block) = (p.account_id, Key32([0xb1; 32]));
            e.queue_account_sv2_share(id, npub, &job, sv2, block, share(1), true, true, tracked);
            let before = (e.accounts.links[user].declared_tip, sv2.min_ntime);
            for _ in 0..3 {
                assert_eq!(declare(&mut e, &tmpl), Flushed::Held);
                let entry = &e.accounts.links[user];
                assert!(entry.declaring.is_none());
                assert_eq!((entry.declared_tip, sv2.min_ntime), before);
                assert_eq!(entry.outbox.len(), 2 - free);
                assert!(matches!(
                    entry.outbox.last(),
                    Some(AccountOutgoing::Share { is_block: true, .. })
                ));
                assert_eq!(entry.pending.len(), usize::from(tracked), "none dropped");
            }

            let mut said = t.drain(|| declare(&mut e, &tmpl)).await;
            let next = e.accounts.links[user].declaring.as_ref().unwrap();
            let next = next.sv2_job.unwrap();
            assert!(next > first);
            let active = |ev: &Sv2Event| matches!(ev, Sv2Event::JobActive { .. });
            while !said.iter().any(active) {
                let ev = tokio::time::timeout(Duration::from_secs(10), t.events.recv());
                said.push(ev.await.expect("no event").expect("the session ended"));
            }
            let at = |what: &dyn Fn(&Sv2Event) -> bool| -> Vec<usize> {
                let at = said.iter().enumerate().filter(|(_, ev)| what(ev));
                at.map(|(i, _)| i).collect()
            };
            let pushed = at(&|ev| matches!(ev, Sv2Event::SolutionPushed { job } if *job == first));
            let sent =
                at(&|ev| matches!(ev, Sv2Event::ShareSubmitted { job, .. } if *job == first));
            let declared =
                at(&|ev| matches!(ev, Sv2Event::JobDeclared { job, .. } if *job == next));
            assert_eq!(
                (pushed.len(), sent.len(), declared.len()),
                (1, 1, 1),
                "{said:?}"
            );
            assert!(pushed < sent && sent < declared, "{said:?}");
            let lost = |ev: &Sv2Event| {
                matches!(
                    ev,
                    Sv2Event::SolutionNotPushed { .. } | Sv2Event::ShareDropped { .. }
                )
            };
            assert!(!said.iter().any(lost), "{said:?}");
        }
    }

    /// P-M6 (accounts.rs): covers all 3 Arrangement-2 SV2 edge cases:
    /// 1. `account_sv2_prepare_declare` clamps `curtime` to `min_ntime`.
    /// 2. `JobActive` for a stale tip does not publish stale work and requests redeclare.
    /// 3. Late/unmatched `JobFailed` from an older declaration does not open a false outage.
    #[test]
    fn p_m6_account_sv2_stale_tip_min_ntime_and_late_job_failed() {
        let clock = hubledger::util::Clock::starting_at(1_700_000_000_000);
        let (mut e, chain) = test_account_engine(clock);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (user, npub) = ("edge.rig", Key32([0x22; 32]));
        let tip1 = [0x11; 32];
        let tip2 = [0x22; 32];
        e.record_tip_read(Ok((100, tip1))).unwrap();

        let p = e.account_acquire(ip, npub, user).unwrap();
        let s = e
            .account_sv2_link_up(user, p.epoch, test_sv2_channel_info())
            .unwrap();

        // 1. Seed sticky min_ntime higher than template.curtime -> curtime must be clamped up.
        e.accounts.links.get_mut(user).unwrap().min_ntime = Some((tip1, 1_700_000_500));
        let mut tmpl = chain.template().unwrap();
        tmpl.prev_hash = tip1;
        tmpl.curtime = 1_700_000_100;
        tmpl.mintime = 1_700_000_050;
        tmpl.witness_commitment = Some(crate::chain::witness_commitment_script(&[]));
        e.account_sv2_prepare_declare(user, p.epoch, s, tmpl)
            .unwrap()
            .unwrap();
        let decl_tmpl = &e.accounts.links[user].declaring.as_ref().unwrap().template;
        assert_eq!(decl_tmpl.curtime, 1_700_000_500);
        assert_eq!(decl_tmpl.mintime, 1_700_000_500);
        e.account_sv2_set_declaring_id(user, p.epoch, s, 10);

        // 2. Tip moves to tip2 while job 10 (on tip1) is in flight -> JobActive must NOT publish.
        let act = e.account_sv2_event(
            user,
            p.epoch,
            s,
            Sv2Event::JobActive {
                job: 10,
                pool_job_id: 100,
                target: [0xff; 32],
            },
            Some(tip2),
        );
        assert!(matches!(act, Sv2EvAction::Redeclare));
        assert!(
            e.jobs.is_empty(),
            "stale-tip JobActive must not publish a job"
        );
        assert!(e.accounts.links[user].upstream_tip.is_none());

        // Declare and activate job 11 on tip2.
        e.record_tip_read(Ok((101, tip2))).unwrap();
        let mut tmpl2 = chain.template().unwrap();
        tmpl2.prev_hash = tip2;
        tmpl2.witness_commitment = Some(crate::chain::witness_commitment_script(&[]));
        e.account_sv2_prepare_declare(user, p.epoch, s, tmpl2)
            .unwrap()
            .unwrap();
        e.account_sv2_set_declaring_id(user, p.epoch, s, 11);
        let act = e.account_sv2_event(
            user,
            p.epoch,
            s,
            Sv2Event::JobActive {
                job: 11,
                pool_job_id: 101,
                target: [0xff; 32],
            },
            Some(tip2),
        );
        assert!(matches!(act, Sv2EvAction::Continue));
        assert_eq!(e.accounts.links[user].upstream_tip, Some(tip2));
        assert!(matches!(
            e.accounts.links[user].state,
            AccountStatus::Active
        ));

        // 3. Late JobFailed for old job 10 must be ignored and NOT open an outage.
        let act = e.account_sv2_event(
            user,
            p.epoch,
            s,
            Sv2Event::JobFailed {
                job: 10,
                stage: sv2_link::client::JobStage::CustomJob,
                code: "timeout".into(),
            },
            Some(tip2),
        );
        assert!(matches!(act, Sv2EvAction::Continue));
        assert!(
            matches!(e.accounts.links[user].state, AccountStatus::Active),
            "late JobFailed must not mark active account Down"
        );
        assert!(
            e.accounts.links[user].outage.is_none(),
            "late JobFailed must not open an outage"
        );
    }

    /// The pool's job `id` for a session whose jobs are easier than their blocks.
    fn sv1_pool_job(e: &Engine, id: &str, clean: bool) -> PoolJob {
        PoolJob {
            pool_job_id: id.into(),
            short_job_id: None,
            prevhash_stratum: "00".repeat(32),
            prev_hash: [7; 32],
            pool_coinb1: vec![1, 2, 3],
            pool_coinb2: vec![4, 5, 6],
            hub_coinb1: vec![1, 2, 3, 0xaa],
            hub_coinb2: vec![4, 5, 6],
            en2_pad_len: 0,
            merkle_branch: vec![],
            version: 0x2000_0000,
            nbits: 0x1f7f_ffff,
            ntime: (e.now() / 1000) as u32,
            clean_jobs: clean,
            difficulty: EASY,
            version_mask: 0x1fff_e000,
        }
    }

    fn sv1_session() -> SessionInfo {
        SessionInfo {
            mode: NegotiatedMode::StandardSv1,
            extranonce1: vec![0xaa],
            extranonce2_size: 8,
            version_mask: 0x1fff_e000,
            difficulty: EASY,
        }
    }

    const RIG: &str = "block.rig";
    /// The pool's: easier than `nbits`, so that every block is worth a share.
    const EASY: f64 = 1.0 / 16_777_216.0;

    /// A miner's own SV1 account up with the pool's job, beside the operator's session at the
    /// same pool, of the same number: the engine, the account's epoch and session, and both jobs.
    fn sv1_account(npub: Key32) -> (Engine, u64, u64, Job, Job) {
        let clock = hubledger::util::Clock::starting_at(20_400 * 86_400_000 + 3_600_000);
        let (mut e, _) = test_account_engine(clock);
        e.record_tip_read(Ok((100, [7; 32]))).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let epoch = e.account_acquire(ip, npub, RIG).unwrap().epoch;
        let session = e.account_sv1_link_up(RIG, epoch, &sv1_session()).unwrap();
        let pj = sv1_pool_job(&e, "acct-1", true);
        e.account_sv1_event(RIG, epoch, session, Sv1Event::JobActive(pj));
        let ours = e.upstream_sv1_link_up(&sv1_session());
        assert_eq!(ours, session, "the numbers overlap");
        let pj = sv1_pool_job(&e, "hub-1", true);
        e.upstream_sv1_event(ours, Sv1Event::JobActive(pj)).unwrap();
        let job = |e: &Engine, account: bool| {
            let of = |j: &&Arc<Job>| j.sv1.is_some() && j.account.is_some() == account;
            (**e.jobs.values().find(of).unwrap()).clone()
        };
        let (own, hub) = (job(&e, true), job(&e, false));
        (e, epoch, session, own, hub)
    }

    /// A block on `job` whose second extranonce is all `fill`.
    fn block_on(job: &Job, fill: u8) -> crate::engine::SubmitParams {
        let (en1, en2) = (vec![0; 4], vec![fill; 4]);
        let coinbase = btc::assemble_coinbase(&job.coinb1, &en1, &en2, &job.coinb2);
        let merkle_root = btc::merkle_root_from_branch(&btc::txid(&coinbase), &job.branch);
        let bits = job.template.bits;
        let mut h = btc::Header {
            version: job.template.version,
            prev_hash: job.template.prev_hash,
            merkle_root,
            time: job.template.curtime,
            bits,
            nonce: 0,
        };
        while !hubledger::target::meets(&h.hash(), hubledger::target::from_compact(bits)) {
            h.nonce += 1;
        }
        crate::engine::SubmitParams {
            job_id: job.job_id,
            extranonce1: en1,
            extranonce2: en2,
            ntime: h.time,
            nonce: h.nonce,
            version: h.version,
            target: target_from_difficulty(EASY),
        }
    }

    /// What goes to the pool on the account's session now: tags and second extranonces.
    fn to_account(e: &mut Engine, epoch: u64, session: u64) -> Vec<(u64, [u8; 4])> {
        let of = |o: AccountOutgoing| match o {
            AccountOutgoing::Sv1Share { tag, share } => (tag, share.miner_en2),
            other => panic!("{other:?}"),
        };
        let out = e.take_account_out(RIG, epoch, session);
        out.into_iter().map(of).collect()
    }

    /// The same on the operator's session.
    fn to_hub_pool(e: &mut Engine) -> Vec<(u64, [u8; 4])> {
        let of = |o| match o {
            crate::sv2_upstream::Outgoing::Sv1Share { tag, share } => Some((tag, share.miner_en2)),
            _ => None,
        };
        e.take_upstream_out().into_iter().filter_map(of).collect()
    }

    /// The account, epoch and session of each block in `sv1_submits`.
    fn kept_blocks(e: &Engine) -> Vec<(String, u64, u64)> {
        let sql = "SELECT account_id, epoch, session FROM sv1_submits";
        let mut q = e.store.conn().prepare(sql).unwrap();
        let row = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
            ))
        };
        q.query_map([], row).unwrap().map(|r| r.unwrap()).collect()
    }

    fn dropped(tag: u64, reason: &str) -> Sv1Event {
        Sv1Event::ShareDropped {
            tag,
            reason: reason.into(),
        }
    }

    /// Only the miner's pool can submit a block found on its account. One is on disk before the
    /// miner is answered, and goes to that account's session again when the hub's own side had
    /// no room for it, until the pool's verdict or the session's end.
    #[test]
    fn a_block_on_a_miners_sv1_account_outlives_full_queues() {
        let npub = Key32([0x44; 32]);
        let (mut e, epoch, session, job, _) = sv1_account(npub);
        let verdict = |e: &Engine, n: usize| {
            let rows = e.store.account_pool_shares(&npub, 0, u64::MAX / 2).unwrap();
            assert_eq!(rows.len(), n);
            let last = rows.iter().max_by_key(|r| r.updated_ms).unwrap();
            (last.verdict, last.code.clone())
        };

        let before = crate::store::durable_commits();
        e.submit(npub, "rig", &block_on(&job, 1)).unwrap();
        assert!(crate::store::durable_commits() > before);
        let account = job.account.unwrap().hex();
        assert_eq!(kept_blocks(&e), [(account, epoch, session)]);
        let first = to_account(&mut e, epoch, session);
        assert_eq!(first.len(), 1);
        let tag = first[0].0;

        e.account_drop_shares(RIG, epoch, &[tag], "queue-full");
        assert_eq!(to_account(&mut e, epoch, session), first);
        e.account_sv1_event(RIG, epoch, session, dropped(tag, "in-flight-full"));
        assert_eq!(to_account(&mut e, epoch, session), first);
        assert_eq!(verdict(&e, 1), (PoolVerdict::Pending, None));
        assert!(!e.accounts.links[RIG].may_be_evicted());
        e.account_sv1_event(RIG, epoch, session, Sv1Event::ShareAccepted { tag, seq: 1 });
        assert_eq!(verdict(&e, 1), (PoolVerdict::Accepted, None));
        assert!(kept_blocks(&e).is_empty());
        assert!(e.accounts.links[RIG].sv1_blocks.is_empty());

        // The hub's own refusal for another reason is the last word too.
        e.clock.advance_ms(1);
        e.submit(npub, "rig", &block_on(&job, 2)).unwrap();
        let tag = to_account(&mut e, epoch, session)[0].0;
        e.account_sv1_event(RIG, epoch, session, dropped(tag, "version-mask-violation"));
        assert_eq!(verdict(&e, 2).0, PoolVerdict::Dropped);
        assert!(kept_blocks(&e).is_empty() && to_account(&mut e, epoch, session).is_empty());
        assert!(
            to_hub_pool(&mut e).is_empty(),
            "the operator's session has no part in it"
        );
    }

    /// A block credited to nobody is kept and sent again all the same, and still leaves no
    /// `account_pool_shares` row (P-H12).
    #[test]
    fn an_uncredited_block_on_a_miners_sv1_account_is_sent_again() {
        let npub = Key32([0x45; 32]);
        let (mut e, epoch, session, job, _) = sv1_account(npub);
        e.cfg.storage.simulated_load = false;
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let split = crate::split::Split::Fixed(5000);
        e.open_worker(0, ip, npub, split, job.account, 1, true)
            .unwrap();
        while e.admit_credit(0, npub, e.now()).is_ok() {}
        assert!(e.submit(npub, "rig", &block_on(&job, 1)).is_err());

        let first = to_account(&mut e, epoch, session);
        assert_eq!((first.len(), kept_blocks(&e).len()), (1, 1));
        e.account_drop_shares(RIG, epoch, &[first[0].0], "queue-full");
        assert_eq!(to_account(&mut e, epoch, session), first);
        let accepted = Sv1Event::ShareAccepted {
            tag: first[0].0,
            seq: 1,
        };
        e.account_sv1_event(RIG, epoch, session, accepted);
        assert!(kept_blocks(&e).is_empty());
        let rows = e.store.account_pool_shares(&npub, 0, u64::MAX / 2).unwrap();
        assert!(rows.is_empty());
    }

    /// The database fails as a block on a miner's account is written, and another is found
    /// after: both go to that miner's pool session, once each, and are sent again when it had
    /// no room. The operator's session, of the same number, sees neither.
    #[test]
    fn a_block_the_database_could_not_take_is_sent_to_the_miners_account() {
        let npub = Key32([0x46; 32]);
        let (mut e, epoch, session, job, _) = sv1_account(npub);
        e.store
            .conn()
            .execute_batch("PRAGMA query_only = 1")
            .unwrap();
        for fill in [1, 2, 2] {
            assert!(e.submit(npub, "rig", &block_on(&job, fill)).is_err());
        }
        assert!(e.storage_error.is_some());
        let tick = e.account_sv1_tick(RIG, epoch, session);
        assert!(
            matches!(tick, AccountTick::Keep),
            "the session stays for them"
        );
        let out = to_account(&mut e, epoch, session);
        let en2: Vec<[u8; 4]> = out.iter().map(|o| o.1).collect();
        assert_eq!(en2, [[1; 4], [2; 4]]);
        assert!(
            e.accounts.links[RIG].pending.is_empty(),
            "none has a receipt"
        );

        e.account_drop_shares(RIG, epoch, &[out[1].0], "queue-full");
        e.account_sv1_event(RIG, epoch, session, dropped(out[0].0, "in-flight-full"));
        assert_eq!(to_account(&mut e, epoch, session), out);
        assert!(to_hub_pool(&mut e).is_empty());
    }

    /// Every write to `table` that `when` holds for fails, until it is dropped.
    fn failing(e: &Engine, table: &str, when: &str) {
        let sql = format!(
            "CREATE TEMP TRIGGER disk_full BEFORE INSERT ON {table} WHEN {when}
             BEGIN SELECT RAISE(ABORT, 'disk full'); END;"
        );
        e.store.conn().execute_batch(&sql).unwrap();
    }

    /// The database is well again, the hub is stopped, and the pool takes the blocks of `en2`
    /// after the hub's own side had no room for them: they went to that account alone, are
    /// credited to nobody, and leave no `account_pool_shares` row, here or after a restart.
    fn taken_and_credited_to_nobody(
        e: &mut Engine,
        (epoch, session): (u64, u64),
        en2: &[[u8; 4]],
        name: &str,
    ) {
        e.store
            .conn()
            .execute_batch("DROP TRIGGER disk_full")
            .unwrap();
        assert!(e.storage_error.is_some());
        let out = to_account(e, epoch, session);
        assert_eq!(out.iter().map(|o| o.1).collect::<Vec<_>>(), en2);
        assert!(!e.accounts.links[RIG].may_be_evicted());
        for (i, (tag, _)) in out.iter().enumerate() {
            match i % 2 {
                0 => e.account_drop_shares(RIG, epoch, &[*tag], "queue-full"),
                _ => e.account_sv1_event(RIG, epoch, session, dropped(*tag, "in-flight-full")),
            }
            assert_eq!(to_account(e, epoch, session), [out[i]], "sent again");
        }
        for (n, (tag, _)) in out.iter().enumerate() {
            let (tag, seq) = (*tag, n as u64 + 1);
            for ev in [
                Sv1Event::ShareSubmitted { tag, seq },
                Sv1Event::ShareAccepted { tag, seq },
            ] {
                e.account_sv1_event(RIG, epoch, session, ev);
            }
        }
        assert!(e.accounts.links[RIG].sv1_blocks.is_empty());
        assert!(to_account(e, epoch, session).is_empty() && to_hub_pool(e).is_empty());

        let dir = std::env::temp_dir().join(format!(
            "hb-uncredited-{name}-{}-{}",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("hub.sqlite").to_string_lossy().into_owned();
        let conn = e.store.conn();
        conn.execute("VACUUM INTO ?1", [&path]).unwrap();
        let again = crate::store::Store::open(Some(&path), "full", e.hub_npub()).unwrap();
        for s in [&e.store, &again] {
            for table in ["account_pool_shares", "account_receipts", "shares"] {
                assert_eq!(s.count(table).unwrap(), 0, "{table}");
            }
        }
        assert_eq!(again.count("sv1_submits").unwrap(), 0);
        drop(again);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The block is on disk, and the transaction with its receipt then fails.
    #[test]
    fn a_block_whose_receipt_was_not_committed_leaves_no_pool_share() {
        let npub = Key32([0x49; 32]);
        let (mut e, epoch, session, job, _) = sv1_account(npub);
        failing(&e, "account_receipts", "1");
        assert!(e.submit(npub, "rig", &block_on(&job, 1)).is_err());
        assert_eq!(kept_blocks(&e).len(), 1, "its first write went through");
        assert!(e.accounts.links[RIG].pending.is_empty());
        taken_and_credited_to_nobody(&mut e, (epoch, session), &[[1; 4]], "receipt");
    }

    /// A block is staged, and a later one of the same batch stops the hub before either is
    /// committed.
    #[test]
    fn a_block_whose_batch_was_stopped_leaves_no_pool_share() {
        let npub = Key32([0x4a; 32]);
        let (mut e, epoch, session, job, _) = sv1_account(npub);
        failing(&e, "sv1_submits", "EXISTS (SELECT 1 FROM sv1_submits)");
        let blocks = [block_on(&job, 1), block_on(&job, 2)];
        let batch = blocks
            .each_ref()
            .map(|params| crate::engine::BatchSubmission {
                npub,
                worker: "rig",
                address: None,
                params,
            });
        assert!(e.submit_batch(&batch).iter().all(|r| r.is_err()));
        assert_eq!(kept_blocks(&e).len(), 1, "the first");
        assert!(e.accounts.links[RIG].pending.is_empty());
        taken_and_credited_to_nobody(&mut e, (epoch, session), &[[1; 4], [2; 4]], "batch");
    }

    /// A pool takes no share of another session: a block whose session ended is closed with it,
    /// and is not sent on the next.
    #[test]
    fn a_miners_block_is_closed_with_its_sv1_session() {
        let npub = Key32([0x47; 32]);
        let (mut e, epoch, session, job, _) = sv1_account(npub);
        e.submit(npub, "rig", &block_on(&job, 1)).unwrap();
        let tag = to_account(&mut e, epoch, session)[0].0;
        assert!(e.account_down(RIG, epoch, "link lost", 1_000));
        let rows = e.store.account_pool_shares(&npub, 0, u64::MAX / 2).unwrap();
        assert_eq!(rows[0].verdict, PoolVerdict::Unconfirmed);
        assert!(kept_blocks(&e).is_empty());

        let next = e.account_sv1_link_up(RIG, epoch, &sv1_session()).unwrap();
        e.account_drop_shares(RIG, epoch, &[tag], "queue-full");
        e.account_sv1_event(RIG, epoch, next, dropped(tag, "in-flight-full"));
        assert!(to_account(&mut e, epoch, next).is_empty());
        // One found on the old session's job goes nowhere: that session is gone.
        e.submit(npub, "rig", &block_on(&job, 2)).unwrap();
        assert!(to_account(&mut e, epoch, next).is_empty() && kept_blocks(&e).is_empty());
        assert!(to_hub_pool(&mut e).is_empty());
    }

    /// A block waiting to be sent again is given up for a job that cleans its own lane's session,
    /// and for no other: not another lane's of the same session number, nor any count of jobs
    /// that clean nothing.
    #[test]
    fn only_a_cleaning_job_of_its_own_lane_ends_a_blocks_retry() {
        let npub = Key32([0x48; 32]);
        let (mut e, epoch, session, own, hub) = sv1_account(npub);
        e.submit(npub, "rig", &block_on(&own, 1)).unwrap();
        let ours = to_account(&mut e, epoch, session);
        e.submit(npub, "rig", &block_on(&hub, 2)).unwrap();
        let hubs = to_hub_pool(&mut e);
        assert_eq!((ours.len(), hubs.len()), (1, 1));

        let give = |e: &mut Engine, account: bool, id: &str, clean: bool| {
            let ev = Sv1Event::JobActive(sv1_pool_job(e, id, clean));
            match account {
                true => e.account_sv1_event(RIG, epoch, session, ev),
                false => assert!(e.upstream_sv1_event(session, ev).is_some()),
            }
        };
        for n in 0..10 {
            give(&mut e, true, &format!("acct-n{n}"), false);
            give(&mut e, false, &format!("hub-n{n}"), false);
        }
        for job in [&own, &hub] {
            assert!(!e.jobs.contains_key(&job.job_id), "out of the hub's jobs");
        }
        e.account_drop_shares(RIG, epoch, &[ours[0].0], "queue-full");
        assert_eq!(to_account(&mut e, epoch, session), ours);
        e.upstream_drop_shares(&[hubs[0].0], "queue-full");
        assert_eq!(to_hub_pool(&mut e), hubs);

        // The account's lane is cleaned, and the operator's is not.
        give(&mut e, true, "acct-c", true);
        e.upstream_sv1_event(session, dropped(hubs[0].0, "in-flight-full"));
        assert_eq!(to_hub_pool(&mut e), hubs);
        e.account_sv1_event(RIG, epoch, session, dropped(ours[0].0, "in-flight-full"));
        assert!(to_account(&mut e, epoch, session).is_empty());
        assert_eq!(kept_blocks(&e).len(), 1, "the operator's");

        // The other way round.
        let own = e.jobs.values().rev().find(|j| j.account.is_some()).unwrap();
        let own = (**own).clone();
        e.submit(npub, "rig", &block_on(&own, 3)).unwrap();
        let ours = to_account(&mut e, epoch, session);
        give(&mut e, false, "hub-c", true);
        e.account_drop_shares(RIG, epoch, &[ours[0].0], "queue-full");
        assert_eq!(to_account(&mut e, epoch, session), ours);
        e.upstream_drop_shares(&[hubs[0].0], "queue-full");
        assert!(to_hub_pool(&mut e).is_empty());
        assert_eq!(kept_blocks(&e).len(), 1, "the account's");
    }

    /// A pool that cleaned its jobs takes no block on them again, whatever became of the job that
    /// did it: a block queued again before it came is not sent, nor queued again after, on either
    /// lane. One not sent yet goes the first time, and one the pool has waits for its verdict.
    #[test]
    fn a_cleaned_job_ends_its_lanes_retries_queued_or_not_and_issued_or_not() {
        for account in [true, false] {
            for stopped in [false, true] {
                a_clean_ends_the_retries_of(account, stopped);
            }
        }
    }

    /// The above on one lane, with the hub's database failed (`stopped`) or not as the cleaning
    /// job comes. The other lane is never cleaned.
    fn a_clean_ends_the_retries_of(account: bool, stopped: bool) {
        let what = format!("account: {account}, stopped: {stopped}");
        let npub = Key32([0x4b; 32]);
        let (mut e, epoch, session, own, hub) = sv1_account(npub);
        let (job, other) = if account { (&own, &hub) } else { (&hub, &own) };
        let out = |e: &mut Engine, account: bool| match account {
            true => to_account(e, epoch, session),
            false => to_hub_pool(e),
        };
        let event = |e: &mut Engine, account: bool, ev: Sv1Event| match account {
            true => {
                e.account_sv1_event(RIG, epoch, session, ev);
            }
            false => {
                e.upstream_sv1_event(session, ev);
            }
        };
        let full = |e: &mut Engine, account: bool, tag: u64| match account {
            true => e.account_drop_shares(RIG, epoch, &[tag], "queue-full"),
            false => e.upstream_drop_shares(&[tag], "queue-full"),
        };
        let find = |e: &mut Engine, job: &Job, account: bool, fill: u8| {
            e.submit(npub, "rig", &block_on(job, fill)).unwrap();
            let sent = out(e, account);
            assert_eq!(sent.len(), 1, "{what}");
            sent[0]
        };
        // One the pool has, one to be sent again, one sent and refused later, one not sent yet.
        let with_pool = find(&mut e, job, account, 1);
        let submitted = Sv1Event::ShareSubmitted {
            tag: with_pool.0,
            seq: 1,
        };
        event(&mut e, account, submitted);
        let in_flight = find(&mut e, job, account, 2);
        let again = find(&mut e, job, account, 3);
        let others = find(&mut e, other, !account, 4);
        full(&mut e, account, again.0);
        full(&mut e, !account, others.0);
        e.submit(npub, "rig", &block_on(job, 5)).unwrap();

        if stopped {
            e.storage_failed("test", anyhow!("disk full"));
        }
        let jobs = e.jobs.len();
        let clean = Sv1Event::JobActive(sv1_pool_job(&e, "clean", true));
        event(&mut e, account, clean);
        assert_eq!(e.jobs.len() - jobs, usize::from(!stopped), "{what}");

        let first = out(&mut e, account);
        assert_eq!(
            first.iter().map(|o| o.1).collect::<Vec<_>>(),
            [[5; 4]],
            "{what}"
        );
        event(&mut e, account, dropped(in_flight.0, "in-flight-full"));
        full(&mut e, account, first[0].0);
        assert!(out(&mut e, account).is_empty(), "{what}");
        if stopped {
            // Found on the old job after all that: the pool is asked once.
            assert!(e.submit(npub, "rig", &block_on(job, 6)).is_err());
            let late = out(&mut e, account);
            assert_eq!(late.len(), 1, "{what}");
            full(&mut e, account, late[0].0);
            assert!(out(&mut e, account).is_empty(), "{what}");
        }
        assert_eq!(out(&mut e, !account), [others], "{what}");

        // The pool's word on the one it had still counts, and nothing else is waited for.
        let accepted = Sv1Event::ShareAccepted {
            tag: with_pool.0,
            seq: 1,
        };
        event(&mut e, account, accepted);
        let table = if account {
            assert!(e.accounts.links[RIG].sv1_blocks.is_empty(), "{what}");
            "account_pool_shares"
        } else {
            "pool_shares"
        };
        let count = |code: &str| -> i64 {
            let sql =
                format!("SELECT COUNT(*) FROM {table} WHERE verdict || COALESCE(code, '') = ?1");
            let conn = e.store.conn();
            conn.query_row(&sql, [code], |r| r.get(0)).unwrap()
        };
        assert_eq!(count("accepted"), 1, "{what}");
        assert_eq!(count(&format!("dropped{JOB_CLEANED}")), 1, "{what}");
        assert_eq!(count("droppedin-flight-full"), 1, "{what}");
    }

    /// P-H12: When local `credit` rejects an Arrangement-2 block-level share
    /// (e.g. rate-limited), the found block is still forwarded to the pool/JDS
    /// (Invariant 1c), yet no `entry.pending` row is tracked so pool verdicts
    /// never write an orphan `account_pool_shares` row without an `AccountReceipt`.
    #[test]
    fn p_h12_rejected_account_block_forwards_without_orphan_pool_share() {
        let clock = hubledger::util::Clock::starting_at(20_400 * 86_400_000 + 3_600_000);
        let (mut e, chain) = test_account_engine(clock);
        e.cfg.storage.simulated_load = false;
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (user, npub) = ("ph12.rig", Key32([0x33; 32]));
        let tip1 = [0x11; 32];
        e.record_tip_read(Ok((100, tip1))).unwrap();

        let p = e.account_acquire(ip, npub, user).unwrap();
        let s = e
            .account_sv2_link_up(user, p.epoch, test_sv2_channel_info())
            .unwrap();
        let mut tmpl = chain.template().unwrap();
        tmpl.prev_hash = tip1;
        tmpl.bits = 0x207f_ffff;
        tmpl.witness_commitment = Some(crate::chain::witness_commitment_script(&[]));
        e.account_sv2_prepare_declare(user, p.epoch, s, tmpl)
            .unwrap()
            .unwrap();
        e.account_sv2_set_declaring_id(user, p.epoch, s, 21);
        e.account_sv2_event(
            user,
            p.epoch,
            s,
            Sv2Event::JobActive {
                job: 21,
                pool_job_id: 210,
                target: [0xff; 32],
            },
            Some(tip1),
        );
        let job = e.jobs.values().next().unwrap().clone();

        // Exhaust session share-rate budget so `admit_credit` rejects.
        let sid = 99u32;
        e.open_worker(
            sid,
            ip,
            npub,
            crate::split::Split::Fixed(5000),
            Some(p.account_id),
            1,
            true,
        )
        .unwrap();
        for _ in 0..32 {
            assert!(e.admit_credit(sid, npub, e.now()).is_ok());
        }
        assert!(e.admit_credit(sid, npub, e.now()).is_err());

        // Grind a share that meets Bitcoin target (and pool target).
        let en1 = sid.to_be_bytes().to_vec();
        let en2 = vec![0, 0, 0, 7];
        let coinbase = hubledger::btc::assemble_coinbase(&job.coinb1, &en1, &en2, &job.coinb2);
        let merkle_root =
            hubledger::btc::merkle_root_from_branch(&hubledger::btc::txid(&coinbase), &job.branch);
        let mut nonce = 0u32;
        loop {
            let h = hubledger::btc::Header {
                version: job.template.version,
                prev_hash: job.template.prev_hash,
                merkle_root,
                time: job.template.curtime,
                bits: job.template.bits,
                nonce,
            }
            .hash();
            if hubledger::target::meets(&h, hubledger::target::from_compact(job.template.bits)) {
                break;
            }
            nonce += 1;
        }
        let params = crate::engine::SubmitParams {
            job_id: job.job_id,
            extranonce1: en1,
            extranonce2: en2,
            ntime: job.template.curtime,
            nonce,
            version: job.template.version,
            target: hubledger::target::from_compact(0x207f_ffff),
        };
        let res = e.submit(npub, "rig", &params);
        assert!(res.is_err(), "rate-limited block must not issue a receipt");

        // Block must still be forwarded to JDS (Solution) and pool (Share)...
        let out = e.take_account_out(user, p.epoch, s);
        assert!(
            out.iter()
                .any(|o| matches!(o, AccountOutgoing::Solution { sv2_job: 21, .. })),
            "uncredited account block must still forward PushSolution: {out:?}"
        );
        let share_tag = out
            .iter()
            .find_map(|o| match o {
                AccountOutgoing::Share { tag, .. } => Some(*tag),
                _ => None,
            })
            .expect("uncredited account block must still forward pool Share");

        // ...yet `entry.pending` MUST be empty so a pool verdict writes zero
        // orphan `account_pool_shares` rows without a matching `AccountReceipt`.
        assert!(
            e.accounts.links[user].pending.is_empty(),
            "rejected share must not be tracked in account pending table"
        );
        e.account_share_final(
            user,
            p.epoch,
            share_tag,
            PoolVerdict::Accepted,
            None,
            Some(1),
        );
        let rows = e.store.account_pool_shares(&npub, 0, u64::MAX / 2).unwrap();
        assert!(
            rows.is_empty(),
            "no orphan account_pool_shares row may exist without an AccountReceipt"
        );
        let (receipts, _) = e.store.account_receipts(&npub, 0, 100).unwrap();
        assert!(receipts.is_empty());
    }
}
