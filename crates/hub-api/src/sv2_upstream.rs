//! The hub's SV2 link to its upstream pool (TDR 06 §5.2, build steps 3 and 4;
//! TDR 06a): a Job Declaration client in full-template mode, on
//! [`sv2_link`], next to the node link ([`crate::node_link`]).
//!
//! [`run`] keeps one session up for as long as the hub runs, reconnecting
//! with backoff as `node_link` does. A session is one Noise connection to the
//! pool's mining port (an extended channel under the hub's account,
//! `[upstream] user_identity`) and one to its Job Declarator Server. The
//! engine drives it ([`crate::Engine::upstream_job_due`] and the other
//! `upstream_*` hooks):
//!
//! - **Job sets.** On each new tip and each `template_refresh_secs`, the
//!   engine freezes an upstream snapshot, takes its node's template (GBT, with
//!   wtxids, raw transactions and a witness commitment), builds the SV2
//!   coinbase ([`build_job_set`]: the pool's outputs carrying the whole value,
//!   `OP_RETURN "HBR1" || root`, the witness commitment, the extranonce last)
//!   and the session declares it (`DeclareMiningJob`, answering
//!   `ProvideMissingTransactions`, then `SetCustomMiningJob` at once). Only
//!   when the pool takes the custom job does the engine issue the Stratum V1
//!   job, carrying as `max_difficulty` the difficulty of the target the pool
//!   bound to that job: `SetTarget` binds later jobs only.
//! - **`min_ntime`** stays fixed per tip ([`min_ntime`]): SRI marks every
//!   earlier job of the channel stale when it changes. It moves only when the
//!   tip's is older than [`MIN_NTIME_MAX_AGE`], since a share's ntime must be
//!   at most `min_ntime + 7200`; that stales the older jobs.
//! - **Shares.** A share that meets its job's pool target is queued for the
//!   pool before local accounting runs (as hub-shares go to the node first)
//!   and recorded in `pool_shares` with each verdict: the pool rejects per
//!   share and accepts in batches.
//! - **Blocks.** The pool does not propagate blocks found on custom jobs: the
//!   hub's own bitcoind gets the block first, then the JDS `PushSolution`,
//!   then the pool the share.
//! - **Failures** ([`on_failure`]). A changed channel (extranonce prefix,
//!   pool outputs) re-declares at once. `stale-chain-tip` is retried on the
//!   hub's newer tip when its node has one, at most [`STALE_TIP_RETRIES`]
//!   times in a row; a repeat, or one with no newer tip, is a failure, as is
//!   every other refusal or timeout and the link going down. A failure opens
//!   an outage (TDR 06 §5.2): upstream jobs are solo jobs paying the hub for
//!   `outage_solo_secs`, then every port, split and upstream alike, routes
//!   all work to the federation (TDR 06b §4.6), until a custom job is active
//!   again. Each outage is recorded (`upstream_outages`, `/upstream/outages`,
//!   `/upstream/statements`).
//! - **Pools** (TDR 06b). `[upstream]` names a primary and its backups. Each
//!   session is with the active pool ([`crate::Engine::upstream_next_pool`]);
//!   when the active pool has had no custom job for `failover_secs` since its
//!   trouble began, the hub moves to the next, and back to the primary from a
//!   backup once [`probe_loop`]'s full job-declaring probes of it have passed
//!   for `failback_secs`, at the next tip (make-before-break: the primary's
//!   first committed custom job activates before the backup session closes).
//!   One outage runs from the first trouble to the first custom job any pool
//!   takes; `upstream_pool_periods` record which pool the hub mined for, and
//!   each pool share names its pool.
//!
//! The pool sends a custom-work client no jobs and no tip updates, so a
//! silent pool looks healthy: outages show only through the per-job-set
//! round trip and its timeouts (TDR 06a §0 item 7).

use crate::chain::{ChainBackend, Template};
use crate::config::{PoolCfg, UpstreamCfg};
use crate::engine::{Engine, JobNotify};
use crate::SharedEngine;
use anyhow::{anyhow, ensure, Result};
use hubledger::btc::{self, EXTRANONCE1_SIZE, EXTRANONCE2_SIZE};
use hubledger::target::U256;
use hubledger::Hash32;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sv2_link::client::{ChannelInfo, ClientConfig, Event, JobRequest, Share, TemplateTx};
use sv2_link::coinbase::{Sv2Coinbase, TxOut as Sv2TxOut};
use tokio::sync::watch;

/// The bytes of the pool's rollable extranonce the hub's miners fill: the
/// session's extranonce1 and the miner's extranonce2, as on the federation
/// path. The hub fixes the rest (TDR 06 §5.2).
pub const MINER_EXTRANONCE: usize = EXTRANONCE1_SIZE + EXTRANONCE2_SIZE;

/// A tip's `min_ntime` is kept until it is this many seconds old; a share's
/// ntime must be at most `min_ntime + 7200` at the pool (TDR 06a §4.3).
pub const MIN_NTIME_MAX_AGE: u32 = 6_600;

/// `stale-chain-tip` answers retried in a row on a newer tip of the hub's
/// node before the next one counts as a failure.
pub const STALE_TIP_RETRIES: u32 = 2;

/// `SetCustomMiningJob.min_ntime` for a job set on `tip` whose template says
/// `curtime`: the tip's previous one, or `curtime` on a new tip or once the
/// previous one is [`MIN_NTIME_MAX_AGE`] old.
pub fn min_ntime(prev: Option<(Hash32, u32)>, tip: &Hash32, curtime: u32) -> u32 {
    match prev {
        Some((t, m)) if t == *tip && curtime.saturating_sub(m) < MIN_NTIME_MAX_AGE => m,
        _ => curtime,
    }
}

/// What the engine builds for one upstream job set.
#[derive(Debug, Clone)]
pub struct JobSet {
    /// What the session declares.
    pub request: JobRequest,
    /// Stratum V1 halves around the miners' extranonce1 || extranonce2:
    /// `coinb1` ends with the pool's extranonce prefix and the hub's fixed
    /// bytes, so the miners' coinbase is the one the pool rebuilds.
    pub coinb1: Vec<u8>,
    pub coinb2: Vec<u8>,
    /// The bytes the hub fixes after the pool's prefix: the rollable part
    /// less [`MINER_EXTRANONCE`], zeros.
    pub fixed: Vec<u8>,
}

/// The job set for `t` on the pool's channel `ch` (TDR 06a §6.1): coinbase
/// version 1, scriptSig `BIP34(height) || PUSH("/hashbridge/") || PUSH(N) ||
/// extranonce`, and outputs in the order SRI's JDC writes them: the pool's
/// first output carrying the whole coinbase value (less what the pool's other
/// outputs carry, zero at SRI), the pool's other outputs, `OP_RETURN "HBR1" ||
/// root` when given, and the template's witness commitment. No other output
/// carries value, or the pool may pay less.
pub fn build_job_set(
    t: &Template,
    ch: &ChannelInfo,
    root: Option<&Hash32>,
    min_ntime: u32,
) -> Result<JobSet> {
    ensure!(
        ch.extranonce_size >= MINER_EXTRANONCE,
        "the pool lets the hub roll {} extranonce bytes; it needs {MINER_EXTRANONCE}",
        ch.extranonce_size
    );
    ensure!(
        t.txids.len() == t.wtxids.len() && t.txids.len() == t.txs.len(),
        "the template's txids, wtxids and transactions differ in number"
    );
    let witness_commitment = t
        .witness_commitment
        .clone()
        .ok_or_else(|| anyhow!("the template has no witness commitment"))?;
    let (first, rest) = ch
        .pool_outputs
        .split_first()
        .ok_or_else(|| anyhow!("the JDS gave no coinbase outputs"))?;
    let rest_value: u64 = rest
        .iter()
        .try_fold(0u64, |acc, o| acc.checked_add(o.value))
        .ok_or_else(|| anyhow!("the pool's coinbase output values overflow u64"))?;
    let value = t
        .coinbase_value
        .checked_sub(rest_value)
        .ok_or_else(|| anyhow!("the pool's other outputs claim more than the coinbase value"))?;
    let mut outputs = vec![Sv2TxOut {
        value,
        script: first.script.clone(),
    }];
    outputs.extend(rest.iter().cloned());
    if let Some(root) = root {
        outputs.push(Sv2TxOut {
            value: 0,
            script: btc::commitment_script(root),
        });
    }
    outputs.push(Sv2TxOut {
        value: 0,
        script: witness_commitment,
    });
    let coinbase = Sv2Coinbase::new(
        t.height,
        Some(btc::COINBASE_TAG),
        ch.full_extranonce_len(),
        outputs,
    )?;
    let fixed = vec![0u8; ch.extranonce_size - MINER_EXTRANONCE];
    let (coinb1, coinb2) = coinbase.sv1_parts(&ch.extranonce_prefix, &fixed)?;
    let transactions = t
        .txids
        .iter()
        .zip(&t.wtxids)
        .zip(&t.txs)
        .map(|((txid, wtxid), data)| TemplateTx {
            txid: *txid,
            wtxid: *wtxid,
            data: data.clone(),
        })
        .collect();
    Ok(JobSet {
        request: JobRequest {
            version: t.version,
            prev_hash: t.prev_hash,
            nbits: t.bits,
            min_ntime,
            coinbase,
            transactions,
        },
        coinb1,
        coinb2,
        fixed,
    })
}

/// The SV2 share for a Stratum V1 share on a job set: the full rolled version
/// and the pool's rollable extranonce, `fixed || extranonce1 || extranonce2`.
pub fn share(fixed: &[u8], en1: &[u8], en2: &[u8], ntime: u32, nonce: u32, version: u32) -> Share {
    Share {
        nonce,
        ntime,
        version,
        extranonce: [fixed, en1, en2].concat(),
    }
}

/// What a refused or failed job set leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnFailure {
    /// The channel changed under it (a new extranonce prefix or length, new
    /// pool outputs): declare again at once. Not a failure.
    Redeclare,
    /// `stale-chain-tip` while the hub's node has a newer tip than the job
    /// set's: declare on it at once, counting towards [`STALE_TIP_RETRIES`].
    RetryNewTip,
    /// A failure: the upstream path is in an outage until a job set is active.
    Outage,
}

/// How the engine answers a failed job set with `code` (the pool's, the
/// JDS's or the session's own, TDR 06a §5.5). `stale-chain-tip` can come back
/// when the tip did not move (the pool's node is ahead of the hub's, or on
/// another branch): retried only when the hub's node saw a newer tip, and
/// repeats count as failures.
pub fn on_failure(code: &str, hub_tip_moved: bool, stale_retries: u32) -> OnFailure {
    match code {
        "extranonce-prefix-changed" | "stale-extranonce-size" | "pool-outputs-mismatch" => {
            OnFailure::Redeclare
        }
        "stale-chain-tip" if hub_tip_moved && stale_retries < STALE_TIP_RETRIES => {
            OnFailure::RetryNewTip
        }
        _ => OnFailure::Outage,
    }
}

/// A target as SV2's `U256`: 32 little-endian bytes.
pub fn target_le(t: U256) -> Hash32 {
    let mut b = [0u8; 32];
    t.to_little_endian(&mut b);
    b
}

/// `(year, month, day)` of a day number since 1970-01-01 (UTC), for the
/// statements' dates.
pub fn civil_date(days: u64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days. A day no calendar reaches (a hub's number, say)
    // is held where the arithmetic still fits, not left to overflow.
    let z = days.min(i64::MAX as u64 - 719_468) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// `YYYY-MM-DD` of a day number since the epoch.
pub fn day_label(days: u64) -> String {
    let (y, m, d) = civil_date(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Something for the session to send: a solution for the JDS or a share for
/// the pool, in the order the engine queued them.
#[derive(Debug, Clone)]
pub enum Outgoing {
    /// `PushSolution` (after the hub's bitcoind has the block).
    Solution { sv2_job: u64, share: Share },
    /// `SubmitSharesExtended`; `tag` keys its `pool_shares` row. One that is a block is never
    /// dropped for want of room, whether or not its `Solution` is still beside it.
    Share {
        sv2_job: u64,
        tag: u64,
        share: Share,
        is_block: bool,
    },
    /// A share for a Stratum V1 pool (amendment 50); `tag` keys its row.
    Sv1Share { tag: u64, share: sv1_link::Sv1Share },
    /// A downstream session's `btcagent` worker (`0x01`), named by its
    /// session id alone: never a miner's address, npub or worker name.
    RegisterWorker {
        session_id: u16,
        worker_name: String,
    },
    /// The session ended (`0x04`).
    UnregisterWorker { session_id: u16 },
}

/// A Stratum V1 session's state while one is up (amendment 50).
#[derive(Debug, Clone)]
pub struct Sv1Link {
    /// `btcpool`'s `btcagent` (`0x7F` binary) mode, else plain Stratum V1.
    pub agent: bool,
    /// The pool's difficulty (`mining.set_difficulty`).
    pub difficulty: f64,
    /// `btcagent` per-session difficulties (`0x05` `MINING_SET_DIFF`).
    pub session_diffs: std::collections::HashMap<u16, f64>,
    pub version_mask: u32,
    pub extranonce2_size: usize,
    /// When the session came up.
    pub up: Instant,
    /// The newest job's BIP-34 height; 0 before the first.
    pub job_height: u32,
    /// When the session last issued a job.
    pub last_job: Option<Instant>,
    /// Since when the hub's tip has been at or past the pool's job height.
    pub behind_since: Option<Instant>,
    /// The newest job goes out again at the session's next tick: a session
    /// id's `0x05` difficulty was forgotten (`Engine::upstream_sv1_republish_due`).
    pub republish: bool,
    /// Watchdog already tripped in-session trouble for forward failover (amendment 51).
    pub watchdog_tripped: bool,
    /// Jobs of the session, issued to miners or not, that cleaned those before them. A job of an
    /// earlier count is one the pool no longer takes.
    pub clean_gen: u64,
}

impl Sv1Link {
    /// The `/hub` `agent` value.
    pub fn agent_str(&self) -> &'static str {
        if self.agent {
            "btcagent"
        } else {
            "sv1"
        }
    }
}

/// Why a make-before-break standby connection is being opened (amendments 48, 51).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandbyKind {
    /// Failback to the primary (index 0) after passing probes for `failback_secs`.
    Failback,
    /// Forward failover to `target = (from + 1) % n` while the active pool is in trouble.
    Failover {
        /// Pool index being left (guards against stale standby tasks).
        from: usize,
        /// Pool index being cut over to.
        target: usize,
    },
}

impl StandbyKind {
    pub fn target(self) -> usize {
        match self {
            StandbyKind::Failback => 0,
            StandbyKind::Failover { target, .. } => target,
        }
    }

    pub fn is_failback(self) -> bool {
        matches!(self, StandbyKind::Failback)
    }
}

/// Engine view of an in-session forward failover attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailoverStatus {
    /// Active pool recovered, changed, or hub stopped: abort any standby.
    Cancelled,
    /// Active pool is still in trouble, but `failover_secs` has not elapsed yet.
    Waiting,
    /// Active pool is still in trouble and `now >= trouble_ms + failover_secs * 1000`.
    Due,
}

/// How to reach a target pool for probing or make-before-break standby.
pub enum StandbyTransport {
    Sv2 {
        cfg: ClientConfig,
        chain: Arc<dyn ChainBackend>,
    },
    Sv1 {
        cfg: sv1_link::ClientConfig,
        job_timeout: Duration,
        chain: Arc<dyn ChainBackend>,
    },
}

/// A make-before-break standby plan (failback to primary or forward failover to next pool).
pub struct StandbyPlan {
    pub kind: StandbyKind,
    pub pool_name: String,
    pub transport: StandbyTransport,
}

/// Maximum lead time before `failover_due` to start pre-warming the next pool's
/// standby connection while an active session is in trouble.
pub const FAILOVER_PREWARM_CAP_MS: u64 = 15_000;

/// How many milliseconds before `failover_due` (`trouble_ms + failover_secs * 1000`)
/// to start warming the standby connection to `(active + 1) % n`.
/// Capped at half of `failover_secs` so a newly connected pool's first job or a brief
/// transient glitch does not needlessly dial the next backup.
pub fn failover_prewarm_ms(u: &UpstreamCfg) -> u64 {
    let failover_ms = u.failover_secs.saturating_mul(1000);
    let job_budget_ms = u
        .declare_timeout_secs
        .saturating_add(u.custom_job_timeout_secs)
        .saturating_mul(1000);
    job_budget_ms
        .min(failover_ms / 2)
        .min(FAILOVER_PREWARM_CAP_MS)
}

/// A job set declared and not yet active: everything the engine needs to
/// issue its job when the pool takes it.
#[derive(Debug, Clone)]
pub struct Declaring {
    pub session: u64,
    pub template_id: u64,
    pub snapshot_seq: u32,
    /// The template, its `mintime` raised to the job set's `min_ntime`.
    pub template: Template,
    pub set: JobSet,
    /// The session's id for it, once declared.
    pub sv2_job: Option<u64>,
}

/// The engine's side of the link: the session's channel, the job set in
/// flight, the outage, and the pool shares awaiting a verdict.
#[derive(Debug, Default)]
pub struct LinkState {
    /// Counts sessions; jobs and queued shares name theirs.
    pub session: u64,
    /// The pool's channel while an SV2 session is up.
    pub channel: Option<ChannelInfo>,
    /// The session's state while a Stratum V1 session is up (amendment 50).
    pub sv1: Option<Sv1Link>,
    /// Downstream sessions with an authorized worker, by `btcagent` session
    /// id, registered at an SV1 pool whenever a session is up.
    pub downstream: std::collections::BTreeSet<u16>,
    /// At most one job set in flight.
    pub declaring: Option<Declaring>,
    /// The tip of the newest job set built.
    pub declared_tip: Option<Hash32>,
    /// `declared_tip` and `min_ntime` before it, for one the session does not take.
    pub before_declare: (Option<Hash32>, Option<(Hash32, u32)>),
    /// Tip whose last build/declaration failed and entered `retry_secs` backoff
    /// without advancing `declared_tip` (M1 / P-M8).
    pub failed_tip: Option<Hash32>,
    /// When the next job set is due on the same tip (the refresh interval,
    /// or `retry_secs` after a failure).
    pub next_ms: u64,
    /// Declare at once (link up, channel changed, retry on a newer tip).
    pub redeclare: bool,
    pub stale_retries: u32,
    /// The current tip's `min_ntime`.
    pub min_ntime: Option<(Hash32, u32)>,
    /// The open outage.
    pub outage: Option<crate::state::OutageRow>,
    /// The pool the hub mines for, an index into `UpstreamCfg::pools`: the
    /// primary (0) at start (TDR 06b §4.4).
    pub active: usize,
    /// The pool the run loop moves to next, and whether it is a failback,
    /// decided while a session was up (`Engine::upstream_switch_due`).
    pub next_active: Option<(usize, bool)>,
    /// When the active pool's trouble began, or when the hub moved to it,
    /// until it takes a custom job.
    pub trouble_ms: Option<u64>,
    /// The open `upstream_pool_periods` row.
    pub period: Option<i64>,
    /// Why the hub is ending the session itself: the outage it opens says so.
    pub switching: Option<String>,
    /// The "on a backup" alert was raised in this outage.
    pub backup_alerted: bool,
    /// Probing the primary from a backup, and the failback's wait.
    pub probe: Probe,
    /// A make-before-break standby failback to the primary is in flight.
    pub standby_in_flight: bool,
    /// The outages of the current UTC day, for the routing balance's cap
    /// (`Engine::outage_left_out`).
    pub day_outages: Vec<hubledger::outage::OutageSpan>,
    /// Pool shares queued or sent and awaiting a verdict, by tag.
    pub pending: std::collections::HashMap<u64, crate::state::PoolShareRow>,
    /// Of `pending`, those held back until `submitblock` was called for the block they are
    /// (ADR-0010 §3): never sent, whatever becomes of their session.
    pub deferred: std::collections::HashSet<u64>,
    pub outbox: Vec<Outgoing>,
    pub next_tag: u64,
    /// The last 100 verdicts (true: accepted), for the rejection alert.
    pub verdicts: std::collections::VecDeque<bool>,
    pub rejection_alerted: bool,
    /// Upstream shares mined above their job's pool difficulty in the last
    /// [`RETARGET_WINDOW_MS`], `(unix_ms, difficulty)`: their sessions are
    /// held at their port's floor (`Engine::upstream_retarget_due`).
    pub capped: std::collections::VecDeque<(u64, f64)>,
    /// When the hub last asked the pool to re-target the channel.
    pub retarget_ms: u64,
    /// A re-target was asked for: the job set after the pool's next target
    /// is declared at once, so the new target binds a job without waiting
    /// for a new tip or the refresh.
    pub retarget_pending: bool,
}

/// How soon a job set that a session had no room for is built again.
pub const DECLARE_AGAIN_MS: u64 = 1_000;
/// How often the primary is probed while the hub mines for a backup.
pub const PROBE_INTERVAL_MS: u64 = 60_000;
/// A failback that ends in a failover within this long doubles the next
/// failback's wait...
pub const FAILBACK_FLAP_MS: u64 = 3_600_000;
/// ...up to this...
pub const FAILBACK_MAX_WAIT_MS: u64 = 21_600_000;
/// ...until the primary has kept its jobs this long (TDR 06b §4.5).
pub const FAILBACK_RESET_MS: u64 = 86_400_000;

/// The hub's probes of the primary while it mines for a backup, and when it
/// goes back (TDR 06b §4.5). A probe opens a full connection, fetches a
/// template, and waits for `DeclareMiningJob` + `SetCustomMiningJob` to
/// activate before closing: it proves the pool and its JDS both take the hub
/// and accept job declarations. A failback whose standby declaration fails
/// before activation, or that fails over soon after cutover, doubles the
/// next wait.
#[derive(Debug, Default)]
pub struct Probe {
    /// When the next probe is due.
    pub next_ms: u64,
    /// Since when every probe has passed.
    pub ok_since: Option<u64>,
    /// The failback's wait now, ms; 0 is `failback_secs`.
    pub wait_ms: u64,
    /// The tip when the wait was over: the hub fails back at the next one.
    pub ready_tip: Option<Hash32>,
    /// When the hub last failed back.
    pub failed_back_ms: Option<u64>,
    /// Since when the primary has taken jobs with no trouble.
    pub primary_since: Option<u64>,
    /// The probe interval; 0 is [`PROBE_INTERVAL_MS`] (tests shorten it).
    pub interval_ms: u64,
    /// Generation bumped on failback attempt/cutover so an older in-flight
    /// probe cannot stamp `ok_since` after a failed failback.
    pub failback_gen: u64,
    /// The `failback_gen` when the current probe started.
    pub probe_gen: u64,
}

impl Probe {
    /// When the probe after one at `now` is due.
    pub fn next_after(&self, now: u64) -> u64 {
        now + if self.interval_ms > 0 {
            self.interval_ms
        } else {
            PROBE_INTERVAL_MS
        }
    }
}

/// The window over which shares above the pool's difficulty are counted,
/// and the least time between two re-targets.
pub const RETARGET_WINDOW_MS: u64 = 60_000;
/// Shares above the pool's difficulty in the window before the hub asks for
/// a re-target: a few arrive after any switch of path, one vardiff window's
/// worth do not.
pub const RETARGET_MIN_SHARES: usize = 16;

/// The `sv2_link` session settings for `pool`, one of `[upstream]`'s pools,
/// with the settings they share. `max_target` is the easiest target the hub
/// takes ([`Engine::upstream_max_target`]).
pub fn client_config(
    cfg: &UpstreamCfg,
    pool: &PoolCfg,
    max_target: Hash32,
) -> Result<ClientConfig> {
    let authority = sv2_link::parse_authority_pubkey(&pool.authority_pubkey)?;
    let mut c = ClientConfig::new(
        pool.pool.clone(),
        pool.jds.clone(),
        authority,
        pool.user_identity.clone(),
    );
    let secs = Duration::from_secs;
    c.nominal_hashrate = cfg.nominal_hashrate as f32;
    c.max_target = max_target;
    c.min_extranonce_size = MINER_EXTRANONCE as u16;
    c.token_pool = cfg.token_pool;
    c.firmware = concat!("hashbridge-hub/", env!("CARGO_PKG_VERSION")).into();
    c.connect_timeout = secs(cfg.connect_timeout_secs);
    c.reply_timeout = secs(cfg.reply_timeout_secs);
    c.declare_timeout = secs(cfg.declare_timeout_secs);
    c.custom_job_timeout = secs(cfg.custom_job_timeout_secs);
    c.share_ack_timeout = secs(cfg.share_ack_timeout_secs);
    Ok(c)
}

/// Run `f` on the engine off the async runtime (the engine may block on
/// SQLite and bitcoind).
async fn on_engine<T: Send + 'static>(
    engine: &SharedEngine,
    f: impl FnOnce(&mut Engine) -> T + Send + 'static,
) -> Result<T> {
    let e = engine.clone();
    Ok(tokio::task::spawn_blocking(move || f(&mut e.lock().unwrap())).await?)
}

/// Keep the SV2 link up for as long as the hub runs. Run it beside
/// [`crate::stratum::run_upstream_driver`], which fills outages with solo
/// jobs; both publish on the upstream feed. Each session is with the pool
/// the engine names ([`Engine::upstream_next_pool`]): the primary at start,
/// the next pool once the active one has had no custom job for
/// `failover_secs` (TDR 06b §4.4).
pub async fn run(engine: SharedEngine, jobs: watch::Sender<Option<Arc<JobNotify>>>) {
    let setup = {
        let e = engine.lock().unwrap();
        e.cfg.upstream.as_ref().map(|u| {
            (
                u.clone(),
                e.cfg.network.chain.clone(),
                e.cfg.bitcoind.tip_poll_ms,
            )
        })
    };
    let Some((up, chain, poll_ms)) = setup else {
        return;
    };
    let list = crate::pools::PoolList::builtin(&chain);
    for (i, p) in up.pools().iter().enumerate() {
        let label = list.label_with_protocol(&p.protocol, &p.pool, &p.jds, &p.authority_pubkey);
        let role = if i == 0 { "primary" } else { "backup" };
        tracing::info!(pool = %p.name, endpoint = %p.pool, "upstream {role} pool: {}", crate::pools::describe(&label));
        if let crate::pools::PoolLabel::Custom { near_miss: Some(_) } = label {
            tracing::warn!(pool = %p.name, "upstream pool {} is not the vetted pool it shares an endpoint with", p.name);
        }
    }
    if let Some(w) = up.failover_warning() {
        tracing::warn!("{w}");
    }
    for w in up.backup_fee_warnings() {
        tracing::warn!("{w}");
    }
    if !up.backup.is_empty() {
        tokio::spawn(probe_loop(engine.clone()));
    }
    let mut backoff = 1u64;
    let mut last = None;
    let mut handover: Option<(Link, u64, String)> = None;
    loop {
        let (started, pool_addr, res) = match handover.take() {
            Some((link, session_id, pool_addr)) => {
                let started = Instant::now();
                let res = match link {
                    Link::Sv2(h, events) => {
                        session(&engine, &jobs, h, events, session_id, poll_ms).await
                    }
                    Link::Sv1(h, events) => {
                        crate::sv1_upstream::session(&engine, &jobs, h, events, session_id, poll_ms)
                            .await
                    }
                };
                (started, pool_addr, res)
            }
            None => {
                let next = on_engine(&engine, |e| {
                    let i = e.upstream_next_pool();
                    let (_, pool) = e.upstream_active_pool();
                    let target = e.upstream_max_target();
                    (i, pool, e.cfg.upstream.clone(), target)
                })
                .await;
                let (i, pool, u, max_target) = match next {
                    Ok((i, pool, Some(u), t)) => (i, pool, u, t),
                    Ok((_, _, None, _)) | Err(_) => return,
                };
                let started = Instant::now();
                if pool.protocol == "sv1" {
                    // Amendment 50: a Stratum V1 pool, mining its own jobs.
                    let cfg = crate::sv1_upstream::client_config(&u, &pool);
                    if last != Some(i) {
                        backoff = 1;
                        tracing::info!(pool = %cfg.endpoint, user = %cfg.user_identity, agent = %pool.agent, "upstream SV1 link starting (pool_template)");
                    }
                    last = Some(i);
                    let pool_addr = cfg.endpoint.clone();
                    let res = match crate::sv1_upstream::connect_session(&engine, cfg).await {
                        Ok((h, events, session_id)) => {
                            crate::sv1_upstream::session(
                                &engine, &jobs, h, events, session_id, poll_ms,
                            )
                            .await
                        }
                        Err(e) => Err(e),
                    };
                    (started, pool_addr, res)
                } else {
                    let cfg = match client_config(&u, &pool, max_target) {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::error!("upstream SV2 link not started: {e:#}");
                            return;
                        }
                    };
                    if last != Some(i) {
                        backoff = 1;
                        tracing::info!(pool = %cfg.pool_addr, jds = %cfg.jds_addr, user = %cfg.user_identity, "upstream SV2 link starting (full-template job declaration)");
                    }
                    last = Some(i);
                    let pool_addr = cfg.pool_addr.clone();
                    let res = match connect_session(&engine, &cfg).await {
                        Ok((h, events, session_id)) => {
                            session(&engine, &jobs, h, events, session_id, poll_ms).await
                        }
                        Err(e) => Err(e),
                    };
                    (started, pool_addr, res)
                }
            }
        };
        let why = match res {
            Ok(SessionEnd::Handover {
                link,
                session: new_session,
                pool_addr: next_addr,
                pool_index,
            }) => {
                backoff = 1;
                last = Some(pool_index);
                handover = Some((link, new_session, next_addr));
                continue;
            }
            Ok(SessionEnd::Down(why)) => why,
            Err(e) => format!("{e:#}"),
        };
        tracing::warn!(pool = %pool_addr, "upstream link ended: {why}");
        let (active_now, remaining_ms) = match on_engine(&engine, move |e| {
            e.upstream_link_down(&why);
            (e.sv2.active, e.upstream_failover_remaining_ms())
        })
        .await
        {
            Ok(v) => v,
            Err(_) => return,
        };
        if started.elapsed() > Duration::from_secs(60) {
            backoff = 1;
        }
        // If failover already moved `active` to another pool (e.g. after a
        // failed in-session standby) or `failover_due` has already elapsed,
        // connect to the next pool immediately with zero extra sleep.
        if last.is_some_and(|prev| prev != active_now) || remaining_ms == Some(0) {
            backoff = 1;
            continue;
        }
        // Cap reconnect sleep to the exact remaining time until `failover_due`
        // so disconnected-link failover wakes on time instead of overshooting.
        let mut sleep_dur = Duration::from_secs(backoff);
        if let Some(rem) = remaining_ms {
            sleep_dur = sleep_dur.min(Duration::from_millis(rem));
        }
        if !sleep_dur.is_zero() {
            tokio::time::sleep(sleep_dur).await;
        }
        backoff = (backoff * 2).min(60);
    }
}

async fn connect_session(
    engine: &SharedEngine,
    cfg: &ClientConfig,
) -> Result<(sv2_link::Sv2Handle, tokio::sync::mpsc::Receiver<Event>, u64)> {
    let (h, events) = sv2_link::connect(cfg.clone())
        .await
        .map_err(|e| anyhow!("connect: {e}"))?;
    let info = h.channel_info();
    let session = on_engine(engine, move |e| e.upstream_link_up(info)).await??;
    Ok((h, events, session))
}

async fn fetch_template(chain: Arc<dyn ChainBackend>) -> Result<Template> {
    tokio::task::spawn_blocking(move || chain.template())
        .await
        .map_err(|e| anyhow!("template task: {e}"))?
}

enum DeclareOutcome {
    Active {
        pool_job_id: u32,
        target: Hash32,
        missing_tx_rounds: u32,
    },
    Redeclare,
    RetryNewTip,
    Failed(String),
}

/// Wait for `job_id` to activate on `events`, bounded by `timeout`.
async fn wait_job_active(
    events: &mut tokio::sync::mpsc::Receiver<Event>,
    job_id: u64,
    timeout: Duration,
    chain: &Arc<dyn ChainBackend>,
    prev_hash: Hash32,
    stale_retries: u32,
) -> DeclareOutcome {
    let mut missing_tx_rounds = 0u32;
    let mut channel_changed = false;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = match tokio::time::timeout_at(deadline, events.recv()).await {
            Ok(Some(ev)) => ev,
            Ok(None) => return DeclareOutcome::Failed("session events ended".into()),
            Err(_) => return DeclareOutcome::Failed("timed out waiting for custom job".into()),
        };
        match ev {
            Event::JobDeclared {
                job,
                missing_tx_rounds: r,
            } if job == job_id => {
                missing_tx_rounds = r;
            }
            Event::JobActive {
                job,
                pool_job_id,
                target,
            } if job == job_id => {
                return DeclareOutcome::Active {
                    pool_job_id,
                    target,
                    missing_tx_rounds,
                };
            }
            Event::ExtranoncePrefixChanged { .. } | Event::PoolOutputsChanged { .. } => {
                channel_changed = true;
            }
            Event::JobFailed { job, code, .. } if job == job_id => {
                let tip_moved = if code == "stale-chain-tip" {
                    let c = chain.clone();
                    tokio::task::spawn_blocking(move || c.tip().is_ok_and(|t| t.1 != prev_hash))
                        .await
                        .unwrap_or(false)
                } else {
                    false
                };
                return match on_failure(&code, tip_moved, stale_retries) {
                    OnFailure::Redeclare => DeclareOutcome::Redeclare,
                    OnFailure::RetryNewTip => DeclareOutcome::RetryNewTip,
                    OnFailure::Outage if channel_changed => DeclareOutcome::Redeclare,
                    OnFailure::Outage => DeclareOutcome::Failed(code),
                };
            }
            Event::Disconnected { reason } => return DeclareOutcome::Failed(reason),
            _ => {}
        }
    }
}

/// Probe the primary with a full connection and non-committing job
/// declaration (`DeclareMiningJob` + `SetCustomMiningJob`), closing cleanly
/// afterwards.
async fn probe_primary(cfg: ClientConfig, chain: Arc<dyn ChainBackend>) -> Result<()> {
    let limit = 2 * cfg.connect_timeout + 4 * cfg.reply_timeout;
    let (h, mut events) = tokio::time::timeout(limit, sv2_link::connect(cfg.clone()))
        .await
        .map_err(|_| anyhow!("connect timed out"))??;
    let timeout = cfg.declare_timeout + cfg.custom_job_timeout;
    let mut redeclared = false;
    let mut stale_retries = 0u32;
    let res = loop {
        let template = match fetch_template(chain.clone()).await {
            Ok(t) => t,
            Err(e) => break Err(e),
        };
        let info = h.channel_info();
        let set = match build_job_set(&template, &info, None, template.curtime) {
            Ok(s) => s,
            Err(e) => break Err(e),
        };
        let job_id = match h.declare_job(set.request) {
            Ok(id) => id,
            Err(e) => break Err(anyhow!("declare_job: {e}")),
        };
        match wait_job_active(
            &mut events,
            job_id,
            timeout,
            &chain,
            template.prev_hash,
            stale_retries,
        )
        .await
        {
            DeclareOutcome::Active { .. } => break Ok(()),
            DeclareOutcome::Redeclare if !redeclared => {
                redeclared = true;
            }
            DeclareOutcome::RetryNewTip => {
                stale_retries += 1;
            }
            DeclareOutcome::Redeclare => {
                break Err(anyhow!("channel kept changing during probe"));
            }
            DeclareOutcome::Failed(why) => break Err(anyhow!(why)),
        }
    };
    h.close();
    res
}

/// Probe the primary while the hub mines for a backup (TDR 06b §4.5): when
/// the engine says one is due, open a full connection, fetch a template off
/// the lock, and verify `DeclareMiningJob` + `SetCustomMiningJob` activate
/// before closing.
async fn probe_loop(engine: SharedEngine) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let due = on_engine(&engine, |e| {
            let pool = e.upstream_probe_due()?;
            let u = e.cfg.upstream.as_ref()?;
            // The primary's protocol, whatever the backup speaks.
            let plan = if pool.protocol == "sv1" {
                Ok(StandbyTransport::Sv1 {
                    cfg: crate::sv1_upstream::client_config(u, &pool),
                    job_timeout: crate::sv1_upstream::job_timeout(u),
                    chain: e.chain_backend(),
                })
            } else {
                client_config(u, &pool, e.upstream_max_target()).map(|cfg| StandbyTransport::Sv2 {
                    cfg,
                    chain: e.chain_backend(),
                })
            };
            Some((pool.name.clone(), plan))
        })
        .await;
        let (name, plan) = match due {
            Ok(Some(d)) => d,
            Ok(None) => continue,
            Err(_) => return,
        };
        let res = match plan {
            Ok(StandbyTransport::Sv2 { cfg, chain }) => probe_primary(cfg, chain).await,
            Ok(StandbyTransport::Sv1 {
                cfg,
                job_timeout,
                chain,
            }) => crate::sv1_upstream::probe_primary(cfg, job_timeout, chain).await,
            Err(e) => Err(e),
        };
        let ok = match res {
            Ok(()) => true,
            Err(e) => {
                tracing::debug!(pool = %name, "upstream probe of the primary failed: {e:#}");
                false
            }
        };
        tracing::debug!(pool = %name, ok, "upstream probe of the primary");
        if on_engine(&engine, move |e| e.upstream_probe_result(ok))
            .await
            .is_err()
        {
            return;
        }
    }
}

/// A live session's connection, by protocol.
pub(crate) enum Link {
    Sv2(sv2_link::Sv2Handle, tokio::sync::mpsc::Receiver<Event>),
    Sv1(
        sv1_link::Sv1Handle,
        tokio::sync::mpsc::Receiver<sv1_link::Event>,
    ),
}

pub(crate) enum SessionEnd {
    Down(String),
    /// A make-before-break handover (failback or forward failover): the new
    /// pool's link, already live with an active job.
    Handover {
        link: Link,
        session: u64,
        pool_addr: String,
        pool_index: usize,
    },
}

/// A standby pool session ready to cut over to, by its protocol.
pub(crate) enum Standby {
    Sv2(Box<StandbyReady>),
    Sv1(Box<crate::sv1_upstream::Sv1StandbyReady>),
}

impl Standby {
    pub(crate) fn close(self) {
        match self {
            Standby::Sv2(r) => r.h.close(),
            Standby::Sv1(r) => r.h.close(),
        }
    }
}

/// Event read from a parked forward-failover standby while waiting for `failover_due`.
pub(crate) enum StandbyEvent {
    Sv2(Event),
    Sv1(sv1_link::Event),
}

/// Next asynchronous event owned by [`StandbyState`] (either an in-flight
/// standby task completing or an event arriving on a parked standby link).
pub(crate) enum StandbyStep {
    TaskDone(
        StandbyKind,
        std::result::Result<std::result::Result<Standby, String>, tokio::task::JoinError>,
    ),
    ParkedEvent(Option<StandbyEvent>),
}

struct ParkedStandby {
    kind: StandbyKind,
    standby: Option<Standby>,
}

impl Drop for ParkedStandby {
    fn drop(&mut self) {
        if let Some(s) = self.standby.take() {
            s.close();
        }
    }
}

/// Lifecycle of a make-before-break standby (failback or pre-warmed forward
/// failover) owned by a live SV2 or SV1 session loop.
pub(crate) struct StandbyState {
    task: Option<(
        StandbyKind,
        AbortOnDrop<std::result::Result<Standby, String>>,
    )>,
    ready: Option<ParkedStandby>,
    failed: Option<(StandbyKind, String)>,
}

impl StandbyState {
    pub(crate) fn new() -> Self {
        Self {
            task: None,
            ready: None,
            failed: None,
        }
    }

    pub(crate) fn is_busy(&self) -> bool {
        self.task.is_some() || self.ready.is_some() || self.failed.is_some()
    }

    pub(crate) fn is_failover(&self) -> bool {
        self.task.as_ref().is_some_and(|(k, _)| !k.is_failback())
            || self.ready.as_ref().is_some_and(|p| !p.kind.is_failback())
            || self.failed.as_ref().is_some_and(|(k, _)| !k.is_failback())
    }

    pub(crate) fn start(&mut self, engine: SharedEngine, plan: StandbyPlan) {
        let kind = plan.kind;
        self.task = Some((kind, AbortOnDrop(Some(spawn_standby(engine, plan)))));
    }

    pub(crate) fn abort_all(&mut self) {
        self.task = None;
        self.ready = None;
        self.failed = None;
    }

    /// Cancel-safe wait for either the in-flight standby task to finish or an
    /// event on a parked forward-failover standby (mutually exclusive states).
    pub(crate) async fn next_step(&mut self) -> StandbyStep {
        if let Some((_, aod)) = self.task.as_mut() {
            let res = match aod.0.as_mut() {
                Some(jh) => jh.await,
                None => std::future::pending().await,
            };
            let (kind, mut aod) = self.task.take().expect("task present");
            aod.0 = None;
            return StandbyStep::TaskDone(kind, res);
        }
        match self.ready.as_mut().and_then(|p| p.standby.as_mut()) {
            Some(Standby::Sv2(r)) => {
                StandbyStep::ParkedEvent(r.events.recv().await.map(StandbyEvent::Sv2))
            }
            Some(Standby::Sv1(r)) => {
                StandbyStep::ParkedEvent(r.events.recv().await.map(StandbyEvent::Sv1))
            }
            None => std::future::pending().await,
        }
    }

    pub(crate) fn on_parked_event(&mut self, ev: Option<StandbyEvent>) {
        let Some(parked) = self.ready.as_mut() else {
            return;
        };
        let disconnect = match ev {
            None => Some("standby session events ended".to_string()),
            Some(StandbyEvent::Sv2(Event::Disconnected { reason }))
            | Some(StandbyEvent::Sv1(sv1_link::Event::Disconnected { reason })) => Some(reason),
            Some(StandbyEvent::Sv1(sv1_link::Event::JobActive(pj))) => {
                if let Some(Standby::Sv1(r)) = parked.standby.as_mut() {
                    r.job = pj;
                    r.info = r.h.session_info();
                }
                None
            }
            Some(StandbyEvent::Sv1(
                sv1_link::Event::DifficultyChanged { .. }
                | sv1_link::Event::VersionMaskChanged { .. },
            )) => {
                if let Some(Standby::Sv1(r)) = parked.standby.as_mut() {
                    r.info = r.h.session_info();
                }
                None
            }
            _ => None,
        };
        if let Some(reason) = disconnect {
            if let Some(parked) = self.ready.take() {
                self.failed = Some((parked.kind, format!("standby disconnected: {reason}")));
            }
        }
    }

    /// Handle completion of `next_task()`. Failbacks cut over immediately;
    /// forward failovers park until `failover_due` (or abort if active recovered).
    pub(crate) async fn handle_task_done(
        &mut self,
        engine: &SharedEngine,
        jobs: &watch::Sender<Option<Arc<JobNotify>>>,
        kind: StandbyKind,
        res: std::result::Result<std::result::Result<Standby, String>, tokio::task::JoinError>,
        send_old: impl FnOnce(Vec<Outgoing>) -> std::result::Result<Vec<u64>, ()>,
        close_old: impl FnOnce(),
    ) -> Result<Option<SessionEnd>> {
        match kind {
            StandbyKind::Failback => {
                finish_standby(engine, jobs, kind, res, send_old, close_old).await
            }
            StandbyKind::Failover { from, target } => {
                let status =
                    on_engine(engine, move |e| e.upstream_failover_status(from, target)).await?;
                match status {
                    FailoverStatus::Cancelled => {
                        if let Ok(Ok(s)) = res {
                            s.close();
                        }
                        on_engine(engine, |e| e.upstream_standby_cancel()).await?;
                        Ok(None)
                    }
                    FailoverStatus::Waiting => {
                        match res {
                            Ok(Ok(ready)) => {
                                self.ready = Some(ParkedStandby {
                                    kind,
                                    standby: Some(ready),
                                });
                            }
                            Ok(Err(why)) => {
                                self.failed = Some((kind, why));
                            }
                            Err(join_err) => {
                                self.failed =
                                    Some((kind, format!("standby task panicked: {join_err}")));
                            }
                        }
                        Ok(None)
                    }
                    FailoverStatus::Due => {
                        finish_standby(engine, jobs, kind, res, send_old, close_old).await
                    }
                }
            }
        }
    }

    /// Poll parked/in-flight/failed forward-failover state on each session tick:
    /// abort on active recovery, cut over (or refresh if tip/channel moved) at
    /// `failover_due`, or advance `active` if the standby failed once due.
    pub(crate) async fn tick_standby(
        &mut self,
        engine: &SharedEngine,
        jobs: &watch::Sender<Option<Arc<JobNotify>>>,
        send_old: impl FnOnce(Vec<Outgoing>) -> std::result::Result<Vec<u64>, ()>,
        close_old: impl FnOnce(),
    ) -> Result<Option<SessionEnd>> {
        if let Some((StandbyKind::Failover { from, target }, _)) = &self.task {
            let (from, target) = (*from, *target);
            if on_engine(engine, move |e| e.upstream_failover_status(from, target)).await?
                == FailoverStatus::Cancelled
            {
                self.abort_all();
                on_engine(engine, |e| e.upstream_standby_cancel()).await?;
            }
            return Ok(None);
        }
        if let Some(StandbyKind::Failover { from, target }) = self.ready.as_ref().map(|p| p.kind) {
            let (status, cached_tip) = on_engine(engine, move |e| {
                (e.upstream_failover_status(from, target), e.cached_tip())
            })
            .await?;
            match status {
                FailoverStatus::Cancelled => {
                    self.abort_all();
                    on_engine(engine, |e| e.upstream_standby_cancel()).await?;
                    return Ok(None);
                }
                FailoverStatus::Waiting => return Ok(None),
                FailoverStatus::Due => {
                    let mut parked = self.ready.take().expect("parked standby");
                    let ready = parked.standby.take().expect("standby handle");
                    let kind = parked.kind;
                    match ready {
                        Standby::Sv2(r) => {
                            let live_info = r.h.channel_info();
                            let channel_changed = live_info.extranonce_prefix
                                != r.info.extranonce_prefix
                                || live_info.extranonce_size != r.info.extranonce_size
                                || live_info.pool_outputs != r.info.pool_outputs;
                            let tip_moved = cached_tip
                                .is_some_and(|(_, t)| t != r.declaring.template.prev_hash);
                            if channel_changed || tip_moved {
                                let jh = spawn_standby_refresh_sv2(engine.clone(), kind, *r);
                                self.task = Some((kind, AbortOnDrop(Some(jh))));
                                return Ok(None);
                            }
                            return finish_standby(
                                engine,
                                jobs,
                                kind,
                                Ok(Ok(Standby::Sv2(r))),
                                send_old,
                                close_old,
                            )
                            .await;
                        }
                        Standby::Sv1(r) => {
                            let jh_height = btc::coinbase_height(&r.job.pool_coinb1).unwrap_or(0);
                            let behind =
                                jh_height > 0 && cached_tip.is_some_and(|(h, _)| h >= jh_height);
                            if behind {
                                let jh = spawn_standby_refresh_sv1(*r);
                                self.task = Some((kind, AbortOnDrop(Some(jh))));
                                return Ok(None);
                            }
                            return finish_standby(
                                engine,
                                jobs,
                                kind,
                                Ok(Ok(Standby::Sv1(r))),
                                send_old,
                                close_old,
                            )
                            .await;
                        }
                    }
                }
            }
        }
        if let Some((StandbyKind::Failover { from, target }, _)) = &self.failed {
            let (from, target) = (*from, *target);
            let status =
                on_engine(engine, move |e| e.upstream_failover_status(from, target)).await?;
            match status {
                FailoverStatus::Cancelled => {
                    self.failed = None;
                    on_engine(engine, |e| e.upstream_standby_cancel()).await?;
                }
                FailoverStatus::Waiting => {}
                FailoverStatus::Due => {
                    let (_, why) = self.failed.take().expect("failed standby");
                    if let Some(switch_why) = on_engine(engine, move |e| {
                        e.upstream_failover_failed(from, target, &why)
                    })
                    .await?
                    {
                        return Ok(Some(SessionEnd::Down(switch_why)));
                    }
                }
            }
        }
        Ok(None)
    }
}

/// Start a make-before-break standby (failback or forward failover) per `plan`.
pub(crate) fn spawn_standby(
    engine: SharedEngine,
    plan: StandbyPlan,
) -> tokio::task::JoinHandle<std::result::Result<Standby, String>> {
    let kind = plan.kind;
    match plan.transport {
        StandbyTransport::Sv2 { cfg, chain } => tokio::spawn(async move {
            run_standby(engine, kind, cfg, chain)
                .await
                .map(|r| Standby::Sv2(Box::new(r)))
        }),
        StandbyTransport::Sv1 {
            cfg,
            job_timeout,
            chain,
        } => tokio::spawn(async move {
            crate::sv1_upstream::run_standby(cfg, job_timeout, chain)
                .await
                .map(|r| Standby::Sv1(Box::new(r)))
        }),
    }
}

fn spawn_standby_refresh_sv2(
    engine: SharedEngine,
    kind: StandbyKind,
    ready: StandbyReady,
) -> tokio::task::JoinHandle<std::result::Result<Standby, String>> {
    tokio::spawn(async move {
        activate_standby_sv2(
            engine,
            kind,
            ready.h,
            ready.events,
            ready.pool_addr,
            ready.timeout,
            ready.chain,
        )
        .await
        .map(|r| Standby::Sv2(Box::new(r)))
    })
}

fn spawn_standby_refresh_sv1(
    ready: crate::sv1_upstream::Sv1StandbyReady,
) -> tokio::task::JoinHandle<std::result::Result<Standby, String>> {
    tokio::spawn(async move {
        crate::sv1_upstream::refresh_standby(ready)
            .await
            .map(|r| Standby::Sv1(Box::new(r)))
    })
}

/// A standby task ended and is due to cut over: cut over to the target pool
/// (whichever protocol either pool speaks), publish its job, send the old
/// session's queued shares on the old link (`send_old`: `Ok` with the tags its
/// full queue refused, `Err` when the link is gone) and close it (`close_old`).
/// Shares handed to the old pool are unconfirmed (`failback` / `failover`),
/// refused ones dropped (`queue-full`), and all of them dropped (`link-down`)
/// when the old link is gone. `Some(SessionEnd::Handover)` hands the new pool's
/// link to the run loop; `Some(SessionEnd::Down)` ends the old session after a
/// failed forward failover advanced `active` to `target`; `None` keeps the
/// current session.
pub(crate) async fn finish_standby(
    engine: &SharedEngine,
    jobs: &watch::Sender<Option<Arc<JobNotify>>>,
    kind: StandbyKind,
    res: std::result::Result<std::result::Result<Standby, String>, tokio::task::JoinError>,
    send_old: impl FnOnce(Vec<Outgoing>) -> std::result::Result<Vec<u64>, ()>,
    close_old: impl FnOnce(),
) -> Result<Option<SessionEnd>> {
    let ready = match res {
        Ok(Ok(ready)) => ready,
        Ok(Err(why)) => {
            return handle_standby_failure(engine, kind, why).await;
        }
        Err(join_err) => {
            let why = format!("standby task panicked: {join_err}");
            return handle_standby_failure(engine, kind, why).await;
        }
    };
    let (cut, link, pool_addr) = match ready {
        Standby::Sv2(ready) => {
            let StandbyReady {
                h,
                events,
                pool_addr,
                info,
                declaring,
                sv2_job,
                pool_job_id,
                target,
                missing_tx_rounds,
                ..
            } = *ready;
            let cut = on_engine(engine, move |e| {
                e.upstream_standby_cutover(
                    kind,
                    info,
                    declaring,
                    sv2_job,
                    pool_job_id,
                    target,
                    missing_tx_rounds,
                )
            })
            .await?;
            (cut, Link::Sv2(h, events), pool_addr)
        }
        Standby::Sv1(ready) => {
            let crate::sv1_upstream::Sv1StandbyReady {
                h,
                events,
                pool_addr,
                info,
                job,
                ..
            } = *ready;
            let cut = on_engine(engine, move |e| {
                e.upstream_sv1_standby_cutover(kind, info, job)
            })
            .await?;
            (cut, Link::Sv1(h, events), pool_addr)
        }
    };
    match cut {
        Ok((new_session, notify, old_out, out_tags)) => {
            crate::stratum::publish_newer(jobs, notify);
            let sent = if old_out.is_empty() {
                Ok(Vec::new())
            } else {
                send_old(old_out)
            };
            if !out_tags.is_empty() {
                on_engine(engine, move |e| match sent {
                    Ok(refused) => {
                        e.upstream_drop_shares(&refused, "queue-full");
                        let handed: Vec<u64> = out_tags
                            .into_iter()
                            .filter(|t| !refused.contains(t))
                            .collect();
                        e.upstream_finish_standby_out(&handed, true, kind);
                    }
                    Err(()) => e.upstream_finish_standby_out(&out_tags, false, kind),
                })
                .await?;
            }
            close_old();
            Ok(Some(SessionEnd::Handover {
                link,
                session: new_session,
                pool_addr,
                pool_index: kind.target(),
            }))
        }
        Err(e) => {
            let label = if kind.is_failback() {
                "failback"
            } else {
                "failover"
            };
            tracing::warn!("upstream {label} cutover skipped: {e:#}");
            match link {
                Link::Sv2(h, _) => h.close(),
                Link::Sv1(h, _) => h.close(),
            }
            if let StandbyKind::Failover { from, .. } = kind {
                if on_engine(engine, move |eng| eng.sv2.active != from).await? {
                    return Ok(Some(SessionEnd::Down(format!("{e:#}"))));
                }
            }
            Ok(None)
        }
    }
}

async fn handle_standby_failure(
    engine: &SharedEngine,
    kind: StandbyKind,
    why: String,
) -> Result<Option<SessionEnd>> {
    match kind {
        StandbyKind::Failback => {
            on_engine(engine, move |e| e.upstream_failback_failed(&why)).await?;
            Ok(None)
        }
        StandbyKind::Failover { from, target } => {
            let switch_why = on_engine(engine, move |e| {
                e.upstream_failover_failed(from, target, &why)
            })
            .await?;
            Ok(switch_why.map(SessionEnd::Down))
        }
    }
}

pub(crate) struct StandbyReady {
    h: sv2_link::Sv2Handle,
    events: tokio::sync::mpsc::Receiver<Event>,
    pool_addr: String,
    info: ChannelInfo,
    declaring: Declaring,
    sv2_job: u64,
    pool_job_id: u32,
    target: Hash32,
    missing_tx_rounds: u32,
    timeout: Duration,
    chain: Arc<dyn ChainBackend>,
}

pub(crate) struct AbortOnDrop<T>(pub(crate) Option<tokio::task::JoinHandle<T>>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

/// Connect to the target pool in the background while the active session stays
/// up, freeze an upstream snapshot and activate the target's first committed
/// custom job before handing over.
async fn run_standby(
    engine: SharedEngine,
    kind: StandbyKind,
    cfg: ClientConfig,
    chain: Arc<dyn ChainBackend>,
) -> std::result::Result<StandbyReady, String> {
    let limit = 2 * cfg.connect_timeout + 4 * cfg.reply_timeout;
    let (h, events) = tokio::time::timeout(limit, sv2_link::connect(cfg.clone()))
        .await
        .map_err(|_| "standby connect timed out".to_string())?
        .map_err(|e| format!("standby connect: {e}"))?;
    let timeout = cfg.declare_timeout + cfg.custom_job_timeout;
    activate_standby_sv2(engine, kind, h, events, cfg.pool_addr, timeout, chain).await
}

/// Declare and activate one committed custom job on an already-connected SV2
/// standby link (used both on initial warm-up and to refresh a parked standby
/// if the tip or channel moved before `failover_due`).
async fn activate_standby_sv2(
    engine: SharedEngine,
    kind: StandbyKind,
    h: sv2_link::Sv2Handle,
    mut events: tokio::sync::mpsc::Receiver<Event>,
    pool_addr: String,
    timeout: Duration,
    chain: Arc<dyn ChainBackend>,
) -> std::result::Result<StandbyReady, String> {
    let mut redeclares = 0u32;
    let mut stale_retries = 0u32;
    loop {
        let template = match fetch_template(chain.clone()).await {
            Ok(t) => t,
            Err(e) => {
                h.close();
                return Err(format!("standby template: {e:#}"));
            }
        };
        let info = h.channel_info();
        let info_clone = info.clone();
        let declaring = match on_engine(&engine, move |e| {
            e.upstream_standby_prepare(kind, &info_clone, template)
        })
        .await
        {
            Ok(Ok(d)) => d,
            Ok(Err(e)) => {
                h.close();
                return Err(format!("standby prepare: {e:#}"));
            }
            Err(e) => {
                h.close();
                return Err(format!("standby engine: {e:#}"));
            }
        };
        let prev_hash = declaring.template.prev_hash;
        let job_id = match h.declare_job(declaring.set.request.clone()) {
            Ok(id) => id,
            Err(e) => {
                h.close();
                return Err(format!("standby declare_job: {e}"));
            }
        };
        match wait_job_active(
            &mut events,
            job_id,
            timeout,
            &chain,
            prev_hash,
            stale_retries,
        )
        .await
        {
            DeclareOutcome::Active {
                pool_job_id,
                target,
                missing_tx_rounds,
            } => {
                let live_info = h.channel_info();
                if live_info.extranonce_prefix != info.extranonce_prefix
                    || live_info.extranonce_size != info.extranonce_size
                    || live_info.pool_outputs != info.pool_outputs
                {
                    if redeclares < 2 {
                        redeclares += 1;
                        continue;
                    }
                    h.close();
                    return Err("standby channel kept changing".into());
                }
                let tip_moved = {
                    let c = chain.clone();
                    tokio::task::spawn_blocking(move || c.tip().is_ok_and(|t| t.1 != prev_hash))
                        .await
                        .unwrap_or(false)
                };
                if tip_moved {
                    if stale_retries < STALE_TIP_RETRIES {
                        stale_retries += 1;
                        continue;
                    }
                    h.close();
                    return Err("standby tip kept moving".into());
                }
                return Ok(StandbyReady {
                    h,
                    events,
                    pool_addr,
                    info: live_info,
                    declaring,
                    sv2_job: job_id,
                    pool_job_id,
                    target,
                    missing_tx_rounds,
                    timeout,
                    chain,
                });
            }
            DeclareOutcome::Redeclare if redeclares < 2 => {
                redeclares += 1;
            }
            DeclareOutcome::RetryNewTip => {
                stale_retries += 1;
            }
            DeclareOutcome::Redeclare => {
                h.close();
                return Err("standby channel kept changing".into());
            }
            DeclareOutcome::Failed(why) => {
                h.close();
                return Err(format!("standby job failed: {why}"));
            }
        }
    }
}

/// Drive one live session: declare due job sets, forward the engine's shares
/// and solutions, orchestrate make-before-break standby failback and forward
/// failover, and feed the session's events to the engine until it ends or cuts
/// over.
async fn session(
    engine: &SharedEngine,
    jobs: &watch::Sender<Option<Arc<JobNotify>>>,
    h: sv2_link::Sv2Handle,
    mut events: tokio::sync::mpsc::Receiver<Event>,
    session: u64,
    poll_ms: u64,
) -> Result<SessionEnd> {
    let mut out_tick = tokio::time::interval(Duration::from_millis(50));
    out_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut declare_tick = tokio::time::interval(Duration::from_millis(poll_ms.clamp(50, 1000)));
    declare_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // A new tip seen by another pipeline wakes the declaration at once; the
    // tick stays as the fallback (and finds tips no job has carried yet).
    let (tip_wake, chain) = on_engine(engine, |e| (e.tip_wake.clone(), e.chain())).await?;
    let mut standby = StandbyState::new();
    loop {
        tokio::select! {
            ev = events.recv() => {
                let Some(ev) = ev else { return Ok(SessionEnd::Down("the session's events ended".into())) };
                if let Event::Disconnected { reason } = ev {
                    return Ok(SessionEnd::Down(reason));
                }
                let need_tip = matches!(ev, Event::JobActive { .. } | Event::JobFailed { .. });
                let live_tip = if need_tip {
                    let c = chain.clone();
                    tokio::task::spawn_blocking(move || c.tip().ok().map(|t| t.1))
                        .await
                        .ok()
                        .flatten()
                } else {
                    None
                };
                let info = h.channel_info();
                let is_failover = standby.is_failover();
                let (n, cancel_failover) = on_engine(engine, move |e| {
                    let n = e.upstream_event_with_tip(session, ev, info, live_tip);
                    let cancel = is_failover && e.sv2.trouble_ms.is_none();
                    if cancel {
                        e.upstream_standby_cancel();
                    }
                    (n, cancel)
                })
                .await?;
                if cancel_failover {
                    standby.abort_all();
                }
                if let Some(n) = n {
                    crate::stratum::publish_newer(jobs, n);
                }
            }
            step = standby.next_step() => {
                match step {
                    StandbyStep::ParkedEvent(ev) => standby.on_parked_event(ev),
                    StandbyStep::TaskDone(kind, res) => {
                        let old = h.clone();
                        let close = h.clone();
                        if let Some(end) = standby
                            .handle_task_done(
                                engine,
                                jobs,
                                kind,
                                res,
                                move |out| send_last(&old, out),
                                move || close.close(),
                            )
                            .await?
                        {
                            return Ok(end);
                        }
                    }
                }
            }
            _ = async { tokio::select! { _ = declare_tick.tick() => {}, _ = tip_wake.notified() => {} } } => {
                if standby.is_busy() {
                    let old = h.clone();
                    let close = h.clone();
                    if let Some(end) = standby
                        .tick_standby(
                            engine,
                            jobs,
                            move |out| send_last(&old, out),
                            move || close.close(),
                        )
                        .await?
                    {
                        return Ok(end);
                    }
                }
                let standby_busy = standby.is_busy();
                // Read chain tip off-lock (ADR-0010 / B13).
                let tip_res = {
                    let c = chain.clone();
                    tokio::task::spawn_blocking(move || c.tip())
                        .await
                        .unwrap_or_else(|e| Err(anyhow::anyhow!("tip task panicked: {e}")))
                };
                let to = h.clone();
                let (flushed, need_job, live_tip, retarget, switch, standby_plan) =
                    on_engine(engine, move |e| {
                        let recorded = e.record_tip_read(tip_res);
                        let live_tip = recorded.as_ref().ok().map(|t| t.1);
                        let standby_plan = if !standby_busy {
                            e.upstream_standby_due_cached()
                        } else {
                            None
                        };
                        // Fallback break-before-make only if no standby could start
                        // (e.g. invalid backup config).
                        let switch = if standby_plan.is_none() && !standby_busy {
                            e.upstream_switch_due()
                        } else {
                            None
                        };
                        // No job set for a pool the hub is leaving.
                        let need_job = match (&switch, recorded) {
                            (Some(_), _) => Ok(false),
                            (None, Ok((_, tip))) => e.upstream_job_needed(tip),
                            (None, Err(err)) => Err(err),
                        };
                        (
                            e.upstream_flush(&to, session),
                            need_job,
                            live_tip,
                            e.upstream_retarget_due(),
                            switch,
                            standby_plan,
                        )
                    })
                    .await?;
                if flushed == Flushed::Ended {
                    return Ok(SessionEnd::Down("the session ended".into()));
                }
                // Fallback failover when no standby could be spawned.
                if let Some(why) = switch {
                    return Ok(SessionEnd::Down(why));
                }
                if let Some(plan) = standby_plan {
                    standby.start(engine.clone(), plan);
                }
                if let Some((hashrate, max_target)) = retarget {
                    match h.update_channel(hashrate, max_target) {
                        Ok(()) | Err(sv2_link::Error::QueueFull) => {}
                        Err(_) => return Ok(SessionEnd::Down("the session ended".into())),
                    }
                }
                match need_job {
                    // A block still to go is for the job set before this one: that waits.
                    Ok(true) if flushed == Flushed::Sent => {
                        let c = chain.clone();
                        let template = tokio::task::spawn_blocking(move || c.template())
                            .await
                            .unwrap_or_else(|e| Err(anyhow!("template task panicked: {e}")));
                        match template {
                            Ok(t) => {
                                let to = h.clone();
                                let declared = on_engine(engine, move |e| {
                                    e.upstream_declare(&to, session, t, live_tip)
                                })
                                .await?;
                                if declared == Flushed::Ended {
                                    return Ok(SessionEnd::Down("the session ended".into()));
                                }
                            }
                            Err(e) => tracing::warn!("upstream job set not built: {e:#}"),
                        }
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!("upstream job set not built: {e:#}"),
                }
            }
            _ = out_tick.tick() => {
                let to = h.clone();
                let flushed = on_engine(engine, move |e| e.upstream_flush(&to, session)).await?;
                if flushed == Flushed::Ended {
                    return Ok(SessionEnd::Down("the session ended".into()));
                }
            }
        }
    }
}

/// What became of a message handed to a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Handed {
    Taken,
    /// A share there was no room for: dropped.
    Refused,
    /// A block's `PushSolution` or share there was no room for: handed over again, and no reason
    /// to end a session whose other shares the pool is still to answer for.
    Again,
}

/// Hands a session what is queued for it, in order: a block's `PushSolution`, its share behind
/// it, and other shares as far as there is room for them.
pub(crate) struct Outbound<'a> {
    h: &'a sv2_link::Sv2Handle,
    /// There was no room for a block's message: those of blocks behind it wait too, in order.
    held: bool,
}

impl<'a> Outbound<'a> {
    pub(crate) fn new(h: &'a sv2_link::Sv2Handle) -> Self {
        Self { h, held: false }
    }

    /// `Err`: the session has ended.
    pub(crate) fn solution(
        &mut self,
        sv2_job: u64,
        share: &sv2_link::client::Share,
    ) -> std::result::Result<Handed, ()> {
        self.block(|h| h.push_solution(sv2_job, share.clone()))
    }

    /// `Err`: the session has ended.
    pub(crate) fn share(
        &mut self,
        sv2_job: u64,
        tag: u64,
        share: &sv2_link::client::Share,
        is_block: bool,
    ) -> std::result::Result<Handed, ()> {
        if is_block {
            return self.block(|h| h.submit_block_share(sv2_job, share.clone(), tag));
        }
        match self.h.submit_share(sv2_job, share.clone(), tag) {
            Ok(()) => Ok(Handed::Taken),
            Err(sv2_link::Error::QueueFull) => Ok(Handed::Refused),
            Err(_) => Err(()),
        }
    }

    fn block(
        &mut self,
        send: impl FnOnce(&sv2_link::Sv2Handle) -> sv2_link::error::Result<()>,
    ) -> std::result::Result<Handed, ()> {
        if self.held {
            return Ok(Handed::Again);
        }
        match send(self.h) {
            Ok(()) => Ok(Handed::Taken),
            Err(sv2_link::Error::QueueFull) => {
                self.held = true;
                Ok(Handed::Again)
            }
            Err(_) => Err(()),
        }
    }
}

/// Hand the engine's solutions and shares to the session, in order. `Err` when
/// the session has ended; else the tags of shares it had no room for, and what
/// is to be handed over again ([`Handed::Again`]).
fn send_out(
    h: &sv2_link::Sv2Handle,
    out: Vec<Outgoing>,
) -> std::result::Result<(Vec<u64>, Vec<Outgoing>), ()> {
    let mut to = Outbound::new(h);
    let (mut refused, mut again) = (Vec::new(), Vec::new());
    for o in out {
        let handed = match &o {
            Outgoing::Solution { sv2_job, share } => to.solution(*sv2_job, share)?,
            Outgoing::Share {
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
            // An SV1 session's: never queued while an SV2 session is up.
            Outgoing::Sv1Share { .. }
            | Outgoing::RegisterWorker { .. }
            | Outgoing::UnregisterWorker { .. } => Handed::Taken,
        };
        if handed == Handed::Again {
            again.push(o);
        }
    }
    Ok((refused, again))
}

/// [`send_out`] to a session the hub is leaving: there is no other time.
fn send_last(h: &sv2_link::Sv2Handle, out: Vec<Outgoing>) -> std::result::Result<Vec<u64>, ()> {
    let (mut refused, again) = send_out(h, out)?;
    for o in again {
        match o {
            Outgoing::Share { tag, .. } => refused.push(tag),
            _ => tracing::error!("no room for a block's PushSolution on a session being left"),
        }
    }
    Ok(refused)
}

/// What became of an outbox handed to its session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flushed {
    /// The session has ended.
    Ended,
    /// All of it, but for shares there was no room for.
    Sent,
    /// Some of it is a block's, and still to go.
    Held,
}

impl Engine {
    /// Hand `session` what is queued for it. The session's queue is only tried, never waited
    /// for, so this is done under the engine's lock.
    pub(crate) fn upstream_flush(&mut self, h: &sv2_link::Sv2Handle, session: u64) -> Flushed {
        let Ok((refused, again)) = send_out(h, self.take_upstream_out()) else {
            return Flushed::Ended;
        };
        let held = !again.is_empty();
        self.upstream_drop_shares(&refused, "queue-full");
        self.upstream_out_again(session, again);
        if held {
            Flushed::Held
        } else {
            Flushed::Sent
        }
    }

    /// Declare a job set on `template`, in one hold of the engine's lock with what goes before
    /// it: the pool stales every earlier job when it takes a new tip's, and a `PushSolution`
    /// applies to the latest declaration (TDR 06a section 5.4). So the outbox is handed over
    /// first, and while a block of it is still to go nothing is declared. The set's tip and
    /// `min_ntime` are in force once the lock is let go only if the session took it: no share on
    /// the jobs before it is judged by a tip the pool was never told of.
    pub(crate) fn upstream_declare(
        &mut self,
        h: &sv2_link::Sv2Handle,
        session: u64,
        template: Template,
        live_tip: Option<Hash32>,
    ) -> Flushed {
        let flushed = self.upstream_flush(h, session);
        if flushed != Flushed::Sent {
            return flushed;
        }
        match self.upstream_job_build(template, live_tip) {
            Ok(Some((template_id, req))) => match h.declare_job(req) {
                Err(sv2_link::Error::QueueFull) => self.upstream_declare_refused(template_id),
                r => {
                    let r = r.map_err(|e| e.to_string());
                    self.upstream_declared_with_tip(template_id, r, live_tip)
                }
            },
            Ok(None) => {}
            Err(e) => tracing::warn!("upstream job set not built: {e:#}"),
        }
        Flushed::Sent
    }
}

/// A session with the mock pool, for the tests of what the engine hands it.
#[cfg(test)]
pub(crate) mod test_session {
    use super::*;
    use sv2_link::client::COMMAND_QUEUE_RESERVE;
    use sv2_link::sim::{Sim, SimConfig, SimTip};

    /// Jobs the session does not have: those that fill its queue, and the last command.
    const FILLER: u64 = 9_000;
    const LAST: u64 = 9_001;

    pub(crate) struct TestSession {
        _sim: Sim,
        pub h: sv2_link::Sv2Handle,
        pub events: tokio::sync::mpsc::Receiver<Event>,
    }

    pub(crate) fn share(nonce: u32) -> Share {
        Share {
            nonce,
            ntime: 1_700_000_000,
            version: 0x2000_0000,
            extranonce: vec![0; 16],
        }
    }

    impl TestSession {
        /// With a pool whose node is on the tip that `t` builds on.
        pub(crate) async fn start(t: &Template) -> Self {
            let sim = Sim::start(SimConfig {
                tip: SimTip {
                    prev_hash: t.prev_hash,
                    nbits: t.bits,
                    height: t.height - 1,
                },
                ..Default::default()
            });
            let sim = sim.await.unwrap();
            let mut cfg = ClientConfig::new(
                sim.pool_addr.to_string(),
                sim.jds_addr.to_string(),
                sim.authority_pubkey,
                "hub1",
            );
            cfg.check_share_target = false;
            let (h, events) = sv2_link::connect(cfg).await.unwrap();
            let _sim = sim;
            Self { _sim, h, events }
        }

        /// Leave `free` places in the session's queue, all of the reserve. It takes nothing off
        /// it until the test, on its one thread, yields.
        pub(crate) fn fill(&self, free: usize) {
            while self.h.submit_share(FILLER, share(0), 0).is_ok() {}
            for _ in free..COMMAND_QUEUE_RESERVE {
                self.h.push_solution(FILLER, share(0)).unwrap();
            }
        }

        /// Let the queue empty, with `flush` tried again until all is sent. What the session
        /// said of it, in order.
        pub(crate) async fn drain(&mut self, mut flush: impl FnMut() -> Flushed) -> Vec<Event> {
            let mut said = Vec::new();
            let mut sent = false;
            loop {
                if !sent {
                    let flushed = flush();
                    assert_ne!(flushed, Flushed::Ended);
                    sent = flushed == Flushed::Sent && self.h.push_solution(LAST, share(0)).is_ok();
                }
                let ev = tokio::time::timeout(Duration::from_secs(10), self.events.recv());
                match ev.await.expect("no event").expect("the session ended") {
                    Event::SolutionNotPushed { job: LAST, .. } => return said,
                    Event::SolutionNotPushed { job: FILLER, .. }
                    | Event::ShareDropped { job: FILLER, .. } => {}
                    ev => said.push(ev),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sv2_link::client::set_custom_mining_job_msg;
    use sv2_link::coinbase::{self, sha256d};
    use sv2_link::sim::bitcoin::{self, consensus, hashes::Hash, Target};
    use sv2_link::sim::channels_sv2::extranonce_manager::ExtranonceAllocator;
    use sv2_link::sim::channels_sv2::server::extended::ExtendedChannel;
    use sv2_link::sim::channels_sv2::server::share_accounting::ShareValidationResult;
    use sv2_link::sim::mining_sv2;

    /// A one-input SegWit transaction, unique per `i`.
    fn tx(i: u8) -> (Hash32, Hash32, Vec<u8>) {
        let t = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array([i; 32]),
                    vout: 1,
                },
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::from_slice(&[vec![i; 3]]),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(5_000 + i as u64),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        (
            t.compute_txid().to_byte_array(),
            t.compute_wtxid().to_byte_array(),
            consensus::serialize(&t),
        )
    }

    fn template(n_txs: u8, bits: u32) -> Template {
        let txs: Vec<_> = (1..=n_txs).map(tx).collect();
        let wtxids: Vec<Hash32> = txs.iter().map(|t| t.1).collect();
        Template {
            height: 920_000,
            prev_hash: [0x33; 32],
            version: 0x2000_0000,
            bits,
            curtime: 1_761_900_000,
            mintime: 1_761_890_000,
            coinbase_value: 312_500_000 + 1_234,
            txids: txs.iter().map(|t| t.0).collect(),
            witness_commitment: Some(crate::chain::witness_commitment_script(&wtxids)),
            wtxids,
            txs: txs.into_iter().map(|t| t.2).collect(),
        }
    }

    /// The pool side of a channel, as `pool_sv2` v0.8.0 runs it: a 4-byte
    /// prefix and 16 rollable bytes.
    fn pool_channel(target: Hash32) -> (ExtranonceAllocator, ExtendedChannel) {
        let mut alloc = ExtranonceAllocator::new(vec![1], 20, 1 << 24).unwrap();
        let prefix = alloc.allocate_extended(8).unwrap();
        let mut ch = ExtendedChannel::new_for_pool(
            1,
            "hub1".into(),
            prefix,
            Target::from_le_bytes([0xff; 32]),
            0.0,
            true,
            16,
            10,
            6.0,
            "pool".into(),
            None,
        )
        .unwrap();
        ch.set_target(Target::from_le_bytes(target)).unwrap();
        (alloc, ch)
    }

    fn info_for(ch: &ExtendedChannel) -> ChannelInfo {
        ChannelInfo {
            channel_id: ch.get_channel_id(),
            extranonce_prefix: ch.get_extranonce_prefix().to_vec(),
            extranonce_size: ch.get_rollable_extranonce_size() as usize,
            target: ch.get_target().to_le_bytes(),
            group_channel_id: 0,
            pool_outputs: vec![Sv2TxOut {
                value: 0,
                script: [vec![0x00, 0x14], vec![0x5a; 20]].concat(),
            }],
            pool_flags: 2,
            jds_flags: 0,
        }
    }

    /// The engine's coinbase, as the hub's miners assemble it from `coinb1`,
    /// their extranonce1 and extranonce2, and `coinb2`, is the coinbase SRI's
    /// pool rebuilds from our `SetCustomMiningJob` and the share's extranonce:
    /// same bytes, same txid, and a share the hub grinds on it validates at
    /// the pool. The JDS's rebuild of the declaration (offset 43, zeros for
    /// the extranonce) parses, keeps our outputs and starts its scriptSig
    /// with our prefix; the block the hub would submit deserializes with its
    /// Merkle root and witness commitment intact.
    #[test]
    fn the_pool_rebuilds_the_engines_coinbase() {
        let easy = {
            let mut t = [0xff; 32];
            t[31] = 0x0f;
            t
        };
        for n_txs in [0u8, 1, 3] {
            let (_alloc, mut ch) = pool_channel(easy);
            let info = info_for(&ch);
            let t = template(n_txs, 0x207f_ffff);
            let root = [0xab; 32];
            let set = build_job_set(&t, &info, Some(&root), t.curtime).unwrap();
            assert_eq!(set.fixed, vec![0u8; 8]);
            let cb = &set.request.coinbase;
            // Outputs: the pool's with the whole value, the root, the witness commitment.
            assert_eq!(cb.outputs.len(), 3);
            assert_eq!(cb.outputs[0].value, t.coinbase_value);
            assert_eq!(cb.outputs[0].script, info.pool_outputs[0].script);
            assert_eq!(btc::parse_commitment(&cb.outputs[1].script), Some(root));
            assert_eq!(Some(&cb.outputs[2].script), t.witness_commitment.as_ref());
            let scm =
                set_custom_mining_job_msg(info.channel_id, 7, vec![9; 8], &set.request).unwrap();
            let job_id = ch.on_set_custom_mining_job(scm).unwrap();
            let job = ch.get_active_job().unwrap();
            // The miners' coinbase is the pool's.
            let (en1, en2) = ([1, 2, 3, 4], [9, 8, 7, 6]);
            let ours = btc::assemble_coinbase(&set.coinb1, &en1, &en2, &set.coinb2);
            let x = [&set.fixed[..], &en1, &en2].concat();
            let theirs = [
                job.get_coinbase_tx_prefix_without_bip141(),
                info.extranonce_prefix.clone(),
                x.clone(),
                job.get_coinbase_tx_suffix_without_bip141(),
            ]
            .concat();
            assert_eq!(ours, theirs, "{n_txs} transactions");
            assert_eq!(btc::txid(&ours), sha256d(&theirs));
            let path: Vec<Hash32> = job.get_merkle_path().iter().map(|u| u.to_array()).collect();
            assert_eq!(path, btc::merkle_branch(&t.txids));
            // A share the hub grinds on its own header validates at the pool.
            let header_at = |n: u32| btc::Header {
                version: t.version,
                prev_hash: t.prev_hash,
                merkle_root: btc::merkle_root_from_branch(&btc::txid(&ours), &path),
                time: t.curtime,
                bits: t.bits,
                nonce: n,
            };
            let mut nonce = 0u32;
            while !coinbase::meets_target(&header_at(nonce).hash(), &easy) {
                nonce += 1;
            }
            let header = header_at(nonce);
            let s = share(&set.fixed, &en1, &en2, t.curtime, nonce, t.version);
            let msg = mining_sv2::SubmitSharesExtendedOwned {
                channel_id: info.channel_id,
                sequence_number: 1,
                job_id,
                nonce: s.nonce,
                ntime: s.ntime,
                version: s.version,
                extranonce: s.extranonce.clone().try_into().unwrap(),
            };
            assert!(matches!(
                ch.validate_share(msg),
                Ok(ShareValidationResult::Valid(_) | ShareValidationResult::BlockFound(..))
            ));
            // The JDS's rebuild of the declaration.
            let (prefix, suffix) = cb.segwit_parts();
            let (raw, n) = coinbase::jds_rebuild_coinbase(&prefix, &suffix).unwrap();
            assert_eq!(n, info.full_extranonce_len());
            let declared: bitcoin::Transaction = consensus::deserialize(&raw).unwrap();
            assert!(declared.input[0]
                .script_sig
                .as_bytes()
                .starts_with(&cb.coinbase_prefix()));
            assert_eq!(consensus::serialize(&declared.output), cb.outputs_bytes());
            // The block the hub submits (its bitcoind first).
            let block = btc::block_bytes(&header, &ours, true, &t.txs);
            let block: bitcoin::Block = consensus::deserialize(&block).unwrap();
            assert!(block.check_merkle_root(), "{n_txs} transactions");
            assert!(block.check_witness_commitment(), "{n_txs} transactions");
            assert_eq!(block.block_hash().to_byte_array(), header.hash());
        }
    }

    /// No root output without `commit_root`; the pool's other outputs keep
    /// their value and the first carries the rest; a channel that leaves the
    /// miners less than 8 bytes, a template without a witness commitment and
    /// outputs claiming more than the coinbase are refused.
    #[test]
    fn job_set_outputs_and_limits() {
        let (_alloc, ch) = pool_channel([0xff; 32]);
        let mut info = info_for(&ch);
        info.pool_outputs.push(Sv2TxOut {
            value: 1_000,
            script: vec![0x6a, 0x01, 0x07],
        });
        let t = template(2, 0x1d00_ffff);
        let set = build_job_set(&t, &info, None, 5).unwrap();
        let outs = &set.request.coinbase.outputs;
        assert_eq!(outs.len(), 3);
        assert_eq!(outs[0].value, t.coinbase_value - 1_000);
        assert_eq!(outs[1].value, 1_000);
        assert!(btc::is_witness_commitment(&outs[2].script));
        assert_eq!(set.request.min_ntime, 5);
        assert_eq!(set.request.transactions.len(), 2);
        assert_eq!(set.request.transactions[1].wtxid, t.wtxids[1]);
        let mut small = info.clone();
        small.extranonce_size = 7;
        assert!(build_job_set(&t, &small, None, 5).is_err());
        let mut none = t.clone();
        none.witness_commitment = None;
        assert!(build_job_set(&none, &info, None, 5).is_err());
        let mut over = info.clone();
        over.pool_outputs[1].value = t.coinbase_value + 1;
        assert!(build_job_set(&t, &over, None, 5).is_err());
        // A prefix of another length changes N and coinb1.
        let mut longer = info.clone();
        longer.extranonce_prefix.push(0xee);
        let set2 = build_job_set(&t, &longer, None, 5).unwrap();
        assert_eq!(set2.request.coinbase.full_extranonce_len, 21);
        assert_eq!(set2.coinb1.len(), set.coinb1.len() + 1);
    }

    /// TDR 06a §5.4: `min_ntime` is constant per tip, so a refresh does not
    /// stale the tip's earlier jobs at the pool; a new tip takes the
    /// template's time, and so does a tip whose `min_ntime` is about to leave
    /// shares outside the pool's two-hour window.
    #[test]
    fn min_ntime_is_kept_per_tip() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(min_ntime(None, &a, 1_000), 1_000);
        assert_eq!(min_ntime(Some((a, 1_000)), &a, 1_030), 1_000);
        assert_eq!(min_ntime(Some((a, 1_000)), &a, 1_000 + 6_599), 1_000);
        assert_eq!(min_ntime(Some((a, 1_000)), &a, 1_000 + 6_600), 7_600);
        assert_eq!(min_ntime(Some((a, 1_000)), &b, 1_030), 1_030);
        // A clock that steps back keeps the tip's.
        assert_eq!(min_ntime(Some((a, 1_000)), &a, 990), 1_000);
    }

    #[test]
    fn failures() {
        use OnFailure::*;
        for code in [
            "extranonce-prefix-changed",
            "stale-extranonce-size",
            "pool-outputs-mismatch",
        ] {
            assert_eq!(on_failure(code, false, 9), Redeclare, "{code}");
        }
        assert_eq!(on_failure("stale-chain-tip", true, 0), RetryNewTip);
        assert_eq!(on_failure("stale-chain-tip", true, 1), RetryNewTip);
        assert_eq!(
            on_failure("stale-chain-tip", true, STALE_TIP_RETRIES),
            Outage,
            "repeats count as failures"
        );
        assert_eq!(
            on_failure("stale-chain-tip", false, 0),
            Outage,
            "the hub's node has no newer tip"
        );
        for code in [
            "invalid-job",
            "missing-txs",
            "invalid-mining-job-token",
            "timeout",
            "disconnected",
            "duplicate-token",
            "invalid-coinbase-tx-outputs",
        ] {
            assert_eq!(on_failure(code, true, 0), Outage, "{code}");
        }
    }

    #[test]
    fn dates() {
        assert_eq!(day_label(0), "1970-01-01");
        assert_eq!(day_label(11_016), "2000-02-29");
        assert_eq!(day_label(20_392), "2025-10-31");
        assert_eq!(day_label(20_757), "2026-10-31");
        assert_eq!(civil_date(20_454), (2026, 1, 1));
    }

    #[test]
    fn targets_round_trip_as_le_bytes() {
        let t = hubledger::target::target_from_difficulty(1.0 / 8192.0);
        assert_eq!(U256::from_little_endian(&target_le(t)), t);
        assert_eq!(target_le(U256::MAX), [0xff; 32]);
    }

    /// Shares mined above the pool's difficulty (sessions held at their
    /// port's floor) make the hub ask for a re-target: once a vardiff
    /// window's worth have come in, at most once a minute, at the larger of
    /// the nominal hashrate and the window's work; the job set after the
    /// pool's new target is declared at once.
    #[test]
    fn shares_above_the_pools_difficulty_ask_for_a_re_target() {
        let clock = hubledger::util::Clock::starting_at(1_793_491_200_000);
        let mut e = crate::engine::split_auto::test_engine(clock.clone(), Default::default());
        e.cfg.upstream.as_mut().unwrap().nominal_hashrate = 1e12;
        let info = |d: f64| ChannelInfo {
            channel_id: 1,
            extranonce_prefix: vec![1, 0, 0, 0],
            extranonce_size: 16,
            target: target_le(hubledger::target::target_from_difficulty(d)),
            group_channel_id: 0,
            pool_outputs: vec![],
            pool_flags: 0,
            jds_flags: 0,
        };
        e.sv2.session = 1;
        e.sv2.channel = Some(info(1.0 / 65536.0));
        let now = clock.now_ms();
        let cap = |e: &mut Engine, n: usize, d: f64| {
            e.sv2.capped.extend(std::iter::repeat_n((now, d), n));
        };
        assert_eq!(e.upstream_retarget_due(), None, "no shares above it");
        cap(&mut e, RETARGET_MIN_SHARES - 1, 16.0);
        assert_eq!(
            e.upstream_retarget_due(),
            None,
            "fewer than a window's worth"
        );
        cap(&mut e, 1, 16.0);
        let (hashrate, max_target) = e.upstream_retarget_due().expect("a re-target");
        assert_eq!(
            hashrate, 1e12,
            "the nominal hashrate, above the window's work"
        );
        assert_eq!(max_target, e.upstream_max_target());
        assert_eq!(e.metrics.upstream_retargets, 1);
        assert_eq!(e.upstream_retarget_due(), None, "once a minute");
        // A minute on, the old shares have left the window; a lot of new
        // work asks for more than the nominal hashrate.
        clock.advance_ms(RETARGET_WINDOW_MS as i64 + 1);
        assert_eq!(e.upstream_retarget_due(), None);
        let now = clock.now_ms();
        e.sv2
            .capped
            .extend(std::iter::repeat_n((now, 1_000_000.0), RETARGET_MIN_SHARES));
        let (hashrate, _) = e.upstream_retarget_due().expect("a second re-target");
        let work = 1_000_000.0 * RETARGET_MIN_SHARES as f64 * 4_294_967_296.0 / 60.0;
        assert!((hashrate as f64 / work - 1.0).abs() < 1e-6, "{hashrate}");
        // The pool's answer: the next job set is declared at once.
        e.sv2.redeclare = false;
        let ev = Event::TargetChanged {
            target: info(4096.0).target,
        };
        assert!(e.upstream_event(1, ev, info(4096.0)).is_none());
        assert!(e.sv2.redeclare && !e.sv2.retarget_pending);
        // A target the pool's own vardiff sets does not.
        e.sv2.redeclare = false;
        let ev = Event::TargetChanged {
            target: info(8192.0).target,
        };
        e.upstream_event(1, ev, info(8192.0));
        assert!(!e.sv2.redeclare);
    }

    #[tokio::test]
    async fn probe_primary_rejects_failed_declarations_and_handles_redeclare() {
        use crate::chain::ChainBackend;
        use sv2_link::sim::{PrefixChange, Refuse, Sim, SimConfig, SimTip};

        struct ProbeChain(Template);
        impl ChainBackend for ProbeChain {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> Result<Template> {
                Ok(self.0.clone())
            }
            fn tip(&self) -> Result<(u32, Hash32)> {
                Ok((self.0.height - 1, self.0.prev_hash))
            }
            fn submit_block(&self, _: &[u8]) -> Result<Option<String>> {
                Ok(None)
            }
            fn sign_payments(&self, _: &[u8], _: &[btc::TxOut]) -> Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("unused")
            }
            fn coinbase_at(&self, _: u32) -> Result<Option<(Hash32, Vec<btc::TxOut>)>> {
                Ok(None)
            }
        }

        let t = template(0, 0x207f_ffff);
        let sim_cfg = SimConfig {
            tip: SimTip {
                prev_hash: t.prev_hash,
                nbits: t.bits,
                height: t.height - 1,
            },
            ..Default::default()
        };
        let sim = Sim::start(sim_cfg).await.unwrap();
        let chain: Arc<dyn ChainBackend> = Arc::new(ProbeChain(t));
        let mut cfg = ClientConfig::new(
            sim.pool_addr.to_string(),
            sim.jds_addr.to_string(),
            sim.authority_pubkey,
            "hub1",
        );
        cfg.declare_timeout = Duration::from_secs(2);
        cfg.custom_job_timeout = Duration::from_secs(2);

        // 1. Handshake/channel succeeds, JDS refuses DeclareMiningJob -> probe fails.
        sim.update_faults(|f| f.refuse_declare = Some(Refuse::every("stale-chain-tip")));
        assert!(probe_primary(cfg.clone(), chain.clone()).await.is_err());

        // 2. DeclareMiningJob succeeds, pool refuses SetCustomMiningJob -> probe fails.
        sim.update_faults(|f| {
            f.refuse_declare = None;
            f.refuse_custom_job = Some(Refuse::every("invalid-mining-job-token"));
        });
        assert!(probe_primary(cfg.clone(), chain.clone()).await.is_err());

        // 3. Channel changes once before custom job -> probe redeclares once and succeeds.
        let n = sim.log().custom_jobs.len() as u32 + 1;
        sim.update_faults(|f| {
            f.refuse_custom_job = None;
            f.prefix_change_before_custom_job = Some((n, PrefixChange::SameLength));
        });
        probe_primary(cfg.clone(), chain.clone()).await.unwrap();
        sim.update_faults(|f| f.prefix_change_before_custom_job = None);

        // 4. Healthy primary -> probe succeeds cleanly.
        let before = sim.log().custom_jobs.len();
        probe_primary(cfg, chain).await.unwrap();
        let log = sim.log();
        assert!(log.custom_jobs.len() > before);
        assert!(log.custom_jobs.last().unwrap().result.is_ok());
    }

    /// A session with no room left keeps a block's `PushSolution` and its share for the next
    /// time, in their order, drops the other shares alone, and does not end for it.
    #[tokio::test]
    async fn a_full_session_holds_a_block_and_drops_the_other_shares() {
        use sv2_link::client::Share;
        use sv2_link::sim::{Sim, SimConfig};

        let sim = Sim::start(SimConfig::default()).await.unwrap();
        let cfg = ClientConfig::new(
            sim.pool_addr.to_string(),
            sim.jds_addr.to_string(),
            sim.authority_pubkey,
            "hub1",
        );
        let (h, _events) = sv2_link::connect(cfg).await.unwrap();
        let share = |nonce: u32| Share {
            nonce,
            ntime: 1,
            version: 0x2000_0000,
            extranonce: vec![0; 16],
        };
        // Those of a block have a `solution` in what follows.
        let out = |nonce: u32| Outgoing::Share {
            sv2_job: 1,
            tag: u64::from(nonce),
            share: share(nonce),
            is_block: [2, 5, 7, 9].contains(&nonce),
        };
        let solution = |nonce: u32| Outgoing::Solution {
            sv2_job: 1,
            share: share(nonce),
        };
        let what = |out: &[Outgoing]| -> Vec<(bool, u32)> {
            out.iter()
                .map(|o| match o {
                    Outgoing::Solution { share, .. } => (true, share.nonce),
                    Outgoing::Share { share, .. } => (false, share.nonce),
                    _ => unreachable!(),
                })
                .collect()
        };
        // Nothing here yields to the session: it takes nothing off its queue meanwhile.
        while h.submit_share(1, share(0), 0).is_ok() {}
        let (refused, again) = send_out(&h, vec![out(1), solution(2), out(2), out(3)]).unwrap();
        assert_eq!((refused, again.len()), (vec![1, 3], 0), "a block has room");
        // Its share too when it comes alone: its solution went before, or was not to be sent.
        let (refused, again) = send_out(&h, vec![out(9), out(8)]).unwrap();
        assert_eq!((refused, again.len()), (vec![8], 0));

        while h.push_solution(1, share(0)).is_ok() {}
        let batch = || vec![out(4), solution(5), out(5), out(6), solution(7), out(7)];
        let (refused, again) = send_out(&h, batch()).unwrap();
        assert_eq!(refused, [4, 6]);
        assert_eq!(what(&again), [(true, 5), (false, 5), (true, 7), (false, 7)]);
        // A session being left has no next time, and its shares are answered for.
        assert_eq!(send_last(&h, batch()).unwrap(), [4, 6, 5, 7]);

        // The queue empties, and what was held goes.
        let t0 = std::time::Instant::now();
        let mut again = again;
        while !again.is_empty() {
            assert!(t0.elapsed() < Duration::from_secs(10));
            tokio::time::sleep(Duration::from_millis(20)).await;
            let (refused, left) = send_out(&h, again).unwrap();
            assert!(refused.is_empty());
            again = left;
        }
        h.close();
        while send_out(&h, vec![solution(8)]).is_ok() {
            assert!(t0.elapsed() < Duration::from_secs(10));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
