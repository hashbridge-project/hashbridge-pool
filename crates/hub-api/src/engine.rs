//! The hub share engine (spec §4, §5 "What the sidecar does per hub-share", §6).
//!
//! Two pipelines feed the hub's miners, one per path (TDR 06 §5.1). The
//! federation pipeline serves the HashBridge node's work, or standalone jobs
//! while the link is down. The upstream pipeline builds its own job sets from
//! the hub's template, each on a fresh snapshot of the upstream ledger: with
//! `[upstream]`, custom jobs the SV2 pool takes ([`crate::sv2_upstream`]),
//! with solo jobs paying the hub during an outage; without it, solo jobs
//! (TDR 06 step 1). Each path
//! has its own ledger, snapshot sequence and rescales, and a share is credited
//! to the ledger of its job's path. A `split` port serves both feeds and
//! routes each worker between them by its split (TDR 06 §5.3,
//! [`crate::split`]); the engine keeps each worker's work per path per UTC
//! day, which the routing reads.
//!
//! Ordering guarantees the spec requires:
//! - a snapshot is frozen and its root is in the coinbase *before* the job is issued;
//! - a share that clears Bitcoin's target goes to bitcoind first, then the sidecar;
//! - a share that clears the federation target goes to the sidecar *before* local
//!   accounting runs; on the upstream path, a share that clears its custom
//!   job's pool target is queued for the pool before local accounting, and a
//!   block goes to bitcoind, then the JDS (`PushSolution`), then the pool;
//! - payouts split each `V_s` by the snapshot that hub-share committed.
//!
//! Every accepted share and its receipt are committed to the SQLite store before
//! `submit` returns; if a write fails the hub stops accepting shares and issuing
//! jobs (fail-stop) rather than hand out receipts it did not persist.
//!
//! With `[upstream]` the hub owes its miners FPPS for their upstream work
//! (arrangement 1, TDR 06 §5.5 to §5.7): it publishes its upstream terms,
//! settles each UTC day's obligations into the ledger and records the pool's
//! payments (`engine::fpps`, whose loop reads the chain outside the engine
//! lock). A share on an upstream job whose tip the path has left is refused
//! as stale: no pool pays for it, so none is owed.
//!
//! `split=auto` routes each UTC day at `1 − f_t`, the federation fraction
//! the hub computes once a day from the node's share chain (TDR 06 §5.4,
//! `engine::split_auto`, whose loop also reads outside the lock).

use crate::api::ApiError;
use crate::chain::{ChainBackend, PaymentState, Template, TooManyInputs};
use crate::config::HubConfig;
use crate::sidecar::SidecarLink;
use crate::split::{DayWork, Split};
use crate::state::*;
use crate::store::{
    BatchPathCommit, BatchShareWrite, Candidate, CandidateMeta, DistributionTx, HeaderRow,
    HubShareAt, Meta, PendingBlockRow, PendingPsbt, ShareWrite, Store, UnconfirmedDistribution,
    UndecidedAt, WorkerSnapshot,
};
use crate::sv2_upstream::{self, Declaring, LinkState, OnFailure, Outgoing, MINER_EXTRANONCE};
use fed_sidecar::ipc::{Msg, PaidShare};
use fed_sidecar::network::{node_network_is, BuiltRules, NetworkParams};
use fed_sidecar::node_ipc;
use fed_sidecar::payee;
use hubledger::btc::{self, Header, TxOut};
use hubledger::due::{miner_due, weighted_donation_bps};
use hubledger::keys::{address_miner_id, npub_encode, parse_pubkey};
use hubledger::merkle;
use hubledger::nostr::{kinds, Event};
use hubledger::outage;
use hubledger::scoring::{mul_q64, ScoreLedger};
use hubledger::target::{
    difficulty_from_target, from_compact, meets, normalize, share_weight, to_compact, U256,
};
use hubledger::types::{LedgerLeaf, Path, Receipt, Rescale, SnapshotHeader, SNAPSHOT_V2};
use hubledger::util::{Clock, Key32};
use hubledger::{Hash32, SigningKey};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use sv2_link::client::{ChannelInfo, Event as Sv2Event, JobRequest, JobStage};

mod admission;
pub mod anchor;
pub mod bindings;
pub mod blocks;
pub mod ehash;
mod exposure;
pub mod fpps;
mod node_fork;
#[cfg(test)]
mod node_submits;
pub mod relay;
pub mod split_auto;
pub mod sv1;

pub use blocks::{
    submit_pending_block_persistent, submit_pending_block_with_policy, PendingBlockSubmit,
};
pub use node_fork::StaleView;
pub use relay::{RelayBatch, RelayCursor};

pub const VERSION_ROLLING_MASK: u32 = 0x1fff_e000;
const JOBS_KEPT: usize = 8;
const RECEIPTS_IN_MINER_VIEW: usize = 100;
/// Rows a retention job deletes at a time. A row costs about 0.2 ms on a table of millions, in
/// its index pages, so 10,000 at a time would hold the engine's lock for 2 s, over and over.
const PRUNE_BATCH: usize = 50;
/// Bounded batch size for ancient upstream retention deletes (`pool_shares`,
/// `upstream_outages`, `upstream_pool_periods`), matching [`PRUNE_BATCH`] so each
/// engine-lock step stays around 10 ms.
const PRUNE_ANCIENT_BATCH: usize = PRUNE_BATCH;
/// Snapshots a retention job deletes at a time. One holds every miner's leaf, so a hub of 5,000
/// miners has a quarter of a megabyte in each row and a few hundred due at once.
const PRUNE_SNAPSHOTS: usize = 5;
/// The most of its time, 1 part in this many, that pruning may take of the engine's lock. A
/// busy hub (133 shares/s) must delete 266 rows/s to keep up, and this allows about 1,000.
const PRUNE_DUTY: u32 = 5;
/// However long since the last step, the most one holds the lock for.
const PRUNE_MAX_HOLD: std::time::Duration = std::time::Duration::from_millis(50);
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 86_400_000;

/// `(snapshot, scripts the coinbase paid from its list)`, and the sats it is paid.
type SnapshotPart = ((u32, Vec<Vec<u8>>), u64);

/// A payout being split, snapshot by snapshot.
#[derive(Debug)]
pub struct PayoutSplit {
    block_hash: Key32,
    height: u32,
    total_sats: u64,
    donation_sats: u64,
    rows: Vec<PaidShareRow>,
    /// The snapshot every entry comes from, when there is just one.
    one_snapshot: Option<u32>,
    todo: Vec<SnapshotPart>,
    /// By account and [`ENTRY_ORDER`] index.
    sums: BTreeMap<(Key32, u8), i64>,
    scripts: HashMap<Key32, Vec<u8>>,
    now: u64,
    /// The view of the node's share chain it was decided in ([`Engine::node_view`]), for a
    /// block decided from that chain.
    view: Option<u64>,
    /// The database could not give a snapshot of it: nothing of it is entered.
    failed: bool,
}

/// The kinds of a payout's entries, in the order they are written.
const ENTRY_ORDER: [EntryKind; 3] = [EntryKind::Credit, EntryKind::Donation, EntryKind::HubFee];

fn entry_order(kind: EntryKind) -> u8 {
    ENTRY_ORDER
        .iter()
        .position(|k| *k == kind)
        .expect("a payout's entry kind") as u8
}

/// One account's part of a distribution, with what each path earned of it.
#[derive(Debug, Clone)]
pub struct PlannedPayout {
    pub npub: Key32,
    pub script: Vec<u8>,
    pub parts: Vec<(Path, i64)>,
    /// Under the payout minimum: due only because the distribution interval has passed.
    pub by_interval: bool,
}

/// What is due, frozen. Balances can grow while a wallet builds the transaction, and only
/// this much is paid and entered in the ledger.
#[derive(Debug, Clone)]
pub struct DistributionPlan {
    pub outs: Vec<PlannedPayout>,
    /// One per `outs`, in order.
    pub txouts: Vec<TxOut>,
    /// More was due than this pays: the rest is paid once a block has it.
    pub more: bool,
}

impl DistributionPlan {
    /// What of the plan one transaction pays, at most `max` payouts (`[wallet]
    /// max_outputs_per_tx`), and how many it would take for all of it. One distribution is in
    /// flight at a time, each spending the anchor the last made (B9): the rest is planned
    /// again once a block has this one.
    pub fn first(mut self, max: usize) -> (DistributionPlan, usize) {
        let max = max.max(1);
        let count = self.outs.len().div_ceil(max).max(1);
        if count > 1 {
            self.outs.truncate(max);
            self.txouts.truncate(max);
            self.more = true;
        }
        (self, count)
    }

    /// What it pays.
    pub fn sats(&self) -> u64 {
        self.txouts.iter().map(|o| o.value).sum()
    }
}

#[derive(Debug, Clone)]
pub struct Job {
    pub job_id: u64,
    /// The ledger a share on this job is credited to.
    pub path: Path,
    /// Arrangement 2 (B#6): set to the miner's `account_id` for a per-account
    /// upstream job (`path = Path::Upstream`, no ledger credit or snapshot).
    pub account: Option<Key32>,
    pub template_id: u64,
    pub template: Template,
    /// The snapshot of `path`'s ledger whose root this job's coinbase commits.
    pub snapshot_seq: u32,
    pub coinb1: Vec<u8>,
    pub coinb2: Vec<u8>,
    pub branch: Vec<Hash32>,
    pub fed_bits: u32,
    pub federated: bool,
    pub clean: bool,
    /// Set when the job came from the hub's HashBridge node (ADR-006).
    pub node: Option<NodeJob>,
    /// Set when the job is a custom job the upstream pool took (TDR 06
    /// §5.2); `None` on the upstream path means a solo job paying the hub.
    pub sv2: Option<Sv2Job>,
    /// Set when the job is a Stratum V1 pool's own job (amendment 50).
    pub sv1: Option<Sv1Job>,
}

/// A Stratum V1 pool's job (`mining.notify`, amendment 50): what a share on
/// it needs to go to the pool. The pool built its coinbase and holds its
/// transactions, so the hub never submits its blocks.
#[derive(Debug, Clone)]
pub struct Sv1Job {
    /// The upstream session that issued it; shares go only to that session.
    pub session: u64,
    /// The pool's name (for `pool_shares`).
    pub pool: String,
    pub pool_job_id: String,
    /// `pool_shares.pool_job_id`: the `btcagent` short job id, else the
    /// first four bytes of the SHA-256 of the pool's job id.
    pub pool_job_num: u32,
    pub short_job_id: Option<u8>,
    /// Zero bytes after the miners' 8 extranonce bytes (pool `extranonce2_size` − 8).
    pub en2_pad_len: usize,
    pub job_ntime: u32,
    pub job_version: u32,
    /// The pool's version-rolling mask when it sent the job.
    pub version_mask: u32,
    /// The pool's target for the job: a share meeting it goes to the pool,
    /// and none is credited above its difficulty.
    pub pool_target: U256,
    pub pool_bits: u32,
    /// `btcagent` per-session targets (`0x05` `MINING_SET_DIFF`), by session id.
    pub session_targets: Arc<HashMap<u16, (U256, u32)>>,
    /// The session's count of cleaning jobs, issued to miners or not, when it was issued
    /// ([`sv2_upstream::Sv1Link::clean_gen`], or its account's).
    pub clean_gen: u64,
}

/// A block-level share for an SV1 pool, kept until the pool's verdict or its session's end: only
/// the pool can submit it, so it is sent again if the hub's own side had no room for it.
#[derive(Debug, Clone)]
pub struct Sv1Block {
    pub share: sv1_link::Sv1Share,
    pub share_hash: Key32,
    /// The session of its job, and that one's [`Sv1Job::clean_gen`].
    pub session: u64,
    pub clean_gen: u64,
    /// Whether it was queued again. The first time it goes whatever the pool cleaned since.
    pub retry: bool,
}

/// The code of a block-level share whose job the pool cleaned before it could be sent again.
pub(crate) const JOB_CLEANED: &str = "job-cleaned";

impl Sv1Block {
    /// Whether the pool may still take it, its link being at `session` with `clean_gen` cleaning
    /// jobs (`None`: down). It does not depend on what jobs the hub still holds.
    pub fn is_live(&self, session: u64, clean_gen: Option<u64>) -> bool {
        self.session == session && clean_gen.is_some_and(|g| self.clean_gen >= g)
    }

    /// Whether it waits to be sent again, and the pool may no longer take it.
    pub fn is_dead_retry(&self, session: u64, clean_gen: Option<u64>) -> bool {
        self.retry && !self.is_live(session, clean_gen)
    }
}

impl Sv1Job {
    /// Share `p` on this job, whose extranonces are of the size the hub gives its miners.
    fn share(&self, p: &SubmitParams) -> sv1_link::Sv1Share {
        let mut miner_en1 = [0u8; 4];
        let mut miner_en2 = [0u8; 4];
        miner_en1.copy_from_slice(&p.extranonce1);
        miner_en2.copy_from_slice(&p.extranonce2);
        sv1_link::Sv1Share {
            pool_job_id: self.pool_job_id.clone(),
            short_job_id: self.short_job_id,
            job_ntime: self.job_ntime,
            job_version: self.job_version,
            miner_en1,
            miner_en2,
            en2_pad_len: self.en2_pad_len,
            ntime: p.ntime,
            nonce: p.nonce,
            version: p.version,
            job_version_mask: self.version_mask,
        }
    }

    /// The pool target for a share from the downstream session with
    /// extranonce1 `en1`, compact, and the session id (`pool_shares.channel_id`):
    /// its `btcagent` session's, else the job's.
    pub fn target_for(&self, en1: &[u8]) -> (U256, u32, u32) {
        if en1.len() == 4 && en1[0] == 0 && en1[1] == 0 {
            let sid = u16::from_be_bytes([en1[2], en1[3]]);
            let (t, bits) = self
                .session_targets
                .get(&sid)
                .copied()
                .unwrap_or((self.pool_target, self.pool_bits));
            return (t, bits, u32::from(sid));
        }
        (self.pool_target, self.pool_bits, 0)
    }
}

/// An upstream job set the pool took (`SetCustomMiningJob.Success`): what a
/// share on it needs to go to the pool.
#[derive(Debug, Clone)]
pub struct Sv2Job {
    /// The SV2 session that set it; shares go only to that session.
    pub session: u64,
    /// The pool name this custom job belongs to (for `pool_shares`).
    pub pool: String,
    /// The session's id for the job set.
    pub sv2_job: u64,
    pub pool_job_id: u32,
    pub channel_id: u32,
    /// The target the pool bound to the job: a share that meets it goes to
    /// the pool, and none is credited above its difficulty.
    pub pool_target: U256,
    /// `pool_target`, compact.
    pub pool_bits: u32,
    /// The extranonce bytes the hub fixes after the pool's prefix.
    pub fixed: Vec<u8>,
    pub min_ntime: u32,
}

/// Where a node job came from: the node's job id and the extranonce1 it gave
/// the hub's link. The hub's miners fill the node's 8-byte extranonce2 with the
/// hub's extranonce1 (4) and their own extranonce2 (4).
#[derive(Debug, Clone)]
pub struct NodeJob {
    pub job_id: String,
    pub extranonce1: Vec<u8>,
}

/// Tag before the hub ledger root in the node's coinbase scriptSig.
pub const ROOT_TAG: &[u8; 4] = b"HBR1";

/// The root in a coinbase2 or scriptSig that carries `PUSH36 "HBR1" || root`.
pub fn root_in(coinb2: &[u8]) -> Option<Key32> {
    let at = coinb2
        .windows(5)
        .position(|w| w[0] == 36 && &w[1..] == ROOT_TAG)?;
    coinb2.get(at + 5..at + 37)?.try_into().ok().map(Key32)
}

/// A stratum username resolved by [`Engine::resolve_username`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Username {
    /// The miner's ledger id: its npub, or its address's [`address_miner_id`].
    pub miner: Key32,
    pub worker: String,
    /// The address's output script, when the username is an address (ADR-006 §6).
    pub address_script: Option<Vec<u8>>,
}

/// The node's `Work`, in its `mining.notify` encodings.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeNotify {
    pub job_id: String,
    pub prevhash: String,
    pub coinb1: String,
    pub coinb2: String,
    pub branch: Vec<String>,
    pub version: String,
    pub nbits: String,
    pub ntime: String,
    pub clean: bool,
    /// The snapshot the node says this work commits (`Work.snapshot_seq`).
    pub snapshot_seq: u32,
}

/// A hub-share to forward to the node as `Submit`.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeSubmit {
    pub share_hash: Key32,
    pub job_id: String,
    /// The node's extranonce2: hub extranonce1 then miner extranonce2.
    pub extranonce2: Vec<u8>,
    pub ntime: u32,
    pub nonce: u32,
    pub version: u32,
    /// It meets the Bitcoin target: only the node has the transactions to submit it with.
    pub is_block: bool,
    pub created_ms: u64,
}

/// A hub-share the node has not answered for.
struct NodePending {
    row: HubShareRow,
    submit: NodeSubmit,
    /// How often the link's writer wrote it out whole, kept in the database too.
    sends: u32,
    /// How often a link was given it to send. More than `sends` when a link ended first, or
    /// before it said what it wrote: the node may have it.
    handed: u32,
    /// Read back after a restart. The counts may then fall short of the truth: the hub may have
    /// stopped before it counted what it sent, or its database had failed.
    reloaded: bool,
}

/// A hub-share is sent again on a new link for this long: the node keeps the job it is on for
/// at least 15 minutes.
const NODE_RESEND_MS: u64 = 10 * 60_000;
/// One sent that the node has not answered for by now is given up.
const NODE_SUBMIT_TTL_MS: u64 = 15 * 60_000;
/// One never sent waits this long for a node to send it to: it may be a block, and only the node
/// has its transactions.
const NODE_UNSENT_TTL_MS: u64 = 24 * 3_600_000;
/// How a node says that it keeps no more shares of a job. One from before `pending:` says it of a
/// share it had taken too.
const NODE_JOB_SHARES_FULL: &str = "job share limit reached";
/// Hub-shares sent at a time.
pub(crate) const NODE_SUBMITS_PER_PASS: usize = 100;
/// Hub-shares given up at a time, in one transaction.
const NODE_EXPIRE_PER_PASS: usize = 256;
/// As much of a node's reason as is kept.
const NODE_REASON_CHARS: usize = 200;

/// How long a hub-share waits for the node, by whether it was ever sent.
fn node_submit_ttl_ms(unsent: bool) -> u64 {
    if unsent {
        NODE_UNSENT_TTL_MS
    } else {
        NODE_SUBMIT_TTL_MS
    }
}

/// `mining.notify` parameters for a job.
#[derive(Debug, Clone, PartialEq)]
pub struct JobNotify {
    pub job_id: String,
    pub prevhash: String,
    pub coinb1: String,
    pub coinb2: String,
    pub branch: Vec<String>,
    pub version: String,
    pub nbits: String,
    pub ntime: String,
    pub clean: bool,
    /// The highest session difficulty this job may be mined at: the share
    /// chain's, for work from the node. A share there earns the hub the share
    /// chain difficulty and no more, so crediting a miner a higher local
    /// difficulty would over-credit it (audit rule 7 sees it). `None` for
    /// standalone jobs.
    pub max_difficulty: Option<f64>,
    /// The job's header space ([`header_space`]): two jobs with the same one
    /// are one job to a miner, whatever their ids.
    pub space: u64,
    /// The version bits a miner may roll on this job: `None` is
    /// [`VERSION_ROLLING_MASK`]; an SV1 pool's job carries the pool's mask,
    /// which a session announces (`mining.set_version_mask`) when it differs.
    pub version_mask: Option<u32>,
    /// `btcagent` per-session ceilings, by session id (an SV1 pool's
    /// `0x05` `MINING_SET_DIFF`); a session not listed takes `max_difficulty`.
    pub session_ceilings: Option<Arc<HashMap<u16, f64>>>,
}

/// What fixes a share's header apart from what a miner rolls (extranonce2,
/// ntime, nonce, the version bits under [`VERSION_ROLLING_MASK`]) and its
/// session's extranonce1: two jobs with the same are the same work, so a
/// session credits every share in it at one difficulty (`stratum`). The first
/// 8 bytes of a SHA-256: two spaces that collided would only share one.
pub fn header_space(job: &Job) -> u64 {
    let mut b =
        Vec::with_capacity(48 + job.coinb1.len() + job.coinb2.len() + 32 * job.branch.len());
    b.extend_from_slice(&job.template.prev_hash);
    b.extend_from_slice(&job.template.bits.to_le_bytes());
    b.extend_from_slice(&(job.template.version & !VERSION_ROLLING_MASK).to_le_bytes());
    for part in [&job.coinb1, &job.coinb2] {
        b.extend_from_slice(&(part.len() as u64).to_le_bytes());
        b.extend_from_slice(part);
    }
    b.extend_from_slice(&(job.branch.len() as u64).to_le_bytes());
    for h in &job.branch {
        b.extend_from_slice(h);
    }
    let h = hubledger::hash::sha256(&b);
    u64::from_le_bytes(h[..8].try_into().expect("8 bytes"))
}

impl JobNotify {
    pub fn params(&self) -> Value {
        json!([
            self.job_id,
            self.prevhash,
            self.coinb1,
            self.coinb2,
            self.branch,
            self.version,
            self.nbits,
            self.ntime,
            self.clean
        ])
    }
}

#[derive(Debug, Clone)]
pub struct SubmitParams {
    pub extranonce1: Vec<u8>,
    pub extranonce2: Vec<u8>,
    pub job_id: u64,
    pub ntime: u32,
    pub nonce: u32,
    /// Final header version (after version rolling).
    pub version: u32,
    /// The target of the one difficulty the session credits the job's header
    /// space at (`stratum`): the share must meet it and is credited at it (and
    /// no more than the job's ceiling), whichever of the space's job ids it names.
    pub target: U256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitError {
    JobNotFound,
    /// An upstream share on a tip the path has left (TDR 06 step 5): neither
    /// sent to the pool nor credited.
    Stale,
    /// A share accepted before: which one, for the log that says why.
    Duplicate(DuplicateOf),
    LowDifficulty,
    Invalid(String),
}

/// The accepted share a duplicate repeats, as far as the hub knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateOf {
    /// What knew it: the same submission on its job, the same header on
    /// another live job, or the store, its job gone.
    pub by: DuplicateBy,
    /// The engine job it was accepted on, when known (a receipt alone
    /// does not say).
    pub job: Option<u64>,
    /// When it was accepted.
    pub accepted_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicateBy {
    Submission,
    LiveJob,
    Store,
}

impl SubmitError {
    /// Stratum error code and message.
    pub fn stratum(&self) -> (i64, String) {
        match self {
            SubmitError::JobNotFound => (21, "Job not found".into()),
            SubmitError::Stale => (
                21,
                "Stale job: the upstream path moved to a new block".into(),
            ),
            SubmitError::Duplicate(_) => (22, "Duplicate share".into()),
            SubmitError::LowDifficulty => (23, "Low difficulty share".into()),
            SubmitError::Invalid(m) => (20, m.clone()),
        }
    }

    /// The `reason` label of `hb_share_rejections_total`.
    pub fn reason(&self) -> &'static str {
        match self {
            SubmitError::JobNotFound => "job_not_found",
            SubmitError::Stale => "stale",
            SubmitError::Duplicate(_) => "duplicate",
            SubmitError::LowDifficulty => "low_difficulty",
            SubmitError::Invalid(_) => "invalid",
        }
    }

    /// Work on a job the hub has moved on from, which a miner sends now and then.
    pub fn is_stale(&self) -> bool {
        matches!(self, SubmitError::JobNotFound | SubmitError::Stale)
    }
}

#[derive(Debug, Clone)]
pub struct Accepted {
    pub share_hash: Key32,
    pub credited_compact: u32,
    pub meets_federation: bool,
    pub meets_bitcoin: bool,
    pub block_result: Option<Option<String>>,
}

/// One share submission passed to [`Engine::submit_batch`].
pub struct BatchSubmission<'a> {
    pub npub: Key32,
    pub worker: &'a str,
    pub address: Option<&'a [u8]>,
    pub params: &'a SubmitParams,
}

struct StagedShare {
    route: Option<crate::store::RouteTotals>,
    idx: usize,
    npub: Key32,
    worker: String,
    wid: WorkerId,
    path: Path,
    job_id: u64,
    template_id: u64,
    version: u32,
    ntime: u32,
    nonce: u32,
    extranonce: Vec<u8>,
    share_hash: Key32,
    local_target: u32,
    weight: u64,
    snapshot_seq: u32,
    meets_federation: bool,
    meets_bitcoin: bool,
    accepted_ms: u64,
    rescale: Option<Rescale>,
    receipt: Option<StoredReceipt>,
    account_receipt: Option<StoredAccountReceipt>,
    account_pool_share: Option<AccountPoolShareRow>,
    account_id: Option<Key32>,
    address_binding: Option<(Binding, BindingState, MinerRow)>,
    new_miner: Option<MinerRow>,
    dedupe: String,
    best_diff: f64,
    accepted: Accepted,
    /// The block it is, on a job the hub assembled, to give to `bitcoind`.
    pending_block: Option<PendingBlockSubmit>,
}

/// Dedupe sets for one live job. A share for an evicted job is `JobNotFound`, so
/// these go when the job does; a share hash an evicted job saw is found in
/// the store ([`Store::known_share`]). Each keeps when it was accepted.
#[derive(Debug, Default)]
struct JobSeen {
    keys: HashMap<String, u64>,
    hashes: HashMap<Key32, u64>,
}

/// Retention job state (Reference schemas, "Retention jobs").
#[derive(Debug, Default)]
struct Retention {
    next_hourly_ms: u64,
    next_daily_ms: u64,
    /// A share prune in progress: delete shares accepted before this.
    shares_before: Option<u64>,
    /// A receipt prune in progress: `(below_snapshot_seq, before_ms)`.
    receipts_below: Option<(u32, u64)>,
    /// An upstream receipt prune in progress: delete those signed before this.
    upstream_receipts_before: Option<u64>,
    /// A hub-share prune in progress: delete those sent before this, from after there.
    hub_shares_before: Option<(u64, Option<HubShareAt>)>,
    /// A snapshot prune in progress, by [`Path::byte`]: `(min_live_template, keep_seq)`.
    snapshots_below: [Option<(u64, u32)>; 2],
    /// Expired referenced / day-closing snapshot prune, by [`Path::byte`]:
    /// `(min_live_template, keep_seq, before_ms, scan_after_seq)`.
    old_snapshots_before: [Option<(u64, u32, u64, u32)>; 2],
    /// Finalized `pool_shares` prune in progress (rolled into `pool_share_day_counts`).
    pool_shares_before: Option<u64>,
    /// Closed `upstream_outages` prune in progress.
    upstream_outages_before: Option<u64>,
    /// Closed `upstream_pool_periods` prune in progress.
    upstream_pool_periods_before: Option<u64>,
    /// Arrangement-2 `account_receipts` prune in progress.
    account_receipts_before: Option<u64>,
    /// Arrangement-2 finalized `account_pool_shares` prune in progress.
    account_pool_shares_before: Option<u64>,
    /// Arrangement-2 closed `account_outages` prune in progress.
    account_outages_before: Option<u64>,
    /// Arrangement-2 idle `miner_accounts` prune in progress.
    miner_accounts_before: Option<u64>,
    /// When the last step ended, which is what the next may spend from.
    last_step: Option<std::time::Instant>,
}

/// Per-path counters, indexed by [`Path::byte`].
pub type PerPath = [u64; 2];

#[derive(Debug, Clone, Default)]
pub struct Metrics {
    /// Job sets built per path.
    pub path_jobs: PerPath,
    pub path_receipts: PerPath,
    pub path_snapshots: PerPath,
    pub path_blocks: PerPath,
    /// When each path's newest snapshot was taken.
    pub path_snapshot_ms: PerPath,
    /// Work accepted per path since 00:00 UTC (`share_weight` units).
    pub path_today: [DayWork; 2],
    /// Times a split port's session moved to the other path (TDR 06 §5.3).
    pub split_switches: u64,
    pub shares_accepted: u64,
    pub shares_rejected: u64,
    /// Rejected shares by [`SubmitError::reason`].
    pub share_rejections: BTreeMap<&'static str, u64>,
    pub receipts_issued: u64,
    pub hub_shares_sent: u64,
    pub hub_shares_rejected: u64,
    pub hub_shares_pruned: u64,
    /// The BDK wallet's balance: what it can spend, and all it tracks.
    pub wallet_spendable_sats: u64,
    pub wallet_total_sats: u64,
    /// B11: arrangement 1 stopped, and miners suspended from it.
    pub upstream_exposure_stops: u64,
    pub upstream_suspensions: u64,
    pub blocks_found: u64,
    pub stale_blocks: u64,
    pub snapshots_taken: u64,
    pub proof_requests: u64,
    pub sidecar_failures: u64,
    pub node_jobs: u64,
    /// Federated blocks paid out from the node's window (ADR-005 step 3).
    pub node_window_payouts: u64,
    /// Of those, blocks decided again after the share chain changed under them.
    pub node_reattributed_blocks: u64,
    /// Sats paid to the hub for window shares it has no accepted hub-share for.
    pub node_unattributed_sats: u64,
    /// What the payout of the last window that paid the hub folded and dropped.
    pub node_window_fold: fed_sidecar::fold::FoldStats,
    pub shares_pruned: u64,
    pub receipts_pruned: u64,
    pub snapshots_pruned: u64,
    pub pool_shares_pruned: u64,
    pub upstream_outages_pruned: u64,
    pub upstream_pool_periods_pruned: u64,
    /// SQLite share-commit transactions executed (coalesced by Stratum group commit).
    pub share_commit_batches: u64,
    /// The SV2 upstream link (TDR 06 §5.2): sessions opened, job sets
    /// declared, taken by the pool and failed, re-declarations (a changed
    /// channel, a retry on a newer tip), `ProvideMissingTransactions` rounds.
    pub upstream_sessions: u64,
    pub upstream_declared: u64,
    pub upstream_jobs_active: u64,
    pub upstream_job_failures: u64,
    pub upstream_redeclares: u64,
    pub upstream_missing_tx_rounds: u64,
    /// Pool shares by the verdict they reached, indexed as [`PoolVerdict::ALL`].
    pub upstream_pool_shares: [u64; 6],
    /// Rejected pool shares by the pool's code.
    pub upstream_rejections: BTreeMap<String, u64>,
    /// The batches' `new_shares_sum` (whole difficulty units, as the pool sends).
    pub upstream_shares_sum: u64,
    pub upstream_outages: u64,
    /// Moves to the next pool, and back to the primary (TDR 06b).
    pub upstream_failovers: u64,
    pub upstream_failbacks: u64,
    pub upstream_solutions_pushed: u64,
    pub upstream_solutions_not_pushed: u64,
    /// `UpdateChannel`s sent to re-target the pool's channel.
    pub upstream_retargets: u64,
    /// Upstream shares refused because their job's tip was left.
    pub upstream_stale_shares: u64,
    /// UTC days settled, and what they credited (`V`, all miners) and the
    /// pool's payments seen (TDR 06 §5.5).
    pub upstream_days_settled: u64,
    pub upstream_obligation_sats: u64,
    pub upstream_payments_sats: u64,
    /// Transactions sent to merge the wallet's coins before a distribution that needed more
    /// of them than one transaction can spend.
    pub consolidations: u64,
    /// Fee bumps (BIP-125 replacements) signed and recorded, of distributions, coin merges
    /// and sweeps no block had `rbf_after_blocks` after they were sent.
    pub rbf_bumps: u64,
    /// Arrangement 2 (B#6): signed `AccountReceipt`s issued and per-account outages opened.
    pub account_receipts: u64,
    pub account_outages: u64,
}

/// A connected worker's routing on a split port (TDR 06 §5.3), as its
/// session reports it; `/miner` shows it.
#[derive(Debug, Clone)]
pub struct WorkerRoute {
    /// The session's extranonce1, so a closing session forgets only its own.
    pub session: u32,
    pub split: Split,
    /// The upstream fraction it routes to now, in basis points.
    pub bps: u16,
    /// The path its session mines now.
    pub path: Path,
    pub switches: u64,
    /// Arrangement 2 account id when the worker routes upstream to its own pool account.
    pub account: Option<Key32>,
}

pub struct Engine {
    pub cfg: HubConfig,
    key: SigningKey,
    hub: Key32,
    payout_script: Vec<u8>,
    pub state: HubState,
    pub(crate) store: Store,
    /// Set when a store write failed; the hub then refuses shares and refreshes.
    pub storage_error: Option<String>,
    seen: BTreeMap<u64, JobSeen>,
    retention: Retention,
    chain: Arc<dyn ChainBackend>,
    /// The node's tip `(height, hash)` as the driver last read it.
    tip: Option<(u32, Hash32)>,
    sidecar: Option<Arc<dyn SidecarLink>>,
    /// Shared, so a share takes its job without copying the template's
    /// transactions under the lock.
    pub(crate) jobs: BTreeMap<u64, Arc<Job>>,
    pub(crate) next_job_id: u64,
    missed_refreshes: u32,
    pub standalone_fallback: bool,
    /// The open `federation_fallbacks` row while a federated hub mines standalone.
    fallback: Option<i64>,
    /// The upstream pipeline's tip and last refresh.
    upstream_tip: Option<Hash32>,
    upstream_refresh_ms: u64,
    pub alerts: Vec<String>,
    alert_times_ms: Vec<u64>,
    /// Snapshots a payout named but the hub no longer has, alerted once each:
    /// a P2Poolv2 window pays the same shares block after block.
    missing_snapshots: HashSet<u32>,
    /// The height at which distributions were last followed, and those alerted as stuck,
    /// with the merges of coins made for them.
    pub(crate) distributions_followed_at: Option<(u32, Hash32)>,
    pub(crate) stuck_distributions: HashSet<Key32>,
    /// The height at which `bitcoind`'s wallet last failed to sign a distribution, or it
    /// waited for merged coins or for a round still in flight: it is asked again at the next
    /// block, not at every tick.
    pub(crate) distribution_failed_at: Option<u32>,
    /// Since when a distribution due has not been signed, and why, as `/health` shows it.
    distribution_failure: Option<(u64, String)>,
    /// The last account an interval distribution of more than one transaction has reached:
    /// the next of them goes on from there.
    round_after: Option<Key32>,
    /// What the wallet may be paid from (B9).
    guard: anchor::PaymentGuard,
    /// What the wallet's driver last read of it (B11).
    wallet_seen: exposure::WalletSeen,
    exposure: exposure::Exposure,
    /// Payout scripts no wallet can pay, alerted once each.
    unpayable_scripts: HashSet<Vec<u8>>,
    last_tip: Option<Hash32>,
    last_refresh_ms: u64,
    pub last_snapshot_ms: u64,
    pub last_hub_share_ms: u64,
    /// When an invalid share was last logged at `info`.
    invalid_logged_ms: u64,
    /// The minute refused shares are being logged in, and how many came in it.
    details_logged: (u64, u32),
    force_refresh: bool,
    share_counter: u64,
    pub metrics: Metrics,
    project_script: Option<Vec<u8>>,
    federation_id: Option<String>,
    /// `[network] params_file`.
    network_params: Option<NetworkParams>,
    /// The height of the first hub-share the node accepted.
    first_hub_share_height: Option<u32>,
    /// The share chain the node says it is on, as its genesis hash.
    node_genesis: Option<String>,
    started_ms: u64,
    /// Share chain target of the node's latest work.
    node_target: Option<U256>,
    /// True while the node link is up.
    pub node_live: bool,
    /// The node has sent work on this link. A node still syncing its share chain
    /// holds work back; until it sends some the hub mines standalone jobs, since
    /// its last job would go stale under its miners.
    node_has_work: bool,
    /// The node cannot follow the federation's share chain (B6).
    node_fork: Option<node_fork::NodeFork>,
    /// The node was built with other rules than the federation's.
    node_rules: Option<node_fork::OtherRules>,
    /// Counts the times the hub left the node's share chain ([`Self::node_view`]).
    node_view: u64,
    /// The node refuses the roots the hub names.
    node_root_refusal: Option<node_fork::RootRefusal>,
    /// The reasons it gave for that, each alerted on once.
    node_root_said: BTreeSet<String>,
    /// Hub-shares to send the node, all of them in `node_pending` too.
    node_outbox: Vec<NodeSubmit>,
    /// Woken when a hub-share that is a block is queued: the link sends it at once.
    pub node_wake: Arc<tokio::sync::Notify>,
    /// Block-level shares the running SV1 session has not answered for, by tag.
    sv1_blocks: BTreeMap<u64, Sv1Block>,
    relay_stats: relay::RelayStats,
    /// Hub-shares queued for the node or sent to it, awaiting its answer. Their rows are in
    /// `node_submits` meanwhile.
    node_pending: BTreeMap<Key32, NodePending>,
    /// Roots sent to the node, newest last: `(root, template_id, snapshot_seq)`.
    node_roots: std::collections::VecDeque<(Key32, u64, u32)>,
    node_root_ms: u64,
    node_root_tip: Option<Hash32>,
    /// Connected workers' routing, by miner and worker name.
    ingress: admission::Ingress,
    routes: HashMap<(Key32, String), WorkerRoute>,
    /// The SV2 upstream link's state (`[upstream]`, TDR 06 §5.2).
    pub sv2: LinkState,
    /// Isolated per-account upstream links (arrangement 2, B#6).
    pub accounts: crate::accounts::AccountLinks,
    /// Woken when a job brings a new Bitcoin tip, so the upstream link
    /// declares for it at once rather than on its next poll: a federation job
    /// usually learns the tip first, and a split session takes the first job
    /// on a new tip.
    pub tip_wake: std::sync::Arc<tokio::sync::Notify>,
    /// The engine's time: the system clock, which tests move across UTC days.
    pub clock: Clock,
    /// The upstream terms chain (kind 1383), oldest first.
    terms: Vec<hubledger::fpps::TermsVersion>,
    /// FPPS settlement and the scan for the pool's payments.
    fpps: fpps::FppsState,
    /// `split=auto`'s daily federation fraction (TDR 06 §5.4).
    auto: split_auto::AutoState,
    /// Bounds on payout bindings, which anyone may send (`engine::bindings`).
    bind: bindings::BindingGuard,
    /// The chain tip as `tick` last read it.
    tip_seen: TipSeen,
    /// Shared Stratum group-commit batcher handle (lazily spawned on first `stratum::serve`).
    share_batcher: Option<crate::stratum::ShareBatcher>,
    /// Base58check version-1 SV2 Noise authority public key, when configured.
    pub(crate) sv2_authority_pubkey: Option<String>,
    /// The mode B mint, with `[ehash] enabled` (amendment 54).
    pub(crate) mint: Option<Arc<crate::ehash::Mint>>,
    /// Every keyset the mint has listed, by UTC day.
    pub(crate) ehash_days: BTreeMap<u32, String>,
    /// The redemptions' accounts still in `pay_scripts`: each leaves once its payment
    /// has confirmed and its balance is zero.
    pub(crate) ehash_redeeming: std::collections::BTreeSet<Key32>,
    /// When true (enabled by `stratum::run_driver`), found blocks are queued to the
    /// off-lock persistent submitter instead of blocking inside `stage_one_share` (B7 / ADR-0010).
    async_block_submit: bool,
    /// Found blocks waiting for the off-lock submitter (ADR-0010), each with a row in
    /// `pending_blocks`; past [`Self::MAX_PENDING_BLOCKS`] their bytes stay in the database.
    pending_blocks: std::collections::VecDeque<PendingBlockSubmit>,
    /// Pending blocks whose bytes are in memory.
    blocks_held: usize,
    /// Blocks on stale work found in the batch being staged: submitted, credited nothing.
    stale_blocks: Vec<PendingBlockSubmit>,
    /// Free space where the database is, below which no new job is issued.
    disk_low: Option<u64>,
    /// Wakes the off-lock block submitter immediately when a block is found.
    block_submit_wake: std::sync::Arc<tokio::sync::Notify>,
    /// Signals off-lock block retry tasks to stop promptly on hub shutdown (R3).
    block_submit_stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Block hashes already recorded as accepted (`blocks_found` / `standalone_blocks`)
    /// so off-lock retries are idempotent and never double-count a block.
    recorded_blocks: HashSet<Key32>,
    /// Blocks `bitcoind` has and could not say are the chain's (`inconclusive`), with what it
    /// said: which of the rivals pays is read from the chain, once it goes on.
    racing_blocks: HashMap<Key32, String>,
}

/// The chain tip as the engine last read it: its height (the last one read, if the
/// newest read failed), when, and whether that read failed. `/health` and a binding go
/// by it, so no API request waits on bitcoind under the engine lock.
#[derive(Debug, Default, Clone, Copy)]
struct TipSeen {
    height: Option<u32>,
    at_ms: u64,
    failed: bool,
}

impl TipSeen {
    fn record(
        &mut self,
        tip: anyhow::Result<(u32, Hash32)>,
        now: u64,
    ) -> anyhow::Result<(u32, Hash32)> {
        self.height = tip.as_ref().ok().map(|t| t.0).or(self.height);
        self.at_ms = now;
        self.failed = tip.is_err();
        tip
    }

    fn read(&mut self, chain: &dyn ChainBackend, now: u64) -> anyhow::Result<(u32, Hash32)> {
        self.record(chain.tip(), now)
    }

    /// The height, if the last read gave one, `within_ms` ago or less.
    fn fresh(&self, now: u64, within_ms: u64) -> Option<u32> {
        self.height
            .filter(|_| !self.failed && now.saturating_sub(self.at_ms) <= within_ms)
    }
}

/// Ledger account of the project donation. All zeros is not a valid x-only key,
/// so it cannot collide with a miner.
pub const PROJECT_ACCOUNT: Key32 = Key32([0; 32]);

/// The miner the `phantom_miner` cheat credits; no one mines as it.
const PHANTOM_MINER: Key32 = Key32([0x50; 32]);

/// Distributions [`Engine::follow_distributions`] reads at each block.
pub(crate) const DISTRIBUTIONS_FOLLOWED_PER_BLOCK: usize = 25;

/// A distribution still in no block this long after it was sent is alerted, once.
pub(crate) const DISTRIBUTION_STUCK_MS: u64 = 3_600_000;

/// What [`Engine::follow_distributions`] found of the distributions it read.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Followed {
    /// Each was found or sent: `bitcoind` knows its coins are spent.
    pub(crate) all: bool,
    /// One is still waiting for a block (sent, or bumped, and in no block yet).
    pub(crate) in_flight: bool,
}

/// Refused shares logged a minute with their detail (a duplicate and what it
/// repeats, a share on a job not found); the rest are counted.
const SHARE_DETAILS_PER_MINUTE: u32 = 20;

/// `[network] params_file`, held to this hub's chain and build.
fn load_network_params(file: &str, cfg: &HubConfig) -> anyhow::Result<NetworkParams> {
    let text = std::fs::read_to_string(file).map_err(|e| anyhow::anyhow!("{file}: {e}"))?;
    let p = NetworkParams::parse(&text).map_err(|e| anyhow::anyhow!("{file}: {e}"))?;
    if p.chain != cfg.network.chain {
        anyhow::bail!(
            "{file} is for {}, this hub is on {}",
            p.chain,
            cfg.network.chain
        );
    }
    p.check_build()
        .map_err(|e| anyhow::anyhow!("{file}: {e}"))?;
    if p.share_interval_secs != cfg.split.auto_share_interval_secs {
        anyhow::bail!(
            "{file} says a share every {} s, [split] auto_share_interval_secs {}",
            p.share_interval_secs,
            cfg.split.auto_share_interval_secs
        );
    }
    Ok(p)
}

fn u32_hex(v: u32) -> String {
    format!("{v:08x}")
}

/// Where a payment through `bitcoind`'s wallet stands ([`Engine::resolve_payment`]).
pub(crate) enum Resolved {
    /// A block has this one of its transactions, at this height.
    Confirmed(Key32, Vec<u8>, u32),
    Pending,
    /// A transaction the hub did not sign spent its coins.
    Replaced,
    Failed(anyhow::Error),
}

impl Engine {
    pub fn new(
        cfg: HubConfig,
        key: SigningKey,
        chain: Arc<dyn ChainBackend>,
        sidecar: Option<Arc<dyn SidecarLink>>,
        federation_params: Option<Msg>,
    ) -> anyhow::Result<Self> {
        Self::with_clock(
            cfg,
            key,
            chain,
            sidecar,
            federation_params,
            Clock::default(),
        )
    }

    /// [`Engine::new`] using an already-loaded SV2 authority public key so callers
    /// that also serve SV2 listeners do not read and parse the secret key file twice.
    pub fn new_with_sv2_pubkey(
        cfg: HubConfig,
        key: SigningKey,
        chain: Arc<dyn ChainBackend>,
        sidecar: Option<Arc<dyn SidecarLink>>,
        federation_params: Option<Msg>,
        sv2_authority_pubkey: Option<String>,
    ) -> anyhow::Result<Self> {
        Self::with_clock_and_sv2_pubkey(
            cfg,
            key,
            chain,
            sidecar,
            federation_params,
            Clock::default(),
            sv2_authority_pubkey,
        )
    }

    /// [`Engine::new`] on `clock`.
    pub fn with_clock(
        cfg: HubConfig,
        key: SigningKey,
        chain: Arc<dyn ChainBackend>,
        sidecar: Option<Arc<dyn SidecarLink>>,
        federation_params: Option<Msg>,
        clock: Clock,
    ) -> anyhow::Result<Self> {
        cfg.validate()?;
        let sv2_authority_pubkey = cfg.sv2_authority_key()?.map(|k| k.encode_pubkey());
        Self::with_clock_and_sv2_pubkey(
            cfg,
            key,
            chain,
            sidecar,
            federation_params,
            clock,
            sv2_authority_pubkey,
        )
    }

    fn with_clock_and_sv2_pubkey(
        cfg: HubConfig,
        key: SigningKey,
        chain: Arc<dyn ChainBackend>,
        sidecar: Option<Arc<dyn SidecarLink>>,
        federation_params: Option<Msg>,
        clock: Clock,
        sv2_authority_pubkey: Option<String>,
    ) -> anyhow::Result<Self> {
        cfg.validate()?;
        let payout_script = cfg.payout_script()?;
        let mut store = Store::open(
            cfg.storage.db_path.as_deref(),
            &cfg.storage.synchronous,
            key.pubkey(),
        )?;
        let (state, meta) = store.load(
            ScoreLedger::new(cfg.alpha_fp()?, cfg.ledger.rescale_log2_threshold)
                .with_work_clock(cfg.ledger.q_work.into()),
        )?;
        if let Some(db) = &cfg.storage.db_path {
            tracing::info!(
                db = %db,
                miners = state.miners.len(),
                next_snapshot_seq = state.federation.next_snapshot_seq,
                next_upstream_snapshot_seq = state.upstream.next_snapshot_seq,
                next_receipt_seq = state.next_receipt_seq,
                "opened hub database"
            );
        }
        if let Some(clock) = state.federation.ledger.clock {
            if clock.q_work != u128::from(cfg.ledger.q_work) {
                tracing::warn!(stored = %clock.q_work, "ledger.q_work differs from the database, keeping the stored value");
            }
        }
        if state.federation.ledger.alpha_fp != cfg.alpha_fp()? {
            tracing::warn!(
                stored = %state.federation.ledger.alpha_fp,
                "ledger.alpha_fp differs from the database; keeping the stored value"
            );
        }
        let configured_project = cfg
            .identity
            .project_address
            .as_deref()
            .map(|a| btc::address_to_script(a, Some(&cfg.network.chain)))
            .transpose()?;
        let network_params = cfg
            .network
            .params_file
            .as_deref()
            .map(|f| load_network_params(f, &cfg))
            .transpose()?;
        let first_hub_share_height = store.first_hub_share_height()?;
        let (project_script, federation_id) = match &federation_params {
            Some(m @ Msg::FederationParams { project_script, .. }) => {
                if configured_project
                    .as_ref()
                    .is_some_and(|c| c != project_script)
                {
                    anyhow::bail!(
                        "identity.project_address disagrees with the federation's project address"
                    );
                }
                let id = hubledger::sha256(&serde_json::to_vec(m).unwrap_or_default());
                (Some(project_script.clone()), Some(hex::encode(id)))
            }
            _ => (
                configured_project,
                network_params.as_ref().map(NetworkParams::federation_id),
            ),
        };
        let mut state = state;
        match &project_script {
            Some(s) => {
                state
                    .pay_scripts
                    .insert(PROJECT_ACCOUNT, ScriptHex(s.clone()));
            }
            None => tracing::warn!(
                "no project address: donations are recorded but not paid (set identity.project_address)"
            ),
        }
        if cfg.cheats.any() {
            tracing::warn!(cheats = ?cfg.cheats, "CHEAT FLAGS ENABLED: this hub misbehaves on purpose");
        }
        // An upstream outage the hub was in when it stopped ends here: the
        // link starts over.
        let closed = store.close_outage(None, clock.now_ms())?;
        if closed > 0 {
            tracing::info!(
                closed,
                "closed the upstream outage open when the hub stopped"
            );
        }
        // So does a fallback: the next standalone job opens another.
        store.close_fallback(None, clock.now_ms())?;
        // And the pool the hub was mining for: it starts again on the primary.
        store.close_pool_period(None, clock.now_ms(), "hub stopped")?;
        // Close any arrangement-2 account outages open before restart.
        store.close_account_outage(None, clock.now_ms())?;
        if let Some(w) = cfg
            .upstream
            .as_ref()
            .and_then(|u| u.miner_accounts_warning())
        {
            tracing::warn!("{w}");
        }
        let mint = if cfg.ehash.enabled {
            let file = cfg
                .ehash
                .seed_file
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("[ehash] enabled needs seed_file"))?;
            let seed = crate::config::load_ehash_seed(file)?;
            if *seed == key.secret_bytes() {
                anyhow::bail!(
                    "[ehash] seed_file {file} holds the hub's own secret key: the mint's seed \
                     must be its own (hb-hub ehash-init)"
                );
            }
            Some(Arc::new(crate::ehash::Mint::new(seed, &cfg.network.chain)))
        } else {
            None
        };
        let mut tip_seen = TipSeen::default();
        let _ = tip_seen.read(&*chain, clock.now_ms());
        let recorded_blocks: HashSet<Key32> = state
            .standalone_blocks
            .iter()
            .map(|b| b.block_hash)
            .collect();
        let mut engine = Self {
            hub: key.pubkey(),
            key,
            payout_script,
            state,
            store,
            storage_error: None,
            seen: BTreeMap::new(),
            retention: Retention::default(),
            chain,
            tip: None,
            sidecar,
            jobs: BTreeMap::new(),
            next_job_id: meta.next_job_id,
            missed_refreshes: 0,
            standalone_fallback: false,
            fallback: None,
            upstream_tip: None,
            upstream_refresh_ms: 0,
            alerts: Vec::new(),
            alert_times_ms: Vec::new(),
            missing_snapshots: HashSet::new(),
            distributions_followed_at: None,
            stuck_distributions: HashSet::new(),
            distribution_failed_at: None,
            distribution_failure: None,
            round_after: None,
            guard: Default::default(),
            wallet_seen: Default::default(),
            exposure: Default::default(),
            unpayable_scripts: HashSet::new(),
            last_tip: None,
            last_refresh_ms: 0,
            last_snapshot_ms: 0,
            last_hub_share_ms: 0,
            invalid_logged_ms: 0,
            details_logged: (0, 0),
            force_refresh: false,
            share_counter: 0,
            metrics: Metrics::default(),
            project_script,
            federation_id,
            network_params,
            first_hub_share_height,
            node_genesis: None,
            started_ms: clock.now_ms(),
            node_target: None,
            node_live: false,
            node_has_work: false,
            node_fork: None,
            node_rules: None,
            node_view: 0,
            node_root_refusal: None,
            node_root_said: BTreeSet::new(),
            node_outbox: Vec::new(),
            node_wake: Arc::new(tokio::sync::Notify::new()),
            sv1_blocks: BTreeMap::new(),
            relay_stats: Default::default(),
            node_pending: BTreeMap::new(),
            node_roots: std::collections::VecDeque::new(),
            node_root_ms: 0,
            node_root_tip: None,
            ingress: Default::default(),
            routes: HashMap::new(),
            sv2: LinkState::default(),
            accounts: crate::accounts::AccountLinks::default(),
            tip_wake: std::sync::Arc::new(tokio::sync::Notify::new()),
            clock,
            terms: Vec::new(),
            fpps: fpps::FppsState::default(),
            auto: split_auto::AutoState::default(),
            bind: Default::default(),
            tip_seen,
            share_batcher: None,
            sv2_authority_pubkey,
            mint,
            ehash_days: BTreeMap::new(),
            ehash_redeeming: std::collections::BTreeSet::new(),
            async_block_submit: false,
            pending_blocks: std::collections::VecDeque::new(),
            blocks_held: 0,
            stale_blocks: Vec::new(),
            disk_low: None,
            block_submit_wake: std::sync::Arc::new(tokio::sync::Notify::new()),
            block_submit_stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            recorded_blocks,
            racing_blocks: HashMap::new(),
            cfg,
        };
        engine.restore_routes()?;
        engine.load_payment_guard()?;
        engine.load_upstream_accounting()?;
        engine.load_exposure()?;
        engine.load_node_submits()?;
        engine.ehash_start()?;
        // Recompute an in-progress legacy t-1 day after upgrade. Older rows
        // remain available and advertise their original source method.
        let day = engine.now() / DAY_MS;
        if day >= 2 {
            engine.store.conn().execute(
                "DELETE FROM split_auto WHERE day=?1 AND from_day=?2",
                rusqlite::params![day, day - 1],
            )?;
        }
        engine.auto.latest = engine.store.split_auto_latest()?;
        engine.load_binding_guard();
        // Today's outages count toward the routing balance's cap after a restart.
        let today = engine.now() / DAY_MS * DAY_MS;
        engine.sv2.day_outages = engine
            .store
            .outages(today, u64::MAX)?
            .iter()
            .map(|o| hubledger::outage::OutageSpan {
                start_ms: o.start_ms,
                end_ms: o.end_ms,
            })
            .collect();
        Ok(engine)
    }

    /// The engine's clock, in milliseconds since the epoch.
    pub fn now(&self) -> u64 {
        self.clock.now_ms()
    }

    pub fn hub_npub(&self) -> Key32 {
        self.hub
    }

    pub fn key(&self) -> &SigningKey {
        &self.key
    }

    pub fn payout_script(&self) -> &[u8] {
        &self.payout_script
    }

    /// The newest federation job.
    pub fn current_job(&self) -> Option<&Job> {
        self.current_job_on(Path::Federation)
    }

    /// The newest job on `path` (excluding arrangement-2 per-account jobs).
    pub fn current_job_on(&self, path: Path) -> Option<&Job> {
        self.jobs
            .values()
            .rev()
            .find(|j| j.path == path && j.account.is_none())
            .map(Arc::as_ref)
    }

    /// The node's tip `(height, hash)` as the driver last read it (`None`
    /// before its first tick), so work under the engine lock need not wait
    /// on the node.
    pub fn cached_tip(&self) -> Option<(u32, Hash32)> {
        self.tip
    }

    /// Record a tip read fetched off the engine lock (ADR-0010 / B13), updating
    /// [`Self::cached_tip`] and `tip_seen` (which `/health` and bindings consult).
    pub fn record_tip_read(
        &mut self,
        res: anyhow::Result<(u32, Hash32)>,
    ) -> anyhow::Result<(u32, Hash32)> {
        let now = self.now();
        let t = self.tip_seen.record(res, now)?;
        self.tip = Some(t);
        Ok(t)
    }

    /// Read the node's tip synchronously (used by direct unit tests; runtime
    /// drivers fetch off-lock and call [`Self::record_tip_read`]).
    fn read_tip(&mut self) -> anyhow::Result<(u32, Hash32)> {
        let res = self.chain.tip();
        self.record_tip_read(res)
    }

    /// Whether the hub serves the upstream path: a `[[stratum]]` listener has
    /// `path = "upstream"` (TDR 06 step 1) or `"split"` (step 2).
    pub fn upstream_enabled(&self) -> bool {
        self.cfg
            .stratum
            .iter()
            .any(|s| HubConfig::serves(s).has(Path::Upstream))
    }

    /// Today's accepted work per path, indexed by [`Path::byte`], of a
    /// session's workers: what a split port routes by (TDR 06 §5.3).
    pub fn route_work<'a>(
        &self,
        workers: impl IntoIterator<Item = &'a (Key32, String)>,
    ) -> [u128; 2] {
        let now = self.now();
        let mut work = [0u128; 2];
        for (npub, name) in workers {
            for p in [Path::Federation, Path::Upstream] {
                if let Some(w) = self.state.workers.get(&Self::worker_id(npub, name, p)) {
                    work[p.byte() as usize] += w.today.today(now);
                }
            }
        }
        work
    }

    /// A split port's session (extranonce1 `session`) mines `path` for its
    /// workers, at `split` (`bps` upstream); `switched` when it moved there
    /// from the other path.
    pub fn note_route(
        &mut self,
        session: u32,
        workers: &[(Key32, String)],
        split: Split,
        bps: u16,
        path: Path,
        switched: bool,
    ) {
        self.note_route_with_account(session, workers, split, bps, path, switched, None);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn note_route_with_account(
        &mut self,
        session: u32,
        workers: &[(Key32, String)],
        split: Split,
        bps: u16,
        path: Path,
        switched: bool,
        account: Option<Key32>,
    ) {
        if switched {
            self.metrics.split_switches += 1;
        }
        for (npub, name) in workers {
            let r = self
                .routes
                .entry((*npub, name.clone()))
                .or_insert(WorkerRoute {
                    session,
                    split,
                    bps,
                    path,
                    switches: 0,
                    account,
                });
            r.session = session;
            r.split = split;
            r.bps = bps;
            r.path = path;
            r.switches += switched as u64;
            r.account = account;
        }
    }

    /// The session closed: forget its workers' routing, unless another
    /// session of the same worker took it over.
    pub fn end_route(&mut self, session: u32, workers: &[(Key32, String)]) {
        self.close_worker(session);
        for w in workers {
            let key = (w.0, w.1.clone());
            if self.routes.get(&key).is_some_and(|r| r.session == session) {
                self.routes.remove(&key);
            }
        }
    }

    /// Whether the API answers for the upstream path: the hub serves it, or
    /// holds an upstream ledger from when it did.
    pub fn upstream_served(&self) -> bool {
        self.upstream_enabled() || self.state.upstream.next_snapshot_seq > 1
    }

    pub fn job(&self, id: u64) -> Option<&Job> {
        self.jobs.get(&id).map(Arc::as_ref)
    }

    pub fn alert(&mut self, msg: String) {
        let ts_ms = self.now();
        tracing::warn!("{msg}");
        self.alerts.push(format!("[{}s] {msg}", ts_ms / 1000));
        self.alert_times_ms.push(ts_ms);
        if self.alerts.len() > 100 {
            self.alerts.remove(0);
            self.alert_times_ms.remove(0);
        }
    }

    /// Record a failed store write and stop the hub (see the module docs).
    pub(crate) fn storage_failed(&mut self, what: &str, e: anyhow::Error) {
        let msg = format!("storage write failed ({what}): {e:#}; hub stopped accepting shares");
        tracing::error!("{msg}");
        if self.storage_error.is_none() {
            self.storage_error = Some(msg.clone());
            self.alert(msg);
        }
    }

    /// Refuses to go on once a store write has failed: before a job is issued, whatever it
    /// commits to is on disk.
    fn check_stopped(&self) -> anyhow::Result<()> {
        match &self.storage_error {
            Some(e) => anyhow::bail!("hub stopped: {e}"),
            None => match self.ledger_frozen() {
                Some(r) => anyhow::bail!("the ledger is frozen: {r}"),
                None => Ok(()),
            },
        }
    }

    pub(crate) fn check_store(&mut self, what: &str, r: anyhow::Result<()>) {
        if let Err(e) = r {
            self.storage_failed(what, e);
        }
    }

    fn meta(&self) -> Meta {
        Meta {
            next_template_id: self.state.next_template_id,
            next_receipt_seq: self.state.next_receipt_seq,
            next_account_receipt_seq: self.state.next_account_receipt_seq,
            next_job_id: self.next_job_id,
            last_distribution_ms: self.state.last_distribution_ms,
        }
    }

    /// The store, for reports and tests.
    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn notify_for(job: &Job) -> JobNotify {
        JobNotify {
            job_id: format!("{:x}", job.job_id),
            prevhash: btc::stratum_prevhash(&job.template.prev_hash),
            coinb1: hex::encode(&job.coinb1),
            coinb2: hex::encode(&job.coinb2),
            branch: job.branch.iter().map(hex::encode).collect(),
            version: u32_hex(job.template.version),
            nbits: u32_hex(job.template.bits),
            ntime: u32_hex(job.template.curtime),
            clean: job.clean,
            max_difficulty: None,
            space: header_space(job),
            version_mask: None,
            session_ceilings: None,
        }
    }

    /// The limits of the federation's share chain: its parameter file's, else those this
    /// build starts a chain with.
    pub fn limits(&self) -> payee::Limits {
        match &self.network_params {
            Some(p) => p.limits(),
            None => payee::Limits::for_chain(&self.cfg.network.chain),
        }
    }

    /// The payee list a share committing snapshot `seq` carries (TDR 05 §4,
    /// audit check F1): each bound miner's part net of its donation and the hub
    /// fee, the project's donations as one payee, the largest `max_payees`
    /// kept. Only scripts the node takes in a list are listed (P2PKH, P2SH,
    /// P2WPKH, P2WSH or P2TR: its `check_payees` refuses the whole `SetRoot`
    /// otherwise, and the hub would mine standalone): a leaf with any other
    /// script stays with the hub's fallback output and the hub pays it from its
    /// ledger, and so do the donations when the project's script is another.
    /// Each miner's donation rate is the one its leaf commits (amendment 15).
    /// Federation snapshots only: no share chain share commits an upstream one.
    pub fn payee_list(&self, seq: u32) -> anyhow::Result<Vec<payee::Payee>> {
        // From the database once its jobs are gone: a root the node refused is named again, with
        // the same list, long after.
        let snap = self
            .read_snapshot(Path::Federation, seq)?
            .ok_or_else(|| anyhow::anyhow!("snapshot {seq} is not held"))?;
        let leaves: Vec<payee::Leaf> = snap
            .leaves
            .iter()
            .filter(|l| btc::is_standard_payout_script(&l.payout_script))
            .map(|l| payee::Leaf {
                script: l.payout_script.clone(),
                score: l.stored_score,
                donation_bps: self.leaf_bps(l),
            })
            .collect();
        let project = self
            .project_script
            .as_deref()
            .filter(|s| btc::is_standard_payout_script(s));
        let limits = self.limits();
        let mut list = payee::derive_list(
            &leaves,
            snap.header.total_stored,
            self.cfg.identity.fee_bps,
            project,
            limits.max_payees,
        )?;
        if self.cfg.cheats.short_list {
            for p in list
                .iter_mut()
                .filter(|p| Some(&p.script) != self.project_script.as_ref())
            {
                p.part = (p.part / 2).max(1);
            }
        }
        payee::check_list(&list, &limits)?;
        Ok(list)
    }

    /// The miner's donation rate now: its binding's, else the hub's default.
    fn miner_bps(&self, npub: &Key32) -> u16 {
        self.state
            .bindings
            .get(npub)
            .and_then(|b| b.active.as_ref())
            .and_then(|b| b.donation_bps)
            .unwrap_or(self.cfg.identity.donation_bps)
    }

    /// The donation rate a leaf's payee list and split use: the one it commits
    /// (snapshot version 2), else, for a version-1 leaf, the miner's rate now.
    fn leaf_bps(&self, leaf: &LedgerLeaf) -> u16 {
        leaf.donation_bps
            .unwrap_or_else(|| self.miner_bps(&leaf.miner_npub))
    }

    /// Freeze `path`'s ledger as a version-2 snapshot, the next in that path's
    /// sequence: each leaf commits the miner's payout script and donation rate
    /// as they are now, and the header the score-weighted average of those
    /// rates.
    fn take_snapshot(&mut self, path: Path, template_id: u64) -> anyhow::Result<SnapshotHeader> {
        self.check_ledger_open()?;
        let seq = self.state.path(path).next_snapshot_seq;
        self.state.path_mut(path).next_snapshot_seq += 1;
        let mut leaves = Vec::new();
        for (npub, s) in &self.state.path(path).ledger.scores {
            if s.0 == 0 {
                continue;
            }
            let binding = self
                .state
                .bindings
                .get(npub)
                .and_then(|b| b.active.as_ref());
            let mut script = binding.map(|b| b.payout_script.clone()).unwrap_or_default();
            if self.cfg.cheats.substitute_script {
                script = self.payout_script.clone();
            }
            let mut bps = self.miner_bps(npub);
            if self.cfg.cheats.wrong_rate {
                bps = (bps + 500).min(10_000);
            }
            leaves.push(LedgerLeaf {
                miner_npub: *npub,
                payout_script: script,
                stored_score: s.0,
                donation_bps: Some(bps),
            });
        }
        let (_, root) = merkle::build(&mut leaves);
        let bps = leaves
            .iter()
            .map(|l| (l.stored_score, l.donation_bps.unwrap_or_default()));
        let ledger = &self.state.path(path).ledger;
        let header = SnapshotHeader {
            clock: ledger.clock,
            hub_npub: self.hub,
            path,
            snapshot_seq: seq,
            scale_gen: ledger.scale_gen,
            d_at_snapshot: ledger.d_fp,
            total_stored: ledger.total_stored,
            leaf_count: leaves.len() as u32,
            tree_root: Key32(root),
            donation_bps_committed: weighted_donation_bps(bps),
            taken_at_ms: self.now(),
            version: SNAPSHOT_V2,
        };
        let stored = StoredSnapshot {
            header: header.clone(),
            leaves,
            template_id,
            referenced_by: None,
        };
        // The snapshot is durable before any job commits to its root. The job built
        // on it takes `next_job_id`, so a restart must start past it.
        let meta = Meta {
            next_job_id: self.next_job_id + 1,
            ..self.meta()
        };
        let pl = self.state.path(path);
        if let Err(e) = self
            .store
            .put_snapshot(&stored, &pl.ledger, pl.next_snapshot_seq, meta)
        {
            self.storage_failed("snapshot", e);
            anyhow::bail!("{} snapshot {seq} not persisted", path.as_str());
        }
        self.state.path_mut(path).snapshots.insert(seq, stored);
        self.metrics.snapshots_taken += 1;
        self.metrics.path_snapshots[path.byte() as usize] += 1;
        self.metrics.path_snapshot_ms[path.byte() as usize] = header.taken_at_ms;
        self.last_snapshot_ms = header.taken_at_ms;
        Ok(header)
    }

    /// Drop snapshots of `path`'s evicted job sets from the memory cache. They
    /// stay in the store until the retention job prunes the unreferenced ones.
    fn evict_snapshots(&mut self, path: Path) {
        let live: HashSet<u64> = self
            .jobs
            .values()
            .filter(|j| j.path == path)
            .map(|j| j.template_id)
            .collect();
        let pl = self.state.path_mut(path);
        let newest = pl.newest_seq();
        pl.snapshots
            .retain(|seq, s| live.contains(&s.template_id) || *seq == newest);
    }

    /// Serve a new job: keep the newest [`JOBS_KEPT`] per `(path, account)` so
    /// per-account jobs never evict arrangement-1 jobs or each other, and forget
    /// the dedupe sets and cached snapshots of the jobs that go.
    pub(crate) fn insert_job(&mut self, job: Job) {
        let path = job.path;
        let account = job.account;
        let is_external_cadence = job.node.is_some() || job.sv1.is_some();
        self.note_price(&job);
        self.jobs.insert(job.job_id, Arc::new(job));
        let on_lane: Vec<u64> = self
            .jobs
            .values()
            .filter(|j| j.path == path && j.account == account)
            .map(|j| j.job_id)
            .collect();
        // R5 / Z4: Bound kept jobs so `kept * template_refresh_secs <= 600 s` (Rule 1's
        // 10-minute freshness anchor) on lanes that refresh at `template_refresh_secs`.
        // External-cadence lanes (`node` federation jobs and `sv1` upstream pool jobs)
        // arrive at the node/pool's cadence rather than `template_refresh_secs`, so they
        // keep JOBS_KEPT (8).
        let max_kept = if is_external_cadence {
            JOBS_KEPT
        } else {
            (600 / self.cfg.bitcoind.template_refresh_secs.max(1)).clamp(2, JOBS_KEPT as u64)
                as usize
        };
        for id in &on_lane[..on_lane.len().saturating_sub(max_kept)] {
            self.jobs.remove(id);
        }
        let jobs = &self.jobs;
        self.seen.retain(|id, _| jobs.contains_key(id));
        if account.is_none() {
            self.evict_snapshots(path);
            self.metrics.path_jobs[path.byte() as usize] += 1;
        }
    }

    /// Remove all live jobs belonging to a closed/evicted miner account.
    pub(crate) fn remove_account_jobs(&mut self, account_id: Key32) {
        self.jobs.retain(|_, j| j.account != Some(account_id));
        let jobs = &self.jobs;
        self.seen.retain(|id, _| jobs.contains_key(id));
    }

    /// Coinbase halves and merkle branch of a job on the hub's own template
    /// that pays `outputs` and commits `root`.
    fn own_coinbase(
        template: &Template,
        outputs: Vec<TxOut>,
        root: &Key32,
    ) -> (Vec<u8>, Vec<u8>, Vec<Hash32>) {
        let mut all_outputs = outputs;
        all_outputs.push(TxOut {
            value: 0,
            script: btc::commitment_script(&root.0),
        });
        if let Some(wc) = &template.witness_commitment {
            all_outputs.push(TxOut {
                value: 0,
                script: wc.clone(),
            });
        }
        let (coinb1, coinb2) = btc::coinbase_parts(template.height, &all_outputs);
        (coinb1, coinb2, btc::merkle_branch(&template.txids))
    }

    /// Build a new job set from a template fetched off-lock (ADR-0010 / B13).
    /// Returns `None` when the sidecar missed this refresh and the previous job
    /// keeps being served, or when live HashBridge node work arrived while the
    /// off-lock `template()` RPC was in flight (Q3).
    pub fn refresh_with_template(
        &mut self,
        template: Template,
    ) -> anyhow::Result<Option<JobNotify>> {
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        // Q3: Re-check under lock after off-lock `template()` returned so a slow
        // template fetch cannot overwrite live node work or declare a false fallback.
        if self.node_live && self.node_has_work {
            return Ok(None);
        }
        // Work on a branch the federation has left is worth nothing: miners drop it at once.
        let forked = self.node_refused() && self.current_job().is_some_and(|j| j.node.is_some());
        let clean = forked || self.last_tip != Some(template.prev_hash);
        let template_id = self.state.next_template_id;
        self.state.next_template_id += 1;
        let header = self.take_snapshot(Path::Federation, template_id)?;
        let root = Key32(header.hub_ledger_root());

        let mut spec = None;
        if let Some(sc) = self.sidecar.clone() {
            let req = Msg::TemplateUpdate {
                template_id,
                height: template.height,
                prev_hash: Key32(template.prev_hash),
                coinbase_value: template.coinbase_value,
                mintime: template.mintime,
                snapshot_seq: header.snapshot_seq,
                hub_ledger_root: root,
                donation_bps: header.donation_bps_committed,
            };
            match sc.request(req) {
                Ok(Msg::CoinbaseSpec {
                    outputs,
                    commitment,
                    federation_target,
                    ..
                }) => {
                    if self.standalone_fallback {
                        tracing::info!("sidecar back; leaving standalone fallback");
                    }
                    self.missed_refreshes = 0;
                    self.standalone_fallback = false;
                    spec = Some((outputs, commitment, federation_target, true));
                }
                other => {
                    self.metrics.sidecar_failures += 1;
                    self.missed_refreshes += 1;
                    let why = match other {
                        Ok(m) => format!("unexpected reply {m:?}"),
                        Err(e) => e.to_string(),
                    };
                    if self.missed_refreshes <= self.cfg.sidecar.fallback_after_missed_refreshes
                        && self.current_job().is_some()
                    {
                        self.alert(format!(
                            "sidecar missed refresh {}: {why}; keeping last job",
                            self.missed_refreshes
                        ));
                        return Ok(None);
                    }
                    if !self.standalone_fallback {
                        self.alert(format!(
                            "sidecar down ({why}); falling back to standalone coinbase"
                        ));
                    }
                    self.standalone_fallback = true;
                }
            }
        }
        let (outputs, commitment, fed_bits, federated) = spec.unwrap_or_else(|| {
            (
                vec![TxOut {
                    value: template.coinbase_value,
                    script: self.payout_script.clone(),
                }],
                root,
                template.bits,
                false,
            )
        });

        // A hub on a federation that mines standalone says which snapshots it paid then.
        if self.sidecar.is_some() || self.node_configured() {
            if federated {
                self.fallback_over();
            } else {
                self.fallback_snapshot(header.snapshot_seq);
            }
            self.check_stopped()?;
        }
        let (coinb1, coinb2, branch) = Self::own_coinbase(&template, outputs, &commitment);
        let job_id = self.next_job_id;
        self.next_job_id += 1;
        let job = Job {
            job_id,
            path: Path::Federation,
            account: None,
            template_id,
            snapshot_seq: header.snapshot_seq,
            template,
            coinb1,
            coinb2,
            branch,
            fed_bits,
            federated,
            clean,
            node: None,
            sv2: None,
            sv1: None,
        };
        if self.last_tip != Some(job.template.prev_hash) {
            self.tip_wake.notify_one();
        }
        self.last_tip = Some(job.template.prev_hash);
        let notify = Self::notify_for(&job);
        self.insert_job(job);
        self.last_refresh_ms = self.now();
        self.force_refresh = false;
        self.persist();
        Ok(Some(notify))
    }

    /// Build a new job set synchronously (wrapper for direct unit tests).
    pub fn refresh(&mut self) -> anyhow::Result<Option<JobNotify>> {
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        let template = self.chain.template()?;
        self.refresh_with_template(template)
    }

    /// Build a new solo upstream job set from a template fetched off-lock (ADR-0010 / B13).
    /// Returns `None` if an upstream pool session recovered while `template()` was in flight
    /// (`cfg.upstream.is_some() && sv2.outage.is_none()`, Q3).
    pub fn refresh_upstream_with_template(
        &mut self,
        template: Template,
    ) -> anyhow::Result<Option<JobNotify>> {
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        // Q3: Re-check under lock after off-lock `template()` returned so a slow
        // template fetch cannot overwrite a live upstream pool session with a solo job.
        if self.cfg.upstream.is_some() && self.sv2.outage.is_none() {
            return Ok(None);
        }
        let clean = self.upstream_tip != Some(template.prev_hash);
        let template_id = self.state.next_template_id;
        self.state.next_template_id += 1;
        let header = self.take_snapshot(Path::Upstream, template_id)?;
        let root = Key32(header.hub_ledger_root());
        let outputs = vec![TxOut {
            value: template.coinbase_value,
            script: self.payout_script.clone(),
        }];
        let (coinb1, coinb2, branch) = Self::own_coinbase(&template, outputs, &root);
        let job_id = self.next_job_id;
        self.next_job_id += 1;
        let job = Job {
            job_id,
            path: Path::Upstream,
            account: None,
            template_id,
            snapshot_seq: header.snapshot_seq,
            fed_bits: template.bits,
            template,
            coinb1,
            coinb2,
            branch,
            federated: false,
            clean,
            node: None,
            sv2: None,
            sv1: None,
        };
        self.upstream_tip = Some(job.template.prev_hash);
        let notify = Self::notify_for(&job);
        self.insert_job(job);
        self.upstream_refresh_ms = self.now();
        self.persist();
        Ok(Some(notify))
    }

    /// Build a new solo upstream job set synchronously (wrapper for direct unit tests).
    pub fn refresh_upstream(&mut self) -> anyhow::Result<JobNotify> {
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        let template = self.chain.template()?;
        self.refresh_upstream_with_template(template)?
            .ok_or_else(|| anyhow::anyhow!("upstream pool session is live; solo refresh skipped"))
    }

    /// Check (off-chain-I/O) whether a solo upstream refresh is due for `tip` (ADR-0010 / B13).
    pub fn upstream_refresh_needed(&mut self, tip: Option<Hash32>) -> bool {
        if !self.upstream_enabled() {
            return false;
        }
        if self.cfg.upstream.is_some() {
            if self.upstream_outage_tick() {
                return true;
            }
            if self.sv2.outage.is_none() {
                return false;
            }
        }
        let Some(tip) = tip else {
            return false;
        };
        let due = self.now().saturating_sub(self.upstream_refresh_ms)
            >= self.cfg.bitcoind.template_refresh_secs * 1000;
        self.current_job_on(Path::Upstream).is_none() || Some(tip) != self.upstream_tip || due
    }

    /// Check (off-chain-I/O) whether a federation/standalone refresh is due for `tip` (ADR-0010 / B13).
    pub fn federation_refresh_needed(&self, tip: Hash32) -> bool {
        if self.node_live && self.node_has_work {
            return false;
        }
        let due = self.now().saturating_sub(self.last_refresh_ms)
            >= self.cfg.bitcoind.template_refresh_secs * 1000;
        self.current_job().is_none() || Some(tip) != self.last_tip || due || self.force_refresh
    }

    /// Refresh the solo upstream jobs if the tip moved or the refresh
    /// interval passed. `None` when nothing is due or the hub has no upstream
    /// path. With an SV2 pool (`[upstream]`) the path's jobs are the pool's
    /// custom jobs ([`crate::sv2_upstream`]), and solo jobs only fill an
    /// outage; the outage's move to federation routing sends one more, so
    /// split sessions follow it at once.
    pub fn maybe_refresh_upstream(&mut self) -> anyhow::Result<Option<JobNotify>> {
        if !self.upstream_enabled() {
            return Ok(None);
        }
        if self.cfg.upstream.is_some() {
            if self.upstream_outage_tick() {
                return self.refresh_upstream().map(Some);
            }
            if self.sv2.outage.is_none() {
                return Ok(None);
            }
        }
        let (_, tip) = self.read_tip()?;
        let due = self.now().saturating_sub(self.upstream_refresh_ms)
            >= self.cfg.bitcoind.template_refresh_secs * 1000;
        if self.current_job_on(Path::Upstream).is_none() || Some(tip) != self.upstream_tip || due {
            return self.refresh_upstream().map(Some);
        }
        Ok(None)
    }

    /// Write the lazily-flushed rows (worker counters, miner last-seen) and counters.
    /// Shares, receipts, snapshots, payouts and bindings are written as they happen.
    pub fn persist(&mut self) {
        let meta = self.meta();
        let r = self.store.flush(&self.state, meta);
        self.check_store("flush", r);
    }

    /// Refresh if the tip moved, a peer found a block, or the refresh interval passed.
    pub fn maybe_refresh(&mut self) -> anyhow::Result<Option<JobNotify>> {
        if self.node_live && self.node_has_work {
            return Ok(None);
        }
        let (_, tip) = self.read_tip()?;
        let due = self.now().saturating_sub(self.last_refresh_ms)
            >= self.cfg.bitcoind.template_refresh_secs * 1000;
        if self.current_job().is_none() || Some(tip) != self.last_tip || due || self.force_refresh {
            return self.refresh();
        }
        Ok(None)
    }

    /// Whether the hub serves its HashBridge node's work (ADR-006).
    pub fn node_configured(&self) -> bool {
        self.cfg.sidecar.node_url.is_some()
    }

    pub fn node_set_target(&mut self, target: U256) {
        self.node_target = Some(target);
    }

    /// When a fresh root is due (first job, a new block, or the refresh interval),
    /// freeze a snapshot and return its sequence and root for the node link to
    /// send (`SetRoot`). The node's next work then carries it, and
    /// [`Self::node_job`] binds that job to the snapshot, so its root is in
    /// the coinbase before the job is issued. While the node refuses the last one, that one is
    /// named again rather than another frozen ([`Self::node_root_refused`]).
    pub fn node_root_due(&mut self) -> anyhow::Result<Option<(u32, Key32)>> {
        if !self.node_live {
            return Ok(None);
        }
        let now = self.now();
        let due = self.node_root_ms == 0
            || self.node_root_tip != self.last_tip
            || now.saturating_sub(self.node_root_ms)
                >= self.cfg.bitcoind.template_refresh_secs * 1000;
        if !due {
            return Ok(None);
        }
        if let Some((seq, root)) = self.node_root_again(now) {
            if self.store.has_snapshot(Path::Federation, seq)? {
                self.node_root_ms = now;
                self.node_root_tip = self.last_tip;
                return Ok(Some((seq, root)));
            }
        }
        let template_id = self.state.next_template_id;
        self.state.next_template_id += 1;
        let header = self.take_snapshot(Path::Federation, template_id)?;
        let root = Key32(header.hub_ledger_root());
        self.node_root_renewed(now, header.snapshot_seq, root);
        if self.cfg.cheats.fake_fallback {
            self.fallback_snapshot(header.snapshot_seq);
        }
        self.node_roots
            .push_back((root, template_id, header.snapshot_seq));
        while self.node_roots.len() > 32 {
            self.node_roots.pop_front();
        }
        self.node_root_ms = now;
        self.node_root_tip = self.last_tip;
        self.persist();
        Ok(Some((header.snapshot_seq, root)))
    }

    /// [`Self::node_root_due`] with the payee list that goes with the root (TDR 05 §4). A list
    /// that cannot be made is an error, and no root goes out: a root with another list than its
    /// snapshot's, an empty one above all, would have the node pay the hub what the list pays
    /// its miners. The node stays on the last root it took meanwhile.
    pub fn node_root_to_send(&mut self) -> anyhow::Result<Option<(u32, Key32, Vec<payee::Payee>)>> {
        let Some((seq, root)) = self.node_root_due()? else {
            return Ok(None);
        };
        match self.payee_list(seq) {
            Ok(list) => Ok(Some((seq, root, list))),
            Err(e) => {
                self.alert_once(format!(
                    "no payee list for the root of snapshot {seq}, which the node is not sent: {e:#}"
                ));
                Err(e)
            }
        }
    }

    /// The federation snapshots of the roots the node may still send work on, or is to be named
    /// again: retention keeps them whatever their age.
    fn node_root_snapshots(&self) -> Vec<u32> {
        let sent = self.node_roots.iter().map(|r| r.2);
        sent.chain(self.node_root_refused_seq()).collect()
    }

    /// Turn the node's work into a job for the hub's miners. The job pays the
    /// snapshot whose root the node put in its coinbase. Work whose coinbase
    /// carries no root the hub sent is refused: a share on it would pay a
    /// snapshot it never committed, which audit rule 3 rightly fails.
    ///
    /// `None` while the node cannot follow the federation's share chain (B6), or keeps other
    /// rules than the federation's.
    pub fn node_job(
        &mut self,
        n: &NodeNotify,
        extranonce1: &[u8],
    ) -> anyhow::Result<Option<JobNotify>> {
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        let target = self
            .node_target
            .ok_or_else(|| anyhow::anyhow!("the node sent work before a difficulty"))?;
        let hexu32 = |s: &str, what: &str| {
            u32::from_str_radix(s, 16).map_err(|_| anyhow::anyhow!("the node's {what} is not hex"))
        };
        let coinb1_up = hex::decode(&n.coinb1)?;
        let mut coinb1 = coinb1_up.clone();
        coinb1.extend_from_slice(extranonce1);
        let curtime = hexu32(&n.ntime, "ntime")?;
        let template = Template {
            height: btc::coinbase_height(&coinb1_up).unwrap_or(0),
            prev_hash: btc::prevhash_from_stratum(&n.prevhash)?,
            version: hexu32(&n.version, "version")?,
            bits: hexu32(&n.nbits, "nbits")?,
            curtime,
            // The node sends its template's time, not its `mintime`; that is at
            // least `mintime`, so a block with no earlier time is one Bitcoin
            // takes. The share chain does not read a share's ntime: the time it
            // checks is the one the node commits when it builds the work.
            mintime: curtime,
            coinbase_value: 0,
            txids: vec![],
            wtxids: vec![],
            txs: vec![],
            witness_commitment: None,
        };
        let branch = n
            .branch
            .iter()
            .map(|h| {
                let mut b = [0u8; 32];
                hex::decode_to_slice(h, &mut b).map(|_| b)
            })
            .collect::<Result<Vec<Hash32>, _>>()?;
        let coinb2 = hex::decode(&n.coinb2)?;
        let sent = root_in(&coinb2).and_then(|r| {
            self.node_roots
                .iter()
                .find(|(root, _, _)| *root == r)
                .map(|(_, t, s)| (*t, *s))
        });
        let Some((template_id, snapshot_seq)) = sent else {
            self.node_snapshot_seen(n.snapshot_seq);
            anyhow::bail!("the node's coinbase commits no root the hub sent");
        };
        anyhow::ensure!(
            snapshot_seq == n.snapshot_seq,
            "the node's work names snapshot {} but its coinbase commits snapshot {snapshot_seq}",
            n.snapshot_seq
        );
        // A share on it would pay a snapshot nobody can be shown, or paid by.
        anyhow::ensure!(
            self.store.has_snapshot(Path::Federation, snapshot_seq)?,
            "the node's work commits snapshot {snapshot_seq}, which the hub no longer has"
        );
        if !self.node_work_taken(template_id, snapshot_seq) {
            return Ok(None);
        }
        let clean = n.clean || self.last_tip != Some(template.prev_hash);
        let job_id = self.next_job_id;
        self.next_job_id += 1;
        let job = Job {
            job_id,
            path: Path::Federation,
            account: None,
            template_id,
            snapshot_seq,
            template,
            coinb1,
            coinb2,
            branch,
            fed_bits: to_compact(target),
            federated: true,
            clean,
            node: Some(NodeJob {
                job_id: n.job_id.clone(),
                extranonce1: extranonce1.to_vec(),
            }),
            sv2: None,
            sv1: None,
        };
        // The end of the fallback is on disk before a job is issued that is none.
        self.fallback_over();
        self.check_stopped()?;
        self.node_fork_over();
        self.node_root_taken(snapshot_seq);
        self.standalone_fallback = false;
        self.node_has_work = true;
        self.metrics.node_jobs += 1;
        if self.last_tip != Some(job.template.prev_hash) {
            self.tip_wake.notify_one();
        }
        self.last_tip = Some(job.template.prev_hash);
        let notify = JobNotify {
            max_difficulty: self.node_target.map(difficulty_from_target),
            ..Self::notify_for(&job)
        };
        self.insert_job(job);
        self.last_refresh_ms = self.now();
        self.persist();
        Ok(Some(notify))
    }

    /// `[network] params_file` as this hub read it: `federation_id` is its hash.
    pub fn network_body(&self) -> Result<Value, ApiError> {
        self.network_params
            .as_ref()
            .map(|p| json!({"params": p, "federation_id": p.federation_id()}))
            .ok_or_else(|| ApiError::NotFound("this hub names no parameter file".into()))
    }

    /// What a node's Welcome says it is on. A hub must not mine on another network's
    /// chain, whatever work the node offers: its hub-shares would pay it nothing here. Nor on a
    /// node of other rules, which would refuse its roots or pay by another list; one that names
    /// none (`rules`) is taken, and `/health` may still say.
    pub fn check_node_chain(
        &mut self,
        network: &str,
        genesis: &str,
        rules: &BuiltRules,
    ) -> anyhow::Result<()> {
        if !node_network_is(&self.cfg.network.chain, network) {
            anyhow::bail!(
                "the node is on {network}, this hub on {}",
                self.cfg.network.chain
            );
        }
        if let Some(p) = self.network_params.as_ref() {
            if p.genesis_share_hash != genesis {
                anyhow::bail!(
                    "the node's share chain starts at {genesis}, the parameter file says {}: \
                     was it built with the file's genesis_time and floor_bits?",
                    p.genesis_share_hash
                );
            }
        }
        self.node_genesis = Some(genesis.to_string());
        self.node_rules_offered(rules)
    }

    /// A HashBridge node accepted the link (ADR-006 step 3). It sends no work
    /// before it has a root, so the link is live now and the next driver tick
    /// freezes a snapshot and sends its root. The hub stays standalone until the
    /// work comes, which for a node joining a federation can be a long while.
    pub fn node_link_up(&mut self) {
        self.node_live = true;
        self.node_has_work = false;
        self.standalone_fallback = true;
        self.node_fork_relinked();
        self.node_root_relinked();
        tracing::info!("node link up: sending the first ledger root");
    }

    /// The node link dropped: serve standalone jobs until it is back. What it did not answer
    /// for is sent again on the next link: the node keeps the jobs of the last one.
    pub fn node_down(&mut self, why: &str) {
        if self.node_live {
            self.alert(format!("node lost ({why}); falling back to standalone"));
        }
        self.node_live = false;
        self.node_has_work = false;
        self.standalone_fallback = true;
        self.force_refresh = true;
        // A new link sends a root before the node sends work.
        self.node_root_ms = 0;
        let queued: HashSet<Key32> = self.node_outbox.iter().map(|s| s.share_hash).collect();
        let mut lowest = None;
        for (hash, p) in &self.node_pending {
            if !queued.contains(hash) {
                self.node_outbox.push(p.submit.clone());
                lowest = lowest.into_iter().chain([p.row.height]).min();
            }
        }
        // The node may have taken any it was sent.
        if let Some(height) = lowest {
            self.hub_share_possible(height);
        }
        self.expire_node_submits();
    }

    /// Queue again what a stopped hub had not heard of from its node.
    fn load_node_submits(&mut self) -> anyhow::Result<()> {
        for (row, submit, sends) in self.store.queued_node_submits()? {
            self.node_outbox.push(submit.clone());
            let p = NodePending {
                row,
                submit,
                sends,
                handed: 0,
                reloaded: true,
            };
            self.node_pending.insert(p.submit.share_hash, p);
        }
        self.expire_node_submits();
        Ok(())
    }

    /// Queue a hub-share for the node, a block at once. In memory first: a block goes out
    /// whether or not the database takes it.
    fn queue_node_submit(
        &mut self,
        node: &NodeJob,
        row: HubShareRow,
        p: &SubmitParams,
    ) -> NodeSubmit {
        let mut extranonce2 = p.extranonce1.clone();
        extranonce2.extend_from_slice(&p.extranonce2);
        let submit = NodeSubmit {
            share_hash: row.share_hash,
            job_id: node.job_id.clone(),
            extranonce2,
            ntime: p.ntime,
            nonce: p.nonce,
            version: p.version,
            is_block: row.block,
            created_ms: row.sent_ms,
        };
        if !self.node_pending.contains_key(&row.share_hash) {
            self.node_outbox.push(submit.clone());
            let pending = NodePending {
                row,
                submit: submit.clone(),
                sends: 0,
                handed: 0,
                reloaded: false,
            };
            self.node_pending.insert(submit.share_hash, pending);
        }
        if submit.is_block {
            self.node_wake.notify_one();
        }
        submit
    }

    /// Give up the hub-shares that no node was there to answer for in time, so many at a time.
    /// One sent on a live link is the node's to answer. One sent before, or that may have been,
    /// is not sent again, and is left to the share chain to decide: the node may have taken it.
    /// One never sent is kept much longer, for the next link to take.
    fn expire_node_submits(&mut self) {
        let now = self.now();
        let mut gone = Vec::new();
        self.node_outbox.retain(|s| {
            let unsent = self
                .node_pending
                .get(&s.share_hash)
                .is_some_and(|p| p.sends == 0);
            let old = now.saturating_sub(s.created_ms) >= node_submit_ttl_ms(unsent);
            let give_up = old && gone.len() < NODE_EXPIRE_PER_PASS;
            if give_up {
                gone.push(s.clone());
            }
            !give_up
        });
        let mut rows = Vec::with_capacity(gone.len());
        for s in gone {
            let Some(p) = self.node_pending.remove(&s.share_hash) else {
                continue;
            };
            let mut row = p.row;
            let mins = node_submit_ttl_ms(p.sends == 0) / 60_000;
            row.accepted = (p.handed == 0 && !p.reloaded).then_some(false);
            row.reason = Some(format!("node lost: no answer in {mins} minutes"));
            if s.is_block {
                self.alert(format!(
                    "block-level hub-share {} given up: the node answered nothing for it in {mins} minutes",
                    btc::display_hex(&s.share_hash.0)
                ));
            }
            rows.push(row);
        }
        self.settle_node_submits(&rows);
    }

    /// A standalone job on a hub that belongs to a federation pays snapshot `seq`: work
    /// credited on it has no share chain to show hub-shares on, so the hub says so
    /// (`/federation/fallbacks`) and rule 7 leaves it out.
    fn fallback_snapshot(&mut self, seq: u32) {
        let id = match self.fallback {
            Some(id) => id,
            None => {
                let now = self.now();
                let id = match self.store.open_fallback(now, self.fallback_reason()) {
                    Ok(id) => id,
                    Err(e) => {
                        self.storage_failed("fallback", e);
                        return;
                    }
                };
                self.fallback = Some(id);
                id
            }
        };
        let r = self.store.add_fallback_snapshot(id, seq);
        self.check_store("fallback", r);
    }

    /// Work from the federation again: the open fallback ends.
    fn fallback_over(&mut self) {
        if let Some(id) = self.fallback.take() {
            let now = self.now();
            let r = self.store.close_fallback(Some(id), now);
            self.check_store("fallback", r);
        }
    }

    /// `/federation/fallbacks`: every stretch the hub mined standalone while it belongs to
    /// a federation, with the snapshots its standalone jobs paid, as ranges.
    pub fn fallbacks_body(&self) -> Result<Value, ApiError> {
        let rows = self
            .store
            .fallbacks()
            .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
        let ranges = |seqs: &[u32]| {
            let mut out: Vec<[u32; 2]> = Vec::new();
            for &s in seqs {
                match out.last_mut() {
                    Some(r) if r[1] + 1 == s => r[1] = s,
                    _ => out.push([s, s]),
                }
            }
            out
        };
        Ok(json!({
            "fallbacks": rows.iter().map(|f| json!({
                "start_ms": f.start_ms,
                "end_ms": f.end_ms,
                "reason": f.reason,
                "snapshots": ranges(&f.snapshots),
            })).collect::<Vec<_>>(),
        }))
    }

    /// Up to `max` hub-shares queued for the node: blocks first, then the oldest. One sent before
    /// that is too old for the node to know its job is left to expire; one never sent goes
    /// whatever its age. Each is counted as sent once it was written out
    /// ([`Self::node_submits_written`]): a link lost before that leaves it to the next.
    pub fn take_node_submits(&mut self, max: usize) -> Vec<NodeSubmit> {
        self.take_node_submits_and(max, 0)
    }

    /// [`Self::take_node_submits`], and up to `blocks` more that are blocks.
    pub(crate) fn take_node_submits_and(&mut self, max: usize, blocks: usize) -> Vec<NodeSubmit> {
        self.expire_node_submits();
        if self.node_outbox.is_empty() || max + blocks == 0 {
            return Vec::new();
        }
        let now = self.now();
        self.node_outbox
            .sort_by_key(|s| (!s.is_block, s.created_ms));
        let mut out = Vec::new();
        self.node_outbox.retain(|s| {
            let max = max + if s.is_block { blocks } else { 0 };
            let unsent = self
                .node_pending
                .get(&s.share_hash)
                .is_some_and(|p| p.sends == 0);
            let fresh = now.saturating_sub(s.created_ms) < NODE_RESEND_MS;
            let send = out.len() < max && (unsent || fresh);
            if send {
                out.push(s.clone());
            }
            !send
        });
        for s in &out {
            if let Some(p) = self.node_pending.get_mut(&s.share_hash) {
                p.handed += 1;
            }
        }
        out
    }

    /// The link wrote these hub-shares out to the node, each once more. One the node has answered
    /// for already needs no count.
    pub(crate) fn node_submits_written(&mut self, mut written: Vec<Key32>) {
        written.retain(|hash| {
            let p = self.node_pending.get_mut(hash);
            p.map(|p| p.sends += 1).is_some()
        });
        if !written.is_empty() && self.storage_error.is_none() {
            let r = self.store.node_submits_sent(&written);
            self.check_store("hub-share", r);
        }
    }

    /// The node's answer to a forwarded hub-share. One it has and cannot decide yet
    /// (`pending:`), or had already when it was sent again, stays undecided: the share chain
    /// decides it ([`Self::settle_undecided`]). So does one whose job it does not know: a node
    /// that restarted says so of a share it took before, and lost the answer to. And one of a job
    /// it keeps no more shares of, which an older node says of a share it has, too.
    pub fn node_ack(&mut self, share_hash: &Key32, accepted: bool, reason: Option<String>) {
        let Some(p) = self.node_pending.remove(share_hash) else {
            return;
        };
        let sent_before = p.handed > 1 || p.reloaded;
        let mut row = p.row;
        let reason = reason.map(|r| r.chars().take(NODE_REASON_CHARS).collect::<String>());
        let undecided = !accepted
            && reason.as_deref().is_some_and(|r| {
                r.starts_with(node_ipc::PENDING)
                    || r == node_ipc::JOB_NOT_FOUND
                    || r == NODE_JOB_SHARES_FULL
                    || (r == node_ipc::DUPLICATE_SHARE && sent_before)
            });
        if undecided {
            tracing::info!(share = %share_hash.short(), ?reason, "hub-share left to the share chain to decide");
            row.accepted = None;
            row.reason = reason;
            self.settle_node_submits(&[row]);
            return;
        }
        row.accepted = Some(accepted);
        // Its snapshot was marked referenced when it was sent, and stays so for a share
        // the node refused too: one can still enter the chain later, as an uncle (lab,
        // 2026-10-31).
        if !accepted {
            self.metrics.hub_shares_rejected += 1;
            tracing::warn!(share = %share_hash.short(), ?reason, "node rejected hub-share");
        }
        row.reason = reason;
        self.settle_node_submits(&[row]);
    }

    /// Record what is known now of hub-shares for the node, none of which is sent again: the
    /// share chain decides those with no verdict.
    fn settle_node_submits(&mut self, rows: &[HubShareRow]) {
        if rows.is_empty() {
            return;
        }
        let r = self.store.settle_node_submits(rows);
        self.check_store("hub-share", r);
        for row in rows.iter().filter(|r| r.accepted != Some(false)) {
            self.hub_share_possible(row.height);
        }
    }

    /// A page of the hub-shares left to the share chain to decide, oldest first
    /// ([`Store::undecided_hub_shares`]).
    pub fn undecided_hub_shares(
        &self,
        after: Option<UndecidedAt>,
        limit: usize,
    ) -> anyhow::Result<(Vec<HubShareRow>, Option<UndecidedAt>)> {
        self.store.undecided_hub_shares(after, limit)
    }

    /// The share chain decided these hub-shares: it has one (`true`), or went on without it for
    /// longer than a window reaches. One transaction, so few at a time.
    pub fn settle_undecided(&mut self, decided: &[(Key32, bool)]) {
        let mut rows = Vec::with_capacity(decided.len());
        for (share, on_chain) in decided {
            let mut row = match self.store.hub_share(share) {
                Ok(Some(row)) if row.accepted.is_none() => row,
                Ok(_) => continue,
                Err(e) => {
                    tracing::warn!(share = %share.short(), "reading an undecided hub-share: {e:#}");
                    continue;
                }
            };
            row.accepted = Some(*on_chain);
            row.reason = (!on_chain).then(|| "never seen on the share chain".into());
            if !on_chain {
                self.metrics.hub_shares_rejected += 1;
            }
            rows.push(row);
        }
        self.settle_node_submits(&rows);
    }

    /// A hub-share or block references the snapshot: retention keeps it.
    fn mark_referenced(&mut self, path: Path, snapshot_seq: u32, by: &Key32) {
        if let Some(s) = self.state.path_mut(path).snapshots.get_mut(&snapshot_seq) {
            s.referenced_by = Some(*by);
        }
        let r = self.store.set_snapshot_referenced(path, snapshot_seq, by);
        self.check_store("snapshot reference", r);
    }

    fn record_hub_share(&mut self, row: HubShareRow) {
        let r = self.store.put_hub_share(&row);
        self.check_store("hub-share", r);
        if row.accepted == Some(true) {
            self.hub_share_possible(row.height);
        }
    }

    /// The share chain has, or may have, a hub-share at `height`.
    fn hub_share_possible(&mut self, height: u32) {
        let first = self.first_hub_share_height.get_or_insert(height);
        *first = height.min(*first);
    }

    /// The height of the first hub-share the node accepted, or may have: no federated block
    /// before it can owe this hub anything.
    pub fn first_hub_share_height(&self) -> Option<u32> {
        self.first_hub_share_height
    }

    /// Every hub-share this hub sent, oldest first. They live in the store; this reads
    /// them all, so it is for tests.
    pub fn hub_share_rows(&self) -> Vec<HubShareRow> {
        self.store.hub_share_rows().expect("reading hub-shares")
    }

    /// Resolve a stratum username: `npub.worker` or `hex.worker`, then
    /// `address.worker` (ADR-006 §6), then `alias.worker`. An address must be
    /// on the hub's chain and pay a standard script a payee list can carry. No
    /// alias parses as an address ([`Engine::apply_binding`] refuses them).
    pub fn resolve_username(&self, user: &str) -> Result<Username, String> {
        const MAX_WORKER_NAME_LEN: usize = 64;
        let (id, worker) = match user.split_once('.') {
            Some((a, b)) => (a, b.to_string()),
            None => (user, "default".to_string()),
        };
        if worker.len() > MAX_WORKER_NAME_LEN {
            return Err(format!(
                "worker name too long ({} bytes; max {MAX_WORKER_NAME_LEN})",
                worker.len()
            ));
        }
        let found = |miner, address_script| Username {
            miner,
            worker: worker.clone(),
            address_script,
        };
        if let Ok(pk) = parse_pubkey(id) {
            return Ok(found(pk, None));
        }
        if btc::address_to_script(id, None).is_ok() {
            let script = btc::address_to_script(id, Some(&self.cfg.network.chain))
                .map_err(|e| format!("{id}: {e}"))?;
            if !btc::is_standard_payout_script(&script) {
                return Err(format!(
                    "{id} pays a non-standard script: use a P2WPKH, P2WSH or P2TR address"
                ));
            }
            return Ok(found(address_miner_id(&script), Some(script)));
        }
        let alias_ok = self.cfg.stratum.iter().any(|s| s.alias_usernames);
        if alias_ok {
            if let Some(pk) = self.state.aliases.get(&id.to_lowercase()) {
                return Ok(found(*pk, None));
            }
        }
        Err(format!(
            "unknown user {id}: use address.worker, npub.worker or a registered alias"
        ))
    }

    /// Resolve the username and give an address its implicit binding at
    /// once, for callers with no Stratum session (tools, tests). Returns the
    /// miner id and worker. A Stratum session only resolves the name, and the
    /// binding comes with the address's first accepted share
    /// ([`Engine::submit_as`]), so a name that never mines leaves nothing.
    pub fn authorize(&mut self, user: &str) -> Result<(Key32, String), String> {
        let u = self.resolve_username(user)?;
        if let Some(script) = u.address_script {
            self.bind_address(u.miner, &script)?;
        }
        Ok((u.miner, u.worker))
    }

    /// The implicit binding of an address miner (ADR-006 §6): active at once,
    /// the hub's default donation, public, and persisted like an event binding
    /// but without an event. Its id is the script's hash, so it never changes.
    fn bind_address(&mut self, miner: Key32, script: &[u8]) -> Result<(), String> {
        let st = self.state.bindings.get(&miner);
        if st.and_then(|b| b.active.as_ref()).is_some() {
            return Ok(());
        }
        if self.storage_error.is_some() {
            return Err("hub storage unavailable".into());
        }
        let now = self.now();
        let b = Binding {
            event_id: miner.hex(),
            payout_script: script.to_vec(),
            donation_bps: None,
            alias: None,
            public: true,
            created_at: now / 1000,
            // Cached tip from the off-lock driver (never call bitcoind under Engine lock).
            effective_block: self.tip.map_or(0, |t| t.0),
            raw_event: None,
            payout_mode: Default::default(),
        };
        let row = self.state.miners.get(&miner).cloned().unwrap_or(MinerRow {
            alias: None,
            first_seen_ms: now,
            last_seen_ms: now,
        });
        let st = BindingState {
            active: Some(b.clone()),
            pending: None,
        };
        if let Err(e) = self
            .store
            .put_binding(&miner, &b, &st, &self.state.aliases, &row)
        {
            self.storage_failed("address binding", e);
            return Err("hub storage unavailable".into());
        }
        self.state.miners.insert(miner, row);
        self.state.bindings.insert(miner, st);
        Ok(())
    }

    fn worker_id(npub: &Key32, worker: &str, path: Path) -> WorkerId {
        WorkerId {
            npub: *npub,
            name: worker.to_string(),
            path,
        }
    }

    /// Count a rejected share by why, and against its worker on `path` (the
    /// path of the job it named, or of the port it came in on) if the worker
    /// has had a share accepted: a worker row is made by work, not by
    /// rejections. An invalid one, rare unless a miner or the hub is at
    /// fault, is logged at `info` once a minute and at `debug` otherwise.
    pub fn note_rejected(&mut self, npub: &Key32, worker: &str, path: Path, e: &SubmitError) {
        self.metrics.shares_rejected += 1;
        *self.metrics.share_rejections.entry(e.reason()).or_default() += 1;
        let detail = e.stratum().1;
        let now = self.now();
        if matches!(e, SubmitError::Invalid(_))
            && now.saturating_sub(self.invalid_logged_ms) >= 60_000
        {
            self.invalid_logged_ms = now;
            tracing::info!(miner = %npub.short(), worker, "share rejected: {detail}");
        } else {
            tracing::debug!(miner = %npub.short(), worker, "share rejected: {detail}");
        }
        let id = Self::worker_id(npub, worker, path);
        let Some(w) = self.state.workers.get_mut(&id) else {
            return;
        };
        if e.is_stale() {
            w.stale += 1;
        } else {
            w.rejected += 1;
        }
        self.store.note_worker(&id);
    }

    /// A duplicate share in the log, with what it repeats and what the miner
    /// was sent: `named` is the job id the share names, `difficulty` what it
    /// would have been credited at, and `sends` every id its session sent the
    /// engine job under, with its difficulty. A miner sending the same share
    /// again and one mining the same header space again look alike to the
    /// engine; the ids tell them apart.
    pub fn note_duplicate(
        &mut self,
        who: &Username,
        named: &str,
        difficulty: f64,
        p: &SubmitParams,
        of: &DuplicateOf,
        sends: &str,
    ) {
        if !self.share_detail_logged() {
            return;
        }
        let now = self.now();
        let by = match of.by {
            DuplicateBy::Submission => "the same submission on its job",
            DuplicateBy::LiveJob => "the same header on a live job",
            DuplicateBy::Store => "a share in the store",
        };
        tracing::info!(
            miner = %who.miner.short(),
            worker = %who.worker,
            named,
            difficulty,
            job = %format_args!("{:x}", p.job_id),
            of_job = ?of.job.map(|j| format!("{j:x}")),
            age_ms = now.saturating_sub(of.accepted_ms),
            en2 = %hex::encode(&p.extranonce2),
            ntime = %format_args!("{:08x}", p.ntime),
            nonce = %format_args!("{:08x}", p.nonce),
            version = %format_args!("{:08x}", p.version),
            sends,
            "duplicate share: {by}"
        );
    }

    /// A share naming a job id its session cannot credit, in the log: `named`,
    /// and `sent`, what the session knows of that id (how often it went out,
    /// how long ago, and whether the engine still has its job).
    pub fn note_unfound(&mut self, who: &Username, named: &str, sent: &str) {
        if self.share_detail_logged() {
            tracing::info!(miner = %who.miner.short(), worker = %who.worker, named, sent, "share on a job not found");
        }
    }

    /// Whether one more share detail goes in the log this minute: twenty do,
    /// and the rest are counted when the next minute starts.
    fn share_detail_logged(&mut self) -> bool {
        let now = self.now();
        let (minute, count) = &mut self.details_logged;
        if now.saturating_sub(*minute) >= 60_000 {
            if *count > SHARE_DETAILS_PER_MINUTE {
                let more = *count - SHARE_DETAILS_PER_MINUTE;
                tracing::info!(more, "refused shares in the minute before, not shown");
            }
            *minute = now;
            *count = 0;
        }
        *count += 1;
        *count <= SHARE_DETAILS_PER_MINUTE
    }

    pub(crate) fn share_batcher(&self) -> Option<crate::stratum::ShareBatcher> {
        self.share_batcher.clone()
    }

    pub(crate) fn set_share_batcher(&mut self, batcher: crate::stratum::ShareBatcher) {
        self.share_batcher = Some(batcher);
    }

    pub fn submit(
        &mut self,
        npub: Key32,
        worker: &str,
        p: &SubmitParams,
    ) -> Result<Accepted, SubmitError> {
        self.submit_by(npub, worker, None, p)
    }

    /// A share from a Stratum session's worker, as its username resolved
    /// ([`Engine::resolve_username`]). An address miner is bound to its
    /// address with its first accepted share.
    pub fn submit_as(&mut self, who: &Username, p: &SubmitParams) -> Result<Accepted, SubmitError> {
        self.submit_by(who.miner, &who.worker, who.address_script.as_deref(), p)
    }

    fn submit_by(
        &mut self,
        npub: Key32,
        worker: &str,
        address: Option<&[u8]>,
        p: &SubmitParams,
    ) -> Result<Accepted, SubmitError> {
        self.submit_batch(&[BatchSubmission {
            npub,
            worker,
            address,
            params: p,
        }])
        .pop()
        .expect("one submission yields one result")
    }

    /// Validate, forward (blocks -> bitcoind first, then sidecar / JDS / pool), account,
    /// and group-commit a batch of share submissions in a single SQLite
    /// `BEGIN IMMEDIATE ... COMMIT` transaction.
    ///
    /// Every ordering invariant is preserved per share in submission order, including
    /// intra-batch duplicate detection and first-share address-miner bindings. If the
    /// SQLite commit fails, `Engine::storage_failed` fail-stops the hub and every
    /// pending-accept submission in the batch receives an error so no unpersisted
    /// share or receipt is ever acknowledged.
    pub fn submit_batch(
        &mut self,
        items: &[BatchSubmission<'_>],
    ) -> Vec<Result<Accepted, SubmitError>> {
        if items.is_empty() {
            return Vec::new();
        }
        let mut results: Vec<Option<Result<Accepted, SubmitError>>> = vec![None; items.len()];
        let mut staged: Vec<StagedShare> = Vec::with_capacity(items.len());
        let mut batch_seen_keys: HashMap<(u64, String), u64> = HashMap::new();
        let mut batch_seen_hashes: HashMap<Key32, (u64, u64)> = HashMap::new();
        let mut batch_bound: HashSet<Key32> = HashSet::new();
        let mut batch_miners: HashSet<Key32> = HashSet::new();
        let mut touched_paths = [false; 2];
        let mut full_scores = [false; 2];
        let mut touched_miners: [BTreeSet<Key32>; 2] = [BTreeSet::new(), BTreeSet::new()];

        for (idx, item) in items.iter().enumerate() {
            match self.stage_one_share(
                idx,
                item,
                &mut batch_seen_keys,
                &mut batch_seen_hashes,
                &mut batch_bound,
                &mut batch_miners,
                &mut touched_paths,
                &mut full_scores,
                &mut touched_miners,
            ) {
                Ok(mut s) => {
                    // Publish the pin to later items in this same batch before
                    // another submission can roll the UTC day forward.
                    let sid = u32::from_be_bytes(s.extranonce[..4].try_into().unwrap());
                    s.route = self.commit_route(
                        sid,
                        s.npub,
                        s.path,
                        s.local_target,
                        s.accepted_ms,
                        s.account_id,
                    );
                    staged.push(s);
                }
                Err(e) => {
                    let path = self
                        .job(item.params.job_id)
                        .map_or(Path::Federation, |j| j.path);
                    self.note_rejected(&item.npub, item.worker, path, &e);
                    results[idx] = Some(Err(e));
                }
            }
        }

        let stale = std::mem::take(&mut self.stale_blocks);
        if staged.is_empty() {
            self.ingress.trim();
            self.commit_stale_blocks(stale);
            return results.into_iter().map(Option::unwrap).collect();
        }

        if self.storage_error.is_some() {
            self.forget_account_verdicts(&staged);
            self.enqueue_unsaved(stale);
            for s in staged {
                self.enqueue_unsaved(s.pending_block);
                let err = SubmitError::Invalid("hub storage unavailable".into());
                self.note_rejected(&s.npub, &s.worker, s.path, &err);
                results[s.idx] = Some(Err(err));
            }
            return results.into_iter().map(Option::unwrap).collect();
        }

        self.commit_staged(
            staged,
            stale,
            touched_paths,
            full_scores,
            touched_miners,
            &mut results,
        );
        results.into_iter().map(Option::unwrap).collect()
    }

    /// The batch of `staged` was not committed, so none of its shares on miners' own accounts has
    /// a receipt: what their pools say of them is recorded for nobody (P-H12). Their blocks are
    /// sent, and sent again, all the same.
    fn forget_account_verdicts(&mut self, staged: &[StagedShare]) {
        let mut shares: HashMap<Key32, HashSet<Key32>> = HashMap::new();
        for r in staged.iter().filter_map(|s| s.account_pool_share.as_ref()) {
            shares.entry(r.account_id).or_default().insert(r.share_hash);
        }
        for (account_id, shares) in shares {
            self.accounts.forget_verdicts(&account_id, &shares);
        }
    }

    fn commit_staged(
        &mut self,
        staged: Vec<StagedShare>,
        stale: Vec<PendingBlockSubmit>,
        touched_paths: [bool; 2],
        full_scores: [bool; 2],
        touched_miners: [BTreeSet<Key32>; 2],
        results: &mut [Option<Result<Accepted, SubmitError>>],
    ) {
        // Compute the post-batch worker stats for every touched worker so `workers`
        // updates ride along in the same SQLite transaction.
        let mut worker_snaps: BTreeMap<WorkerId, (u64, u64, u64, u64, f64)> = BTreeMap::new();
        for s in &staged {
            let entry = worker_snaps.entry(s.wid.clone()).or_insert_with(|| {
                self.state
                    .workers
                    .get(&s.wid)
                    .map_or((0, 0, 0, 0, 0.0), |w| {
                        (
                            w.last_share_ms,
                            w.accepted,
                            w.stale,
                            w.rejected,
                            w.best_share_diff,
                        )
                    })
            });
            entry.0 = s.accepted_ms;
            entry.1 += 1;
            if s.best_diff > entry.4 {
                entry.4 = s.best_diff;
            }
        }

        let touched_vecs: [Vec<Key32>; 2] = [
            touched_miners[0].iter().copied().collect(),
            touched_miners[1].iter().copied().collect(),
        ];
        // A block goes into the transaction that credits its share, and to `bitcoind` after it.
        let block_rows: Vec<Option<PendingBlockRow>> = staged
            .iter()
            .map(|s| s.pending_block.as_ref().map(PendingBlockSubmit::row))
            .collect();
        let stale_rows = self.stale_rows(&stale);
        let exposure = self.take_exposure_rows();
        let commit_res = {
            let batch_writes: Vec<BatchShareWrite<'_>> = staged
                .iter()
                .zip(&block_rows)
                .map(|(s, block)| BatchShareWrite {
                    route: s.route.as_ref(),
                    share: ShareWrite {
                        worker: &s.wid,
                        job_id: s.job_id,
                        template_id: s.template_id,
                        version: s.version,
                        ntime: s.ntime,
                        nonce: s.nonce,
                        extranonce: &s.extranonce,
                        share_hash: s.share_hash,
                        local_target: s.local_target,
                        weight: s.weight,
                        snapshot_seq: s.snapshot_seq,
                        meets_federation: s.meets_federation,
                        meets_bitcoin: s.meets_bitcoin,
                        accepted_ms: s.accepted_ms,
                    },
                    rescale: s.rescale.as_ref(),
                    receipt: s.receipt.as_ref(),
                    account_receipt: s.account_receipt.as_ref(),
                    account_pool_share: s.account_pool_share.as_ref(),
                    address_binding: s.address_binding.as_ref().map(|(b, st, m)| (b, st, m)),
                    new_miner: s.new_miner.as_ref(),
                    pending_block: block.as_ref(),
                })
                .collect();
            let mut path_commits: Vec<BatchPathCommit<'_>> = Vec::with_capacity(2);
            for path in [Path::Federation, Path::Upstream] {
                let slot = path.byte() as usize;
                if touched_paths[slot] {
                    let pl = self.state.path(path);
                    path_commits.push(BatchPathCommit {
                        path,
                        ledger: &pl.ledger,
                        next_snapshot_seq: pl.next_snapshot_seq,
                        full_scores: full_scores[slot],
                        touched_miners: &touched_vecs[slot],
                    });
                }
            }
            let worker_writes: Vec<WorkerSnapshot<'_>> = worker_snaps
                .iter()
                .map(
                    |(wid, &(last_share_ms, accepted, stale, rejected, best_share_diff))| {
                        WorkerSnapshot {
                            worker: wid,
                            last_share_ms,
                            accepted,
                            stale,
                            rejected,
                            best_share_diff,
                        }
                    },
                )
                .collect();
            self.store.record_shares_exposed(
                &batch_writes,
                &path_commits,
                &worker_writes,
                crate::store::BatchExposure {
                    open_work: &exposure.open_work,
                    luck: &exposure.luck,
                    forwarding: &exposure.forwarding,
                },
                &stale_rows,
            )
        };

        self.ingress.trim();
        if let Err(e) = commit_res {
            self.storage_failed("share", e);
            // No share is credited, and no valid block is lost for it.
            self.forget_account_verdicts(&staged);
            self.enqueue_unsaved(stale);
            for s in staged {
                self.enqueue_unsaved(s.pending_block);
                let err = SubmitError::Invalid("hub storage unavailable".into());
                self.note_rejected(&s.npub, &s.worker, s.path, &err);
                results[s.idx] = Some(Err(err));
            }
            return;
        }

        // SQLite transaction committed durably: apply in-memory side effects and release acks.
        self.metrics.share_commit_batches += 1;
        for b in stale {
            self.enqueue_saved(b);
        }
        for s in staged {
            if let Some(b) = s.pending_block {
                self.enqueue_saved(b);
            }
            if let Some((_, st, miner)) = s.address_binding {
                self.state.miners.insert(s.npub, miner);
                self.state.bindings.insert(s.npub, st);
            }
            if let Some(ev) = s.rescale {
                self.state.path_mut(s.path).rescales.push(ev);
            }
            if s.receipt.is_some() {
                self.metrics.receipts_issued += 1;
                self.metrics.path_receipts[s.path.byte() as usize] += 1;
            }
            if s.account_receipt.is_some() {
                self.metrics.account_receipts += 1;
                if let Some(aid) = s.account_id {
                    self.record_account_work(&aid, s.accepted_ms, share_weight(s.local_target));
                }
            }
            self.metrics.shares_accepted += 1;
            let seen = self.seen.entry(s.job_id).or_default();
            seen.keys.insert(s.dedupe, s.accepted_ms);
            seen.hashes.insert(s.share_hash, s.accepted_ms);
            let m = self.state.miners.entry(s.npub).or_insert(MinerRow {
                alias: None,
                first_seen_ms: s.accepted_ms,
                last_seen_ms: s.accepted_ms,
            });
            m.last_seen_ms = s.accepted_ms;
            let route_acct = s.account_id.or_else(|| {
                self.routes
                    .get(&(s.npub, s.worker.clone()))
                    .and_then(|r| r.account)
            });
            let left_out = match route_acct {
                Some(aid) => self.account_outage_left_out(&aid, s.accepted_ms),
                None => self.outage_left_out(s.accepted_ms),
            };
            let w = self.state.workers.entry(s.wid).or_default();
            w.accepted += 1;
            w.last_share_ms = s.accepted_ms;
            if s.best_diff > w.best_share_diff {
                w.best_share_diff = s.best_diff;
            }
            let raw_weight = share_weight(s.local_target);
            w.recent.push_back((s.accepted_ms, raw_weight));
            // A clock stepped back leaves entries newer than now: kept, not a panic.
            while w
                .recent
                .front()
                .is_some_and(|(t, _)| s.accepted_ms.saturating_sub(*t) > 86_400_000)
            {
                w.recent.pop_front();
            }
            let work = raw_weight as u128;
            if !left_out {
                w.today.add(s.accepted_ms, work);
            }
            self.metrics.path_today[s.path.byte() as usize].add(s.accepted_ms, work);
            results[s.idx] = Some(Ok(s.accepted));
        }
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn account(
        &mut self,
        npub: Key32,
        worker: &str,
        job: &Job,
        p: &SubmitParams,
        share_hash: Key32,
        compact: u32,
        meets_federation: bool,
        meets_bitcoin: bool,
        dedupe: String,
    ) -> Result<(), SubmitError> {
        let now = self.now();
        self.share_counter += 1;
        let path = job.path;
        let slot = path.byte() as usize;
        let weight = share_weight(compact);
        let pl = self.state.path_mut(path);
        let outcome = pl.ledger.credit(npub, weight);
        let next_snapshot_seq = pl.next_snapshot_seq;
        let rescale = outcome.rescale.map(|r| {
            let mut ev = Rescale {
                hub_npub: self.hub,
                path,
                scale_gen_old: r.scale_gen_old,
                scale_gen_new: r.scale_gen_new,
                factor_fp: r.factor_fp,
                at_snapshot_seq: next_snapshot_seq,
                sig: [0; 64],
            };
            ev.sign(&self.key);
            ev
        });
        let mut receipt = Receipt {
            hub_npub: self.hub,
            path,
            miner_npub: npub,
            share_hash,
            local_target: compact,
            snapshot_seq: next_snapshot_seq.saturating_sub(1),
            scale_gen: outcome.scale_gen,
            d_fp_after: outcome.d_fp_after,
            stored_score_after: outcome.stored_after,
            total_stored_after: outcome.total_after,
            unix_ms: now,
            sig: [0; 64],
        };
        receipt.sign(&self.key);
        let seq = self.state.next_receipt_seq;
        self.state.next_receipt_seq += 1;
        let new_miner = (!self.state.miners.contains_key(&npub)).then_some(MinerRow {
            alias: None,
            first_seen_ms: now,
            last_seen_ms: now,
        });
        let wid = Self::worker_id(&npub, worker, path);
        let mut extranonce = p.extranonce1.clone();
        extranonce.extend_from_slice(&p.extranonce2);
        let mut touched_paths = [false; 2];
        touched_paths[slot] = true;
        let mut full_scores = [false; 2];
        full_scores[slot] = rescale.is_some();
        let mut touched_miners: [BTreeSet<Key32>; 2] = [BTreeSet::new(), BTreeSet::new()];
        touched_miners[slot].insert(npub);
        let s = StagedShare {
            route: None,
            idx: 0,
            npub,
            worker: worker.to_string(),
            wid,
            path,
            job_id: job.job_id,
            template_id: job.template_id,
            version: p.version,
            ntime: p.ntime,
            nonce: p.nonce,
            extranonce,
            share_hash,
            local_target: compact,
            weight,
            snapshot_seq: next_snapshot_seq.saturating_sub(1),
            meets_federation,
            meets_bitcoin,
            accepted_ms: now,
            rescale,
            receipt: Some(StoredReceipt { seq, receipt }),
            account_receipt: None,
            account_pool_share: None,
            account_id: None,
            address_binding: None,
            new_miner,
            dedupe,
            best_diff: 0.0,
            accepted: Accepted {
                share_hash,
                credited_compact: compact,
                meets_federation,
                meets_bitcoin,
                block_result: None,
            },
            pending_block: None,
        };
        let mut results = vec![None];
        self.commit_staged(
            vec![s],
            Vec::new(),
            touched_paths,
            full_scores,
            touched_miners,
            &mut results,
        );
        results.pop().unwrap().unwrap().map(|_| ())
    }

    /// Queue share `p` for the SV1 pool whose job `s` is.
    fn forward_sv1_share(
        &mut self,
        job: &Job,
        s: &Sv1Job,
        share_hash: Key32,
        p: &SubmitParams,
        block: bool,
    ) {
        let (_, bits, channel_id) = s.target_for(&p.extranonce1);
        let share = s.share(p);
        self.queue_sv1_share(job, s, share_hash, share, block, bits, channel_id);
    }

    /// The ntime range a share on `job` may carry: that of whoever takes it.
    /// From the job's `mintime`: Bitcoin's on the hub's own template, the
    /// node's template time on node work, the job set's `min_ntime` on an
    /// upstream custom job. To two hours past now, Bitcoin's limit for a
    /// block; on a custom job also two hours past its `min_ntime`, the pool's
    /// limit for a share (TDR 06a §4.3).
    fn ntime_range(&self, job: &Job) -> (u32, u32) {
        let now_s = (self.now() / 1000) as u32;
        let mut hi = now_s.saturating_add(7200);
        if let Some(s) = &job.sv2 {
            hi = hi.min(s.min_ntime.saturating_add(7200));
        }
        if let Some(s) = &job.sv1 {
            hi = hi.min(s.job_ntime.saturating_add(7200));
        }
        (job.template.mintime, hi)
    }

    /// An upstream custom job the pool no longer accepts: either its SV2
    /// session is no longer live (e.g. after make-before-break failback or
    /// link drop), or SRI stales a channel's earlier jobs when a job set
    /// moves its `min_ntime` ([`sv2_upstream::min_ntime`]), so a newer custom
    /// job of the same session on the same tip with another `min_ntime`
    /// stales this one.
    fn sv2_superseded(&self, job: &Job) -> bool {
        let Some(s) = &job.sv2 else {
            return false;
        };
        if s.session != self.sv2.session || self.sv2.channel.is_none() {
            return true;
        }
        use std::ops::Bound::{Excluded, Unbounded};
        self.jobs
            .range((Excluded(job.job_id), Unbounded))
            .filter(|(_, j)| j.template.prev_hash == job.template.prev_hash)
            .filter_map(|(_, j)| j.sv2.as_ref())
            .any(|n| n.session == s.session && n.min_ntime != s.min_ntime)
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_one_share(
        &mut self,
        idx: usize,
        item: &BatchSubmission<'_>,
        batch_seen_keys: &mut HashMap<(u64, String), u64>,
        batch_seen_hashes: &mut HashMap<Key32, (u64, u64)>,
        batch_bound: &mut HashSet<Key32>,
        batch_miners: &mut HashSet<Key32>,
        touched_paths: &mut [bool; 2],
        full_scores: &mut [bool; 2],
        touched_miners: &mut [BTreeSet<Key32>; 2],
    ) -> Result<StagedShare, SubmitError> {
        let npub = item.npub;
        let worker = item.worker;
        let address = item.address;
        let p = item.params;
        if self.storage_error.is_some() {
            self.emergency_block(p);
            return Err(SubmitError::Invalid("hub storage unavailable".into()));
        }
        let job = self
            .jobs
            .get(&p.job_id)
            .cloned()
            .ok_or(SubmitError::JobNotFound)?;
        if p.extranonce2.len() != btc::EXTRANONCE2_SIZE
            || p.extranonce1.len() != btc::EXTRANONCE1_SIZE
        {
            return Err(SubmitError::Invalid("bad extranonce size".into()));
        }
        let (lo, hi) = self.ntime_range(&job);
        if p.ntime < lo || p.ntime > hi {
            return Err(SubmitError::Invalid("ntime out of range".into()));
        }
        // An SV1 pool's job takes only the version bits its pool rolled when
        // it was issued: `sv1-link` sends nothing else, and nothing the pool
        // would not take is credited.
        if let Some(s) = &job.sv1 {
            if (p.version ^ s.job_version) & !s.version_mask != 0 {
                return Err(SubmitError::Invalid(
                    "version bits outside the pool's mask".into(),
                ));
            }
        }
        let dedupe = format!(
            "{}:{:08x}:{:08x}:{:08x}:{}{}",
            p.job_id,
            p.version,
            p.ntime,
            p.nonce,
            hex::encode(&p.extranonce1),
            hex::encode(&p.extranonce2)
        );
        if let Some(&at) = self
            .seen
            .get(&p.job_id)
            .and_then(|s| s.keys.get(&dedupe))
            .or_else(|| batch_seen_keys.get(&(p.job_id, dedupe.clone())))
        {
            return Err(SubmitError::Duplicate(DuplicateOf {
                by: DuplicateBy::Submission,
                job: Some(p.job_id),
                accepted_ms: at,
            }));
        }
        let coinbase =
            btc::assemble_coinbase(&job.coinb1, &p.extranonce1, &p.extranonce2, &job.coinb2);
        let merkle_root = btc::merkle_root_from_branch(&btc::txid(&coinbase), &job.branch);
        let header = Header {
            version: p.version,
            prev_hash: job.template.prev_hash,
            merkle_root,
            time: p.ntime,
            bits: job.template.bits,
            nonce: p.nonce,
        };
        let hash = header.hash();
        let share_hash = Key32(hash);
        // The share is credited at the difficulty its session holds the job's
        // header space at, which its hash must meet.
        let floor = hubledger::target::diff1_target() >> 10;
        let mainnet = self.cfg.network.chain == "mainnet";
        let credited = normalize(if mainnet {
            p.target.min(floor)
        } else {
            p.target
        });
        if !meets(&hash, credited) && !meets(&hash, from_compact(job.template.bits)) {
            return Err(SubmitError::LowDifficulty);
        }
        // A share seen before, on its job, earlier in this batch, or on another with
        // the same header, is a duplicate. A job's dedupe set goes with the job, and an
        // upstream custom job without the root output repeats its coinbase
        // while the template stays, so the store is asked too: its UNIQUE
        // keys would otherwise refuse the write and stop the hub.
        let live = self
            .seen
            .iter()
            .find_map(|(job, s)| Some((*job, *s.hashes.get(&share_hash)?)))
            .or_else(|| batch_seen_hashes.get(&share_hash).copied());
        if let Some((job, at)) = live {
            return Err(SubmitError::Duplicate(DuplicateOf {
                by: DuplicateBy::LiveJob,
                job: Some(job),
                accepted_ms: at,
            }));
        }
        match self.store.known_share(&share_hash) {
            Ok(None) => {}
            Ok(Some((job, at))) => {
                return Err(SubmitError::Duplicate(DuplicateOf {
                    by: DuplicateBy::Store,
                    job,
                    accepted_ms: at,
                }))
            }
            Err(e) => {
                self.storage_failed("share lookup", e);
                // Credited to nobody, and still a block if it is one.
                self.emergency_block(p);
                return Err(SubmitError::Invalid("hub storage unavailable".into()));
            }
        }
        // A share is credited at no more than its job's ceiling, the share
        // chain difficulty for work from the node (amendment 14), the pool's
        // for an upstream custom job (TDR 06 §5.2): a session held at its
        // port's floor mines above a lower ceiling. Above the pool's, such
        // shares are counted for a re-target (`upstream_retarget_due`).
        let credited = match (&job.node, &job.sv2, &job.sv1) {
            (Some(_), _, _) => credited.max(from_compact(job.fed_bits)),
            (None, Some(s), _) => {
                let pool = from_compact(s.pool_bits);
                if job.account.is_none() && credited < pool {
                    let now = self.now();
                    self.upstream_prune_capped(now);
                    self.sv2
                        .capped
                        .push_back((now, difficulty_from_target(credited)));
                }
                credited.max(pool)
            }
            // An SV1 pool's job: at most its (or the session's `btcagent`)
            // pool difficulty. On plain SV1, shares above it ask the pool for
            // a higher difficulty (`mining.suggest_difficulty`).
            (None, None, Some(s)) => {
                let (pool, _, _) = s.target_for(&p.extranonce1);
                if job.account.is_none()
                    && credited < pool
                    && self.sv2.sv1.as_ref().is_some_and(|l| !l.agent)
                {
                    let now = self.now();
                    self.upstream_prune_capped(now);
                    self.sv2
                        .capped
                        .push_back((now, difficulty_from_target(credited)));
                }
                credited.max(pool)
            }
            (None, None, None) => credited,
        };
        let credited_compact = to_compact(if mainnet {
            credited.min(floor)
        } else {
            credited
        });
        let in_range = u128::from(share_weight(credited_compact))
            <= self.state.path(job.path).ledger.max_weight();
        let meets_bitcoin = meets(&hash, from_compact(job.template.bits));
        let sid = u32::from_be_bytes(p.extranonce1[..4].try_into().unwrap());
        let accepted_ms = self.now();
        let credit = if !in_range {
            Err("share weight exceeds work clock range")
        } else if !meets(&hash, normalize(p.target))
            || !meets(&hash, from_compact(credited_compact))
        {
            Err("low difficulty share")
        } else {
            self.admit_credit(sid, npub, accepted_ms)
        };
        if !meets_bitcoin {
            credit.map_err(|why| SubmitError::Invalid(why.into()))?;
        }
        // Only a federation job has a share chain to send hub-shares to.
        let meets_federation =
            job.path == Path::Federation && meets(&hash, from_compact(job.fed_bits));

        // 1. A block goes to bitcoind first. Node jobs carry no transactions:
        // the node submits the block when the hub-share reaches it.
        let mut block_result = None;
        let mut pending_block: Option<PendingBlockSubmit> = None;
        if meets_bitcoin && job.node.is_some() {
            self.metrics.blocks_found += 1;
            self.metrics.path_blocks[Path::Federation.byte() as usize] += 1;
            tracing::info!(hash = %btc::display_hex(&hash), height = job.template.height, "block-level share forwarded to the node");
        } else if meets_bitcoin && job.sv1.is_some() {
            // An SV1 pool's job: the pool has the transactions and the
            // witnesses, and submits the block when the share reaches it.
            self.metrics.blocks_found += 1;
            tracing::info!(hash = %btc::display_hex(&hash), height = job.template.height, "block-level share forwarded to the upstream SV1 pool");
        } else if meets_bitcoin && self.async_block_submit {
            let segwit = job.template.witness_commitment.is_some();
            let block = btc::block_bytes(&header, &coinbase, segwit, &job.template.txs);
            pending_block = Some(PendingBlockSubmit {
                block_hash: share_hash,
                prev_hash: job.template.prev_hash,
                height: job.template.height,
                value: job.template.coinbase_value,
                snapshot_seq: job.snapshot_seq,
                path: job.path,
                federated: job.federated,
                raw_block: block,
                job_id: job.job_id,
                pool_job: job.sv2.is_some(),
                submit_only: false,
                saved: false,
                created_ms: self.now(),
                deferred_sv2_solution: None,
                deferred_sv2_pool_share: None,
                deferred_account_sv2: None,
                deferred_sidecar: None,
            });
        } else if meets_bitcoin {
            let segwit = job.template.witness_commitment.is_some();
            let block = btc::block_bytes(&header, &coinbase, segwit, &job.template.txs);
            let mut res =
                submit_block_with_retry(self.chain.as_ref(), &block, job.template.prev_hash);
            // Whatever it was told, the block is found if the chain has it.
            if res.is_some()
                && blocks::in_chain(self.chain.as_ref(), &hash, job.template.height) == Some(true)
            {
                res = None;
            }
            match &res {
                None => {
                    self.metrics.blocks_found += 1;
                    if job.path == Path::Federation {
                        self.metrics.path_blocks[Path::Federation.byte() as usize] += 1;
                    }
                    tracing::info!(hash = %btc::display_hex(&hash), height = job.template.height, "BLOCK FOUND");
                }
                // A valid block that lost a race to another on the same parent: stale, not an error.
                Some(r) if blocks::has_the_block(r) => {
                    self.metrics.stale_blocks += 1;
                    tracing::info!(hash = %btc::display_hex(&hash), "stale block ({r})");
                }
                Some(r) => self.alert(format!("block {} rejected: {r}", btc::display_hex(&hash))),
            }
            block_result = Some(res);
        }
        let sv1_block = meets_bitcoin && job.sv1.is_some();

        // ---- Arrangement 2 (miner's own pool account, B#6): isolated path ----
        if let Some(account_id) = job.account {
            // Q7: Do not exempt async_block from staleness before bitcoind answers; still
            // enqueue the block for off-lock submission so no valid Bitcoin block is lost.
            if !(matches!(block_result, Some(None)) || sv1_block)
                && self.account_job_stale(account_id, &job)
            {
                self.stale_blocks.extend(pending_block.take());
                return Err(SubmitError::Stale);
            }
            // P-H12: Check storage and local credit before recording a tracked
            // `account_pool_shares` pending entry so a rejected share can never
            // write `account_pool_shares` without a matching `AccountReceipt`
            // (Rule 11 reverse check). Non-block shares are never queued when
            // rejected; valid Bitcoin blocks are still forwarded to JDS/pool
            // without tracking in `entry.pending` (Engine Ordering Invariant 1c).
            let storage_err = self.storage_error.is_some();
            if storage_err && !meets_bitcoin {
                return Err(SubmitError::Invalid("hub storage unavailable".into()));
            }
            let track_pending = !storage_err && credit.is_ok();
            // Compare against `from_compact(pool_bits)` intentionally (L8) so the
            // hub's `sent` decision agrees bit-for-bit with `AccountReceipt::meets_pool_target()`
            // in Rule 11(a).
            let (pool_bits, meets_pool, account_pool_share) = if let Some(s) = &job.sv2 {
                let pool_bits = s.pool_bits;
                let meets_pool = meets(&hash, from_compact(pool_bits));
                let before_out = if pending_block.is_some() {
                    self.account_sv2_outbox_len(account_id)
                } else {
                    0
                };
                let aps = if meets_pool || meets_bitcoin {
                    let share = sv2_upstream::share(
                        &s.fixed,
                        &p.extranonce1,
                        &p.extranonce2,
                        p.ntime,
                        p.nonce,
                        p.version,
                    );
                    self.queue_account_sv2_share(
                        account_id,
                        npub,
                        &job,
                        s,
                        share_hash,
                        share,
                        meets_pool,
                        meets_bitcoin,
                        track_pending,
                    )
                } else {
                    None
                };
                // Q7: On block-level account SV2 shares, defer AccountOutgoing::Solution and
                // AccountOutgoing::Share until Attempt 1 to bitcoind finishes ("bitcoind first").
                if let Some(pb) = pending_block.as_mut() {
                    let deferred = self.pop_account_sv2_outbox_tail(account_id, before_out);
                    if !deferred.is_empty() {
                        pb.deferred_account_sv2 = Some((account_id, s.session, deferred));
                    }
                }
                (pool_bits, meets_pool, aps)
            } else if let Some(s) = &job.sv1 {
                let (_, pool_bits, _) = s.target_for(&p.extranonce1);
                let meets_pool = meets(&hash, from_compact(pool_bits));
                let aps = if meets_pool || meets_bitcoin {
                    let share = s.share(p);
                    self.queue_account_sv1_share(
                        account_id,
                        npub,
                        &job,
                        s,
                        share_hash,
                        share,
                        meets_pool,
                        meets_bitcoin,
                        pool_bits,
                        track_pending,
                    )
                } else {
                    None
                };
                (pool_bits, meets_pool, aps)
            } else {
                return Err(SubmitError::Invalid("account job missing pool link".into()));
            };
            if self.storage_error.is_some() {
                self.enqueue_unsaved(pending_block.take());
                return Err(SubmitError::Invalid("hub storage unavailable".into()));
            }
            if let Err(why) = credit {
                self.stale_blocks.extend(pending_block.take());
                return Err(SubmitError::Invalid(format!(
                    "block forwarded without local credit ({why})"
                )));
            }
            let now = accepted_ms;
            let address_binding = if let Some(script) = address {
                let already_bound = self
                    .state
                    .bindings
                    .get(&npub)
                    .and_then(|b| b.active.as_ref())
                    .is_some()
                    || batch_bound.contains(&npub);
                if already_bound {
                    None
                } else {
                    let b = Binding {
                        event_id: npub.hex(),
                        payout_script: script.to_vec(),
                        donation_bps: None,
                        alias: None,
                        public: true,
                        created_at: now / 1000,
                        effective_block: self.tip.map_or(0, |t| t.0),
                        raw_event: None,
                        payout_mode: Default::default(),
                    };
                    let row = self.state.miners.get(&npub).cloned().unwrap_or(MinerRow {
                        alias: None,
                        first_seen_ms: now,
                        last_seen_ms: now,
                    });
                    let st = BindingState {
                        active: Some(b.clone()),
                        pending: None,
                    };
                    batch_bound.insert(npub);
                    batch_miners.insert(npub);
                    Some((b, st, row))
                }
            } else {
                None
            };
            let new_miner = if address_binding.is_none()
                && !self.state.miners.contains_key(&npub)
                && batch_miners.insert(npub)
            {
                Some(MinerRow {
                    alias: None,
                    first_seen_ms: now,
                    last_seen_ms: now,
                })
            } else {
                None
            };
            let mut ar = hubledger::account::AccountReceipt::new(
                self.hub,
                npub,
                share_hash,
                credited_compact,
                account_id,
                pool_bits,
                meets_pool,
                now,
            );
            ar.sign(&self.key);
            let seq = self.state.next_account_receipt_seq;
            self.state.next_account_receipt_seq += 1;
            let weight = share_weight(credited_compact);
            let wid = Self::worker_id(&npub, worker, Path::Upstream);
            let mut extranonce = p.extranonce1.clone();
            extranonce.extend_from_slice(&p.extranonce2);
            batch_seen_keys.insert((job.job_id, dedupe.clone()), now);
            batch_seen_hashes.insert(share_hash, (job.job_id, now));
            let best_diff = difficulty_from_target(hubledger::target::hash_value(&hash));
            return Ok(StagedShare {
                route: None,
                idx,
                npub,
                worker: worker.to_string(),
                wid,
                path: Path::Upstream,
                job_id: job.job_id,
                template_id: 0,
                version: p.version,
                ntime: p.ntime,
                nonce: p.nonce,
                extranonce,
                share_hash,
                local_target: credited_compact,
                weight,
                snapshot_seq: 0,
                meets_federation: false,
                meets_bitcoin,
                accepted_ms: now,
                rescale: None,
                receipt: None,
                account_receipt: Some(StoredAccountReceipt { seq, receipt: ar }),
                account_pool_share,
                account_id: Some(account_id),
                address_binding,
                new_miner,
                dedupe,
                best_diff,
                accepted: Accepted {
                    share_hash,
                    credited_compact,
                    meets_federation: false,
                    meets_bitcoin,
                    block_result,
                },
                pending_block,
            });
        }

        if job.path == Path::Upstream && (matches!(block_result, Some(None)) || sv1_block) {
            self.upstream_block(&job, share_hash);
        }
        // A block-level share on a federation job can reach the chain whatever
        // the node answers (the node submits it, or bitcoind already took it),
        // so its snapshot is kept from now on, not only once the node replies
        // (lab, 2026-10-31: blocks the node had no share for lost theirs).
        if meets_bitcoin && job.path == Path::Federation {
            self.mark_referenced(Path::Federation, job.snapshot_seq, &share_hash);
        }
        // An upstream share on a tip the path has left is stale: the pool
        // would not pay for it (it stales the channel's older jobs when it
        // takes a job set on a new tip), so it earns no receipt and no
        // credit, and the obligation (U2) covers only work a pool could pay.
        // So is one on a custom job a newer one's `min_ntime` staled at the
        // pool. A block the hub's node synchronously accepted is no stale share;
        // an off-lock pending block has not been accepted by bitcoind yet, so it
        // is still enqueued for submission (never dropping a valid block) while
        // returning Stale so stale work earns no receipt/credit (Q7).
        if job.path == Path::Upstream
            && !(matches!(block_result, Some(None)) || sv1_block)
            && (self.upstream_stale(&job) || self.sv2_superseded(&job) || self.sv1_superseded(&job))
        {
            self.stale_blocks.extend(pending_block.take());
            self.metrics.upstream_stale_shares += 1;
            return Err(SubmitError::Stale);
        }
        // The hub's own upstream path (arrangement 1) owes for every receipt: none it may not
        // owe for is signed (B11). A block still goes to whoever can submit it, including JDS
        // `PushSolution` and upstream pool-share dispatch on SV2 custom jobs (P-H10).
        if job.path == Path::Upstream {
            if let Err(e) = self.admit_upstream(&job, &npub, share_weight(credited_compact)) {
                if meets_bitcoin {
                    if let Some(s) = &job.sv2 {
                        self.dispatch_sv2_share(
                            &job,
                            s,
                            share_hash,
                            &hash,
                            p,
                            true,
                            &mut pending_block,
                        );
                    }
                    if let Some(s) = &job.sv1 {
                        self.forward_sv1_share(&job, s, share_hash, p, true);
                    }
                }
                self.stale_blocks.extend(pending_block.take());
                return Err(e);
            }
        }
        // On a custom job the hub's node is the only one that propagates the
        // block: then `PushSolution` to the JDS, then the share to the pool,
        // before local accounting (TDR 06 §5.1, TDR 06a §0 item 4).
        if let Some(s) = &job.sv2 {
            self.dispatch_sv2_share(
                &job,
                s,
                share_hash,
                &hash,
                p,
                meets_bitcoin,
                &mut pending_block,
            );
        }
        // On an SV1 pool's job the share goes to the pool before local
        // accounting, a block-level one included: the pool submits it.
        if let Some(s) = &job.sv1 {
            // A block-level share goes to the pool whatever its difficulty:
            // only the pool can submit the block.
            if meets(&hash, s.target_for(&p.extranonce1).0) || meets_bitcoin {
                self.forward_sv1_share(&job, s, share_hash, p, meets_bitcoin);
            }
        }

        // 2. A hub-share goes to the federation before local accounting. So does
        // a block below the share chain's target (a chain whose difficulty trails
        // the share floor): only the node has the transactions to submit it.
        if meets_federation || (meets_bitcoin && job.node.is_some()) {
            self.last_hub_share_ms = self.now();
            let mut row = HubShareRow {
                share_hash,
                snapshot_seq: job.snapshot_seq,
                height: job.template.height,
                sent_ms: self.now(),
                accepted: None,
                reason: None,
                block: meets_bitcoin && matches!(block_result, Some(None)),
            };
            if let Some(node) = &job.node {
                self.metrics.hub_shares_sent += 1;
                row.block = meets_bitcoin;
                row.reason = Some("no answer from the node yet".into());
                let submit = self.queue_node_submit(node, row.clone(), p);
                // Retention keeps its snapshot from now on: the share may enter the chain,
                // and a block pay it, whether or not the node answers before a crash or
                // the link drops. The hub must then still serve the root it committed.
                self.mark_referenced(Path::Federation, job.snapshot_seq, &share_hash);
                // The node's API shows the share's header but not its coinbase:
                // keep both so auditors can read the committed root (/hubshare).
                let r = self.store.put_hub_share_proof(
                    &share_hash,
                    &header.to_bytes(),
                    &coinbase,
                    &job.branch,
                );
                self.check_store("hub-share proof", r);
                // On disk before it leaves, and before the miner is answered: if the link or
                // the hub dies before the node answers, it is sent again, and it may enter
                // the chain and be paid meanwhile. The answer overwrites this.
                let r = self.store.put_node_submit(&row, &submit);
                self.check_store("hub-share", r);
            } else if job.federated {
                if let Some(sc) = self.sidecar.clone() {
                    self.metrics.hub_shares_sent += 1;
                    let msg = Msg::HubShareFound {
                        template_id: job.template_id,
                        job_id: job.job_id,
                        header: header.to_bytes(),
                        coinbase_tx: coinbase.clone(),
                        merkle_branch: job.branch.iter().map(|h| Key32(*h)).collect(),
                        extranonce1: p.extranonce1.clone(),
                        extranonce2: p.extranonce2.clone(),
                        miner_npub: npub,
                    };
                    if let Some(pb) = pending_block.as_mut() {
                        row.block = true;
                        pb.deferred_sidecar = Some((sc, msg, row.clone()));
                    } else {
                        match sc.request(msg) {
                            Ok(Msg::HubShareAck {
                                accepted, reason, ..
                            }) => {
                                row.accepted = Some(accepted);
                                if !accepted {
                                    self.metrics.hub_shares_rejected += 1;
                                    self.alert(format!(
                                        "hub-share {} rejected: {reason:?}",
                                        share_hash.short()
                                    ));
                                }
                                row.reason = reason;
                            }
                            Ok(other) => row.reason = Some(format!("unexpected reply {other:?}")),
                            Err(e) => row.reason = Some(e.to_string()),
                        }
                    }
                }
            } else if row.block {
                // Standalone: the block is the hub-share; it pays this snapshot at maturity.
                row.accepted = Some(true);
                self.mark_referenced(Path::Federation, job.snapshot_seq, &share_hash);
                let b = StandaloneBlock {
                    block_hash: share_hash,
                    height: job.template.height,
                    value: job.template.coinbase_value,
                    snapshot_seq: job.snapshot_seq,
                    paid: false,
                    path: Path::Federation,
                };
                let r = self.store.put_standalone_block(&b);
                self.check_store("standalone block", r);
                self.recorded_blocks.insert(share_hash);
                self.state.standalone_blocks.push(b);
            }
            if job.node.is_none() && ((job.federated && pending_block.is_none()) || row.block) {
                self.record_hub_share(row);
            }
        }
        if self.storage_error.is_some() {
            self.enqueue_unsaved(pending_block.take());
            return Err(SubmitError::Invalid("hub storage unavailable".into()));
        }

        if let Err(why) = credit {
            self.stale_blocks.extend(pending_block.take());
            return Err(SubmitError::Invalid(format!(
                "block forwarded without local credit ({why})"
            )));
        }
        // 3. Local accounting and the receipt, staged for the batch SQLite commit.
        // An address miner's first accepted share binds it in the same transaction.
        let now = accepted_ms;
        let address_binding = if let Some(script) = address {
            let already_bound = self
                .state
                .bindings
                .get(&npub)
                .and_then(|b| b.active.as_ref())
                .is_some()
                || batch_bound.contains(&npub);
            if already_bound {
                None
            } else {
                let b = Binding {
                    event_id: npub.hex(),
                    payout_script: script.to_vec(),
                    donation_bps: None,
                    alias: None,
                    public: true,
                    created_at: now / 1000,
                    effective_block: self.tip.map_or(0, |t| t.0),
                    raw_event: None,
                    payout_mode: Default::default(),
                };
                let row = self.state.miners.get(&npub).cloned().unwrap_or(MinerRow {
                    alias: None,
                    first_seen_ms: now,
                    last_seen_ms: now,
                });
                let st = BindingState {
                    active: Some(b.clone()),
                    pending: None,
                };
                batch_bound.insert(npub);
                batch_miners.insert(npub);
                Some((b, st, row))
            }
        } else {
            None
        };

        self.share_counter += 1;
        let path = job.path;
        let slot = path.byte() as usize;
        let mut weight = share_weight(credited_compact);
        if self.cfg.cheats.undercount {
            weight = (weight / 2).max(1);
        }
        let drop = self.cfg.cheats.drop_share && self.share_counter % 4 == 0;
        let phantom = self.cfg.cheats.phantom_miner && !drop;
        let pl = self.state.path_mut(path);
        // Before the real credit, so the miner's receipt is unchanged. At most
        // one of the two credits rescales: a rescale resets D.
        let phantom_rescale = if phantom {
            pl.ledger
                .credit(PHANTOM_MINER, weight.saturating_mul(3))
                .rescale
        } else {
            None
        };
        if self.cfg.cheats.wrong_work_decay {
            pl.ledger.d_fp = pl.ledger.d_fp.saturating_sub(1 << 28).max(1);
        }
        if self.cfg.cheats.falsified_work_clock {
            if let Some(clock) = &mut pl.ledger.clock {
                clock.advance(weight.into()).expect("admitted weight");
            }
        }
        let outcome = if drop {
            pl.ledger.preview(npub, weight)
        } else {
            pl.ledger.credit(npub, weight)
        };
        let next_snapshot_seq = pl.next_snapshot_seq;
        let mut rescale = None;
        if let (Some(r), false) = (phantom_rescale.or(outcome.rescale), drop) {
            let mut ev = Rescale {
                hub_npub: self.hub,
                path,
                scale_gen_old: r.scale_gen_old,
                scale_gen_new: r.scale_gen_new,
                factor_fp: r.factor_fp,
                at_snapshot_seq: next_snapshot_seq,
                sig: [0; 64],
            };
            ev.sign(&self.key);
            tracing::info!(
                path = path.as_str(),
                scale_gen = r.scale_gen_new,
                "ledger rescaled"
            );
            rescale = Some(ev);
        }
        let mut receipt = Receipt {
            hub_npub: self.hub,
            path,
            miner_npub: npub,
            share_hash,
            local_target: credited_compact,
            snapshot_seq: next_snapshot_seq.saturating_sub(1),
            scale_gen: outcome.scale_gen,
            d_fp_after: outcome.d_fp_after,
            stored_score_after: outcome.stored_after,
            total_stored_after: outcome.total_after,
            unix_ms: now,
            sig: [0; 64],
        };
        receipt.sign(&self.key);
        let withhold = self.cfg.cheats.withhold_receipt && self.share_counter % 3 == 0;
        let stored_receipt = (!withhold).then(|| {
            let seq = self.state.next_receipt_seq;
            self.state.next_receipt_seq += 1;
            StoredReceipt { seq, receipt }
        });
        if path == Path::Upstream && stored_receipt.is_some() {
            let pool_target = match (&job.sv2, &job.sv1) {
                (Some(s), _) => Some(s.pool_target),
                (_, Some(s)) => Some(s.target_for(&p.extranonce1).0),
                _ => None,
            };
            self.count_upstream(&npub, credited_compact, &hash, pool_target, now);
        }
        let new_miner = if address_binding.is_none()
            && !self.state.miners.contains_key(&npub)
            && batch_miners.insert(npub)
        {
            Some(MinerRow {
                alias: None,
                first_seen_ms: now,
                last_seen_ms: now,
            })
        } else {
            None
        };
        let wid = Self::worker_id(&npub, worker, path);
        let mut extranonce = p.extranonce1.clone();
        extranonce.extend_from_slice(&p.extranonce2);
        batch_seen_keys.insert((job.job_id, dedupe.clone()), now);
        batch_seen_hashes.insert(share_hash, (job.job_id, now));
        touched_paths[slot] = true;
        touched_miners[slot].insert(npub);
        if phantom {
            touched_miners[slot].insert(PHANTOM_MINER);
        }
        if rescale.is_some() {
            full_scores[slot] = true;
        }
        let best_diff = difficulty_from_target(hubledger::target::hash_value(&hash));
        Ok(StagedShare {
            route: None,
            idx,
            npub,
            worker: worker.to_string(),
            wid,
            path,
            job_id: job.job_id,
            template_id: job.template_id,
            version: p.version,
            ntime: p.ntime,
            nonce: p.nonce,
            extranonce,
            share_hash,
            local_target: credited_compact,
            weight,
            snapshot_seq: next_snapshot_seq.saturating_sub(1),
            meets_federation,
            meets_bitcoin,
            accepted_ms: now,
            rescale,
            receipt: stored_receipt,
            account_receipt: None,
            account_pool_share: None,
            account_id: None,
            address_binding,
            new_miner,
            dedupe,
            best_diff,
            accepted: Accepted {
                share_hash,
                credited_compact,
                meets_federation,
                meets_bitcoin,
                block_result,
            },
            pending_block,
        })
    }

    /// A block found on an upstream job, accepted by bitcoind; its snapshot
    /// is kept for the root it commits. On a solo job it paid the hub's
    /// script, and nothing is split from it: what the hub owes for upstream
    /// work follows from the work (U2, TDR 06 step 5). It is kept so the
    /// hub's chain reads can tell it from a federation block (`/window` names
    /// its path). On a custom job it paid the pool, which keeps it.
    fn upstream_block(&mut self, job: &Job, block_hash: Key32) {
        if job.sv2.is_none() && job.sv1.is_none() {
            return self.upstream_solo_block(
                block_hash,
                job.template.height,
                job.template.coinbase_value,
                job.snapshot_seq,
            );
        }
        self.metrics.path_blocks[Path::Upstream.byte() as usize] += 1;
        self.mark_referenced(Path::Upstream, job.snapshot_seq, &block_hash);
        if let Some(s) = &job.sv2 {
            // The pool's block: its coinbase pays the pool. Its snapshot is
            // kept for the root it commits; its `pool_shares` row says it
            // was a block.
            tracing::info!(block = %block_hash.short(), height = job.template.height, snapshot = job.snapshot_seq, pool_job = s.pool_job_id, "block found on an upstream custom job");
            return;
        }
        if let Some(s) = &job.sv1 {
            // The SV1 pool's block: the pool submits it and its coinbase pays
            // the pool; its `pool_shares` row says it was a block.
            tracing::info!(block = %block_hash.short(), height = job.template.height, snapshot = job.snapshot_seq, pool_job = %s.pool_job_id, "block found on an upstream SV1 pool job");
        }
    }

    /// A block on a solo upstream job: its coinbase pays the hub.
    fn upstream_solo_block(
        &mut self,
        block_hash: Key32,
        height: u32,
        value: u64,
        snapshot_seq: u32,
    ) {
        self.metrics.path_blocks[Path::Upstream.byte() as usize] += 1;
        self.mark_referenced(Path::Upstream, snapshot_seq, &block_hash);
        tracing::info!(block = %block_hash.short(), height, snapshot = snapshot_seq, "block found on a solo upstream job");
        let b = StandaloneBlock {
            block_hash,
            height,
            value,
            snapshot_seq,
            paid: false,
            path: Path::Upstream,
        };
        if let Err(e) = self.store.put_standalone_block(&b) {
            return self.storage_failed("upstream block", e);
        }
        self.state.standalone_blocks.push(b);
    }

    /// Sidecar events, binding activation, and retention without any `ChainBackend`
    /// RPCs (ADR-0010 / B13). Returns matured standalone block candidates whose
    /// headers the caller should verify off-lock via `chain.header_at(b.height)`
    /// before calling [`Self::apply_standalone_maturity`].
    pub fn tick_head(&mut self, tip_read: Option<(u32, Hash32)>) -> Vec<StandaloneBlock> {
        self.sweep_idle_accounts();
        if let Some(sc) = self.sidecar.clone() {
            for m in sc.poll() {
                match m {
                    Msg::SnapshotReferenced {
                        snapshot_seq,
                        share_hash,
                    } => self.mark_referenced(Path::Federation, snapshot_seq, &share_hash),
                    Msg::WindowPayout {
                        block_hash,
                        height,
                        paid,
                        donation_sats,
                        total_sats,
                    } => {
                        self.apply_window_payout(
                            block_hash,
                            height,
                            &paid,
                            donation_sats,
                            total_sats,
                        );
                    }
                    Msg::PeerBlockFound { .. } => self.force_refresh = true,
                    _ => {}
                }
            }
        }
        let tip_height = tip_read.map(|t| t.0).unwrap_or(0);
        let mut activated = Vec::new();
        for (npub, b) in self.state.bindings.iter_mut() {
            if b.pending
                .as_ref()
                .is_some_and(|p| p.effective_block <= tip_height)
            {
                b.active = b.pending.take();
                activated.push((*npub, b.clone()));
            }
        }
        for (npub, b) in activated {
            let r = self.store.put_binding_state(&npub, &b);
            self.check_store("binding activation", r);
        }
        self.sweep_bindings();
        let maturity = self.cfg.wallet.coinbase_maturity;
        self.state
            .standalone_blocks
            .iter()
            // An upstream block is the hub's own: nothing to split (U2, step 5).
            .filter(|b| b.path == Path::Federation && !b.paid && tip_height >= b.height + maturity)
            .cloned()
            .collect()
    }

    /// Apply off-lock `chain.header_at` maturity checks for standalone blocks
    /// (ADR-0010 / B13), re-checking `!paid` under the lock so each block pays once.
    pub fn apply_standalone_maturity(&mut self, checked: Vec<(StandaloneBlock, bool)>) {
        if self.storage_error.is_some() {
            return;
        }
        for (b, on_chain) in checked {
            let still_unpaid = self
                .state
                .standalone_blocks
                .iter()
                .any(|x| x.block_hash == b.block_hash && !x.paid);
            if !still_unpaid {
                continue;
            }
            if on_chain {
                let paid = [PaidShare {
                    share_hash: b.block_hash,
                    snapshot_seq: b.snapshot_seq,
                    sats: b.value,
                    paid_on_chain: vec![],
                }];
                self.apply_window_payout(b.block_hash, b.height, &paid, 0, b.value);
                // Not recorded, or not known to be: it is paid after a restart, and not marked so.
                if self.storage_error.is_some() {
                    return;
                }
            } else {
                self.metrics.stale_blocks += 1;
                self.alert(format!(
                    "block {} at {} left the chain before it matured: it pays nothing",
                    b.block_hash.short(),
                    b.height
                ));
            }
            let mut paid_rows = Vec::new();
            for sb in self
                .state
                .standalone_blocks
                .iter_mut()
                .filter(|x| x.block_hash == b.block_hash)
            {
                sb.paid = true;
                paid_rows.push(sb.clone());
            }
            for sb in paid_rows {
                let r = self.store.put_standalone_block(&sb);
                self.check_store("standalone block", r);
            }
        }
    }

    /// Finish a tick (Core wallet step if enabled + retention).
    pub fn tick_tail(&mut self, tip_read: Option<(u32, Hash32)>, run_core_wallet: bool) {
        let tip_height = tip_read.map(|t| t.0).unwrap_or(0);
        // A BDK wallet pays on its own thread: it must not read the chain under this lock.
        if run_core_wallet
            && self.cfg.wallet.descriptor_file.is_none()
            && self.guard_for_simulated()
        {
            // Once per tip: a reorganisation to a block at the same height is a new tip too.
            let tip_id = tip_read;
            if self.distributions_followed_at != tip_id {
                self.distributions_followed_at = tip_id;
                // A payment a reorganisation took from the chain is followed again first.
                self.watch_payments(tip_height);
                self.follow_distributions(DISTRIBUTIONS_FOLLOWED_PER_BLOCK, Some(tip_height));
                // Coin merges a distribution waits for are bumped too, once a block.
                self.follow_consolidations(Some(tip_height));
            }
            self.distribute(tip_height);
        }
        self.exposure_tick();
        self.run_retention(self.now());
    }

    /// Process sidecar events, standalone maturity, binding activation and distribution
    /// synchronously (wrapper for direct unit tests; runtime drivers use `tick_head` ->
    /// off-lock `header_at` -> `apply_standalone_maturity` -> `tick_tail`).
    pub fn tick(&mut self) {
        let tip_read = self.read_tip().ok();
        let ready = self.tick_head(tip_read);
        let mut checked = Vec::new();
        for b in ready {
            match self.chain.header_at(b.height) {
                Ok(Some(h)) => {
                    let on_chain = Key32(h.hash) == b.block_hash;
                    checked.push((b, on_chain));
                }
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(block = %b.block_hash.short(), "reading its height: {e:#}");
                    continue;
                }
            }
        }
        self.apply_standalone_maturity(checked);
        self.tick_tail(tip_read, true);
    }

    /// One step of the retention jobs (Reference schemas, "Retention jobs"; amendment 46).
    /// Hourly: shares past `retention_shares` that no hub-share references, and unreferenced
    /// snapshots of stale job sets, per path (an upstream snapshot that closed a UTC day stays
    /// while within retention, TDR 06 §5.1). Daily: federation receipts
    /// `receipts_days_after_maturity` past the maturity of the block that paid them; upstream
    /// receipts of settled days that much older than now (TDR 06 §5.7: the auditor recomputes a
    /// day from them); non-block hub-shares and proofs past `hub_share_days`; and once past
    /// `max(hub_share_days, receipts_days_after_maturity + 35)` days (and past unsettled FPPS
    /// days), finalized `pool_shares` (atomically rolled into `pool_share_day_counts`), closed
    /// `upstream_outages` and `upstream_pool_periods`, and expired non-block referenced /
    /// upstream day-closing `snapshots`. Deletes are small batches, for no more than
    /// [`PRUNE_DUTY`]'s share of the time, so the engine lock is never held for long.
    /// `ledger_entries`, `account_balances`, `pool_share_day_counts`, `distributions`,
    /// `window_payouts`, `rescales`, and block snapshots are never deleted.
    pub fn run_retention(&mut self, now: u64) {
        if self.storage_error.is_some() {
            return;
        }
        // Only two days of routing state are needed, including a margin for
        // a clock correction. Bound cleanup under the engine lock.
        let oldest = (now / DAY_MS).saturating_sub(1);
        let cleanup = self.store.conn().execute(
            "DELETE FROM route_groups WHERE rowid IN (SELECT rowid FROM route_groups WHERE day<?1 LIMIT 256)", [oldest])
            .and_then(|_| self.store.conn().execute("DELETE FROM receipt_counts WHERE day<?1", [oldest]));
        if let Err(e) = cleanup {
            self.storage_failed("prune routing state", e.into());
            return;
        }
        if now >= self.retention.next_hourly_ms {
            self.retention.next_hourly_ms = now + HOUR_MS;
            let ret = self
                .cfg
                .storage
                .share_retention()
                .unwrap_or(crate::config::ShareRetention {
                    windows: 2,
                    min_ms: DAY_MS,
                });
            let mut cutoff = now.saturating_sub(ret.min_ms);
            // Only v1 decays per share. A v2 work quantum is not a row.
            if let Some(depth) = ret.legacy_depth(&self.state.federation.ledger) {
                for path in [Path::Federation, Path::Upstream] {
                    let at = match self.store.share_time_at_depth(path, depth) {
                        Ok(None) => self.store.oldest_share_ms(path),
                        other => other,
                    };
                    match at {
                        Ok(Some(t)) => cutoff = cutoff.min(t),
                        Ok(None) => {}
                        Err(e) => tracing::warn!("retention: {e:#}"),
                    }
                }
            }
            if cutoff > 0 {
                self.retention.shares_before = Some(cutoff);
            }
            for path in [Path::Federation, Path::Upstream] {
                let min_live = self
                    .jobs
                    .values()
                    .filter(|j| j.path == path)
                    .map(|j| j.template_id)
                    .min();
                let newest = self.state.path(path).newest_seq();
                if let Some(min_live) = min_live {
                    self.retention.snapshots_below[path.byte() as usize] = Some((min_live, newest));
                }
            }
        }
        if now >= self.retention.next_daily_ms {
            self.retention.next_daily_ms = now + DAY_MS;
            match self
                .store
                .receipt_cutoff(now, self.cfg.storage.receipts_days_after_maturity)
            {
                Ok(c) => self.retention.receipts_below = c,
                Err(e) => tracing::warn!("retention (receipts): {e:#}"),
            }
            self.retention.upstream_receipts_before = self.upstream_receipt_cutoff(now);
            // Arrangement-2 tables prune on a clean UTC day boundary aligned with
            // the published receipt retention window (`receipts_days_after_maturity`).
            let acct_keep_days = u64::from(self.cfg.storage.receipts_days_after_maturity).max(1);
            let acct_cutoff_ms = (now / DAY_MS)
                .saturating_sub(acct_keep_days)
                .saturating_mul(DAY_MS);
            if acct_cutoff_ms > 0 {
                self.retention.account_receipts_before = Some(acct_cutoff_ms);
                self.retention.account_pool_shares_before = Some(acct_cutoff_ms);
                self.retention.account_outages_before = Some(acct_cutoff_ms);
                self.retention.miner_accounts_before = Some(acct_cutoff_ms);
            }
            let days = u64::from(self.cfg.storage.hub_share_days);
            if days > 0 {
                let before = now.saturating_sub(days * DAY_MS);
                self.retention.hub_shares_before = Some((before, None));
                match self.store.any_undecided_before(before) {
                    Ok(false) => {}
                    Ok(true) => self.alert(format!(
                        "hub-shares sent over {days} days ago are still undecided, and kept: \
                         the block watcher has not followed the share chain that far \
                         ([sidecar] api_url)"
                    )),
                    Err(e) => tracing::warn!("retention (undecided hub-shares): {e:#}"),
                }
            }
            let retention_days =
                days.max(u64::from(self.cfg.storage.receipts_days_after_maturity) + 35);
            let base_cutoff_ms = now.saturating_sub(retention_days * DAY_MS);
            if base_cutoff_ms > 0 {
                let upstream_cutoff_ms = if self.terms.is_empty() {
                    base_cutoff_ms
                } else {
                    self.fpps
                        .last_settled
                        .map_or(0, |d| (d + 1).saturating_mul(DAY_MS))
                        .min(base_cutoff_ms)
                };
                if upstream_cutoff_ms > 0 {
                    self.retention.pool_shares_before = Some(upstream_cutoff_ms);
                    self.retention.upstream_outages_before = Some(upstream_cutoff_ms);
                    self.retention.upstream_pool_periods_before = Some(upstream_cutoff_ms);
                }
                for path in [Path::Federation, Path::Upstream] {
                    let cutoff = match path {
                        Path::Federation => base_cutoff_ms,
                        Path::Upstream => upstream_cutoff_ms,
                    };
                    if cutoff > 0 {
                        let min_live = self
                            .jobs
                            .values()
                            .filter(|j| j.path == path)
                            .map(|j| j.template_id)
                            .min()
                            .unwrap_or(u64::MAX);
                        let newest = self.state.path(path).newest_seq();
                        self.retention.old_snapshots_before[path.byte() as usize] =
                            Some((min_live, newest, cutoff, 0));
                    }
                }
            }
        }
        let start = std::time::Instant::now();
        let hold = self
            .retention
            .last_step
            .map_or(PRUNE_MAX_HOLD, |last| {
                start.duration_since(last) / PRUNE_DUTY
            })
            .min(PRUNE_MAX_HOLD);
        while self.prune_one_batch() && start.elapsed() < hold {}
        self.retention.last_step = Some(std::time::Instant::now());
    }

    /// [`Self::run_retention`], until every job it has started is finished. A hub lets these
    /// run on; this is for a test or a tool that wants them done.
    pub fn run_retention_to_end(&mut self, now: u64) {
        self.run_retention(now);
        while self.prune_one_batch() {}
    }

    /// One batch of the first job with work left. Whether any has work left after it.
    fn prune_one_batch(&mut self) -> bool {
        let roots = self.node_root_snapshots();
        let kept = |path: Path, newest: u32| match path {
            Path::Federation => [&roots[..], &[newest]].concat(),
            Path::Upstream => vec![newest],
        };
        let r = &mut self.retention;
        let snapshots = [Path::Federation, Path::Upstream]
            .into_iter()
            .find_map(|p| r.snapshots_below[p.byte() as usize].map(|s| (p, s)));
        let old_snapshots = [Path::Federation, Path::Upstream]
            .into_iter()
            .find_map(|p| r.old_snapshots_before[p.byte() as usize].map(|s| (p, s)));
        if let Some((path, (min_live, newest))) = snapshots {
            let slot = path.byte() as usize;
            let keep = kept(path, newest);
            match self
                .store
                .prune_snapshots(path, min_live, &keep, PRUNE_SNAPSHOTS)
            {
                Ok(n) => {
                    self.metrics.snapshots_pruned += n as u64;
                    if n < PRUNE_SNAPSHOTS {
                        r.snapshots_below[slot] = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention ({} snapshots): {e:#}", path.as_str());
                    r.snapshots_below[slot] = None;
                }
            }
        } else if let Some((before, after)) = r.hub_shares_before {
            match self.store.prune_hub_shares(before, after, PRUNE_BATCH) {
                Ok((n, next)) => {
                    self.metrics.hub_shares_pruned += n as u64;
                    r.hub_shares_before = next.map(|at| (before, Some(at)));
                }
                Err(e) => {
                    tracing::warn!("retention (hub-shares): {e:#}");
                    r.hub_shares_before = None;
                }
            }
        } else if let Some(before) = r.upstream_receipts_before {
            match self.store.prune_upstream_receipts(before, PRUNE_BATCH) {
                Ok(n) => {
                    self.metrics.receipts_pruned += n as u64;
                    if n < PRUNE_BATCH {
                        r.upstream_receipts_before = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention (upstream receipts): {e:#}");
                    r.upstream_receipts_before = None;
                }
            }
        } else if let Some(before) = r.shares_before {
            match self.store.prune_share_batch(before, PRUNE_BATCH) {
                Ok((n, more)) => {
                    self.metrics.shares_pruned += n as u64;
                    if !more {
                        r.shares_before = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention (shares): {e:#}");
                    r.shares_before = None;
                }
            }
        } else if let Some((below, before)) = r.receipts_below {
            match self.store.prune_receipts(below, before, PRUNE_BATCH) {
                Ok(n) => {
                    self.metrics.receipts_pruned += n as u64;
                    if n < PRUNE_BATCH {
                        r.receipts_below = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention (receipts): {e:#}");
                    r.receipts_below = None;
                }
            }
        } else if let Some((path, (min_live, newest, before, scan_after))) = old_snapshots {
            let slot = path.byte() as usize;
            let keep = kept(path, newest);
            match self.store.prune_old_referenced_snapshots(
                path,
                min_live,
                &keep,
                before,
                scan_after,
                PRUNE_SNAPSHOTS,
                PRUNE_BATCH,
                self.cfg.storage.hub_share_days == 0,
            ) {
                Ok(step) => {
                    self.metrics.snapshots_pruned += step.deleted as u64;
                    r.old_snapshots_before[slot] = step
                        .next_scan_seq
                        .map(|next| (min_live, newest, before, next));
                }
                Err(e) => {
                    tracing::warn!("retention ({} old snapshots): {e:#}", path.as_str());
                    r.old_snapshots_before[slot] = None;
                }
            }
        } else if let Some(before) = r.pool_shares_before {
            match self.store.prune_pool_shares(before, PRUNE_ANCIENT_BATCH) {
                Ok(n) => {
                    self.metrics.pool_shares_pruned += n as u64;
                    if n < PRUNE_ANCIENT_BATCH {
                        r.pool_shares_before = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention (pool-shares): {e:#}");
                    r.pool_shares_before = None;
                }
            }
        } else if let Some(before) = r.upstream_outages_before {
            match self
                .store
                .prune_upstream_outages(before, PRUNE_ANCIENT_BATCH)
            {
                Ok(n) => {
                    self.metrics.upstream_outages_pruned += n as u64;
                    if n < PRUNE_ANCIENT_BATCH {
                        r.upstream_outages_before = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention (upstream outages): {e:#}");
                    r.upstream_outages_before = None;
                }
            }
        } else if let Some(before) = r.upstream_pool_periods_before {
            match self
                .store
                .prune_upstream_pool_periods(before, PRUNE_ANCIENT_BATCH)
            {
                Ok(n) => {
                    self.metrics.upstream_pool_periods_pruned += n as u64;
                    if n < PRUNE_ANCIENT_BATCH {
                        r.upstream_pool_periods_before = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention (upstream pool periods): {e:#}");
                    r.upstream_pool_periods_before = None;
                }
            }
        } else if let Some(before) = r.account_receipts_before {
            match self.store.prune_account_receipts(before, PRUNE_BATCH) {
                Ok(n) => {
                    self.metrics.receipts_pruned += n as u64;
                    if n < PRUNE_BATCH {
                        r.account_receipts_before = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention (account receipts): {e:#}");
                    r.account_receipts_before = None;
                }
            }
        } else if let Some(before) = r.account_pool_shares_before {
            match self
                .store
                .prune_account_pool_shares(before, PRUNE_ANCIENT_BATCH)
            {
                Ok(n) => {
                    self.metrics.pool_shares_pruned += n as u64;
                    if n < PRUNE_ANCIENT_BATCH {
                        r.account_pool_shares_before = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention (account pool shares): {e:#}");
                    r.account_pool_shares_before = None;
                }
            }
        } else if let Some(before) = r.account_outages_before {
            match self
                .store
                .prune_account_outages(before, PRUNE_ANCIENT_BATCH)
            {
                Ok(n) => {
                    self.metrics.upstream_outages_pruned += n as u64;
                    if n < PRUNE_ANCIENT_BATCH {
                        r.account_outages_before = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention (account outages): {e:#}");
                    r.account_outages_before = None;
                }
            }
        } else if let Some(before) = r.miner_accounts_before {
            match self
                .store
                .prune_idle_miner_accounts(before, PRUNE_ANCIENT_BATCH)
            {
                Ok(n) => {
                    if n < PRUNE_ANCIENT_BATCH {
                        r.miner_accounts_before = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention (miner accounts): {e:#}");
                    r.miner_accounts_before = None;
                }
            }
        }
        r.snapshots_below.iter().any(Option::is_some)
            || r.hub_shares_before.is_some()
            || r.upstream_receipts_before.is_some()
            || r.shares_before.is_some()
            || r.receipts_below.is_some()
            || r.old_snapshots_before.iter().any(Option::is_some)
            || r.pool_shares_before.is_some()
            || r.upstream_outages_before.is_some()
            || r.upstream_pool_periods_before.is_some()
            || r.account_receipts_before.is_some()
            || r.account_pool_shares_before.is_some()
            || r.account_outages_before.is_some()
            || r.miner_accounts_before.is_some()
    }

    fn apply_window_payout(
        &mut self,
        block_hash: Key32,
        height: u32,
        paid: &[PaidShare],
        donation_sats: u64,
        total_sats: u64,
    ) {
        if let Some(mut split) =
            self.start_payout(block_hash, height, paid, donation_sats, total_sats)
        {
            while self.payout_step(&mut split, usize::MAX) {}
            self.enter_payout(split);
        }
    }

    fn start_payout(
        &self,
        block_hash: Key32,
        height: u32,
        paid: &[PaidShare],
        donation_sats: u64,
        total_sats: u64,
    ) -> Option<PayoutSplit> {
        if self
            .state
            .window_payouts
            .iter()
            .any(|w| w.block_hash == block_hash)
        {
            return None;
        }
        Some(self.new_split(block_hash, height, paid, donation_sats, total_sats))
    }

    /// A block's payout to split, whether or not it was paid before.
    fn new_split(
        &self,
        block_hash: Key32,
        height: u32,
        paid: &[PaidShare],
        donation_sats: u64,
        total_sats: u64,
    ) -> PayoutSplit {
        let rows: Vec<PaidShareRow> = paid
            .iter()
            .map(|p| PaidShareRow {
                share_hash: p.share_hash,
                snapshot_seq: p.snapshot_seq,
                sats: p.sats,
            })
            .collect();
        // One split per snapshot: a P2Poolv2 window pays many hub-shares of the
        // same snapshot, and splitting their sum floors once instead of per share.
        // Shares of one snapshot carry one payee list, so they agree on which
        // scripts the coinbase paid; the key keeps them apart if they do not.
        let mut by_snapshot: BTreeMap<(u32, Vec<Vec<u8>>), u64> = BTreeMap::new();
        for p in paid {
            *by_snapshot
                .entry((p.snapshot_seq, p.paid_on_chain.clone()))
                .or_default() += p.sats;
        }
        PayoutSplit {
            block_hash,
            height,
            total_sats,
            donation_sats,
            rows,
            one_snapshot: (by_snapshot.len() == 1)
                .then(|| by_snapshot.keys().next().map(|k| k.0))
                .flatten(),
            todo: by_snapshot.into_iter().collect(),
            sums: BTreeMap::new(),
            scripts: HashMap::new(),
            now: self.now(),
            view: None,
            failed: false,
        }
    }

    /// Split up to `snapshots` more of a payout's snapshots. Whether any are left.
    pub fn payout_step(&mut self, split: &mut PayoutSplit, snapshots: usize) -> bool {
        let fee_bps = self.cfg.identity.fee_bps;
        let take = snapshots.min(split.todo.len());
        let mut unread = None;
        for ((snapshot_seq, on_chain), sats) in split.todo.drain(..take) {
            // TDR 05 §4: what the coinbase paid from the share's list is not
            // credited again; folded and unlisted leaves are.
            let project_paid = self
                .project_script
                .as_ref()
                .is_some_and(|s| on_chain.contains(s));
            let snap = match self.read_snapshot(Path::Federation, snapshot_seq) {
                Ok(Some(s)) => s,
                Ok(None) => {
                    if self.missing_snapshots.insert(snapshot_seq) {
                        self.alert(format!(
                            "WindowPayout references snapshot {snapshot_seq} which is not retained; its part stays unpaid"
                        ));
                    }
                    continue;
                }
                // Whom it owes is not known: a payout entered without them would never pay them.
                Err(e) => {
                    unread = Some(e);
                    break;
                }
            };
            for leaf in &snap.leaves {
                // ADR-004: the coinbase took no donation, so the miner's proportional
                // share is `base`; its own donation rate and then the hub fee come
                // off it here, and the donation is credited to the project account.
                // The rate is the one the leaf commits, as in the share's payee list.
                let total = snap.header.total_stored;
                let base = miner_due(sats, leaf.stored_score, total, 0, 0, 0).gross;
                let due = miner_due(
                    sats,
                    leaf.stored_score,
                    total,
                    self.leaf_bps(leaf),
                    0,
                    fee_bps,
                );
                if base == 0 {
                    continue;
                }
                let donation = base - due.gross;
                let mut add = |npub, kind, amount: i64| {
                    *split.sums.entry((npub, entry_order(kind))).or_default() += amount;
                };
                if donation > 0 && !project_paid {
                    add(PROJECT_ACCOUNT, EntryKind::Donation, donation as i64);
                }
                if !on_chain.contains(&leaf.payout_script) {
                    add(leaf.miner_npub, EntryKind::Credit, base as i64);
                    if donation > 0 {
                        add(leaf.miner_npub, EntryKind::Donation, -(donation as i64));
                    }
                    if due.fee > 0 {
                        add(leaf.miner_npub, EntryKind::HubFee, -(due.fee as i64));
                    }
                }
                split
                    .scripts
                    .insert(leaf.miner_npub, leaf.payout_script.clone());
            }
        }
        if let Some(e) = unread {
            self.storage_failed("reading a payout's snapshot", e);
            split.failed = true;
            split.todo.clear();
        }
        !split.todo.is_empty()
    }

    /// Enter a federated block's split payout, unless the hub has left the node's share chain
    /// since it was decided.
    pub fn finish_payout(&mut self, split: PayoutSplit) -> Result<(), StaleView> {
        self.check_view(split.view)?;
        self.enter_payout(split);
        Ok(())
    }

    /// Enter a split payout in the ledger: for each account, one entry of each kind for the
    /// whole block. Per snapshot it would be millions of rows, for a hub with hundreds of
    /// miners and a window of thousands of snapshots.
    fn enter_payout(&mut self, split: PayoutSplit) {
        if split.failed {
            return;
        }
        let PayoutSplit {
            block_hash,
            height,
            total_sats,
            donation_sats,
            rows,
            one_snapshot,
            sums,
            scripts,
            now,
            ..
        } = split;
        let entries: Vec<LedgerEntry> = sums
            .into_iter()
            .map(|((npub, order), sats)| LedgerEntry {
                npub,
                path: Path::Federation,
                kind: ENTRY_ORDER[order as usize],
                sats,
                block_hash: Some(block_hash),
                snapshot_seq: one_snapshot,
                txid: None,
                created_ms: now,
                period_day: None,
            })
            .collect();
        let scripts: Vec<(Key32, Vec<u8>)> = scripts.into_iter().collect();
        tracing::info!(block = %block_hash.short(), sats = rows.iter().map(|p| p.sats).sum::<u64>(), "window payout received");
        let mut row = WindowPayoutRow {
            block_hash,
            height,
            total_sats,
            donation_sats,
            received_ms: now,
            shares: rows,
        };
        let r = self.store.put_window_payout(&row, &entries, &scripts);
        self.check_store("window payout", r);
        // The store has them, and only `GET /window` reads them again.
        row.shares = Vec::new();
        self.state.window_payouts.push(row);
        self.state.push_entries(entries);
        for (npub, script) in scripts {
            self.state.pay_scripts.insert(npub, ScriptHex(script));
        }
    }

    /// ADR-005 step 3: a matured federated block paid the hub `att.hub_sats`,
    /// split across the hub's shares in its window. Each part pays the snapshot
    /// its hub-share committed. Parts for shares the hub has no accepted hub-share
    /// for stay in the hub's wallet and are reported.
    ///
    /// This starts its split, `None` for a block paid before. A caller runs it in steps
    /// with the engine's lock let go in between ([`Self::payout_step`],
    /// [`Self::finish_payout`]): a block on a busy hub pays thousands of snapshots, each to
    /// be read and split. `view` is the one the block was decided in ([`Self::node_view`]).
    pub fn start_node_payout(
        &mut self,
        view: u64,
        block_hash: Key32,
        height: u32,
        att: &fed_sidecar::p2pool::Attribution,
    ) -> Result<Option<PayoutSplit>, StaleView> {
        self.check_view(Some(view))?;
        if self.window_paid(&block_hash) {
            return Ok(None);
        }
        let paid = self.paid_shares(block_hash, att);
        self.metrics.node_window_payouts += 1;
        self.metrics.node_window_fold = att.fold.clone();
        let split = self.start_payout(block_hash, height, &paid, 0, att.hub_sats);
        Ok(split.map(|s| PayoutSplit {
            view: Some(view),
            ..s
        }))
    }

    /// A block paid before, decided again after the share chain changed under it
    /// ([`fedwatch`](crate::fedwatch)): the split of what it pays now, `None` if it pays
    /// the same hub-shares as it did. A caller splits it in steps, as a payout, and enters
    /// it with [`Self::finish_reattribution`]. `view` as in [`Self::start_node_payout`].
    pub fn start_reattribution(
        &mut self,
        view: u64,
        block_hash: Key32,
        height: u32,
        att: &fed_sidecar::p2pool::Attribution,
    ) -> Result<Option<PayoutSplit>, StaleView> {
        self.check_view(Some(view))?;
        if !self.window_paid(&block_hash) {
            return Ok(None);
        }
        let before = match self.store.payout_shares(&block_hash) {
            Ok(rows) => rows,
            Err(e) => {
                tracing::error!("reading block {}'s payout: {e:#}", block_hash.short());
                return Ok(None);
            }
        };
        let paid = self.paid_shares(block_hash, att);
        let key = |s: Key32, seq: u32, sats: u64| (s, seq, sats);
        let mut was: Vec<_> = before
            .iter()
            .map(|r| key(r.share_hash, r.snapshot_seq, r.sats))
            .collect();
        let mut now: Vec<_> = paid
            .iter()
            .map(|p| key(p.share_hash, p.snapshot_seq, p.sats))
            .collect();
        was.sort_unstable();
        now.sort_unstable();
        if was == now {
            return Ok(None);
        }
        Ok(Some(PayoutSplit {
            view: Some(view),
            ..self.new_split(block_hash, height, &paid, 0, att.hub_sats)
        }))
    }

    /// Enter a block decided again: for each account, the entries that take what the block
    /// credited it before to what it credits now, in the same kinds. What was paid out
    /// stays paid: a balance taken below zero is made up from later credits. Returns the
    /// sats credited anew. As with a payout, not if the hub has left the node's share chain
    /// since it was decided.
    pub fn finish_reattribution(&mut self, split: PayoutSplit) -> Result<u64, StaleView> {
        self.check_view(split.view)?;
        if split.failed {
            return Ok(0);
        }
        let PayoutSplit {
            block_hash,
            rows,
            sums,
            scripts,
            now,
            ..
        } = split;
        // What it credited before, from the store's index by block: not a walk over every
        // ledger entry under the lock.
        let stored = match self.store.block_sums(&block_hash) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("reading block {}'s entries: {e:#}", block_hash.short());
                return Ok(0);
            }
        };
        let mut before: BTreeMap<(Key32, u8), i64> = BTreeMap::new();
        for (npub, kind, sats) in stored {
            if ENTRY_ORDER.contains(&kind) {
                *before.entry((npub, entry_order(kind))).or_default() += sats;
            }
        }
        let accounts: BTreeSet<(Key32, u8)> = before.keys().chain(sums.keys()).copied().collect();
        let entries: Vec<LedgerEntry> = accounts
            .into_iter()
            .filter_map(|k| {
                let delta =
                    sums.get(&k).copied().unwrap_or(0) - before.get(&k).copied().unwrap_or(0);
                (delta != 0).then_some(LedgerEntry {
                    npub: k.0,
                    path: Path::Federation,
                    kind: ENTRY_ORDER[k.1 as usize],
                    sats: delta,
                    block_hash: Some(block_hash),
                    snapshot_seq: None,
                    txid: None,
                    created_ms: now,
                    period_day: None,
                })
            })
            .collect();
        let credited: u64 = entries
            .iter()
            .filter(|e| e.kind == EntryKind::Credit && e.sats > 0)
            .map(|e| e.sats as u64)
            .sum();
        let scripts: Vec<(Key32, Vec<u8>)> = scripts.into_iter().collect();
        let r = self
            .store
            .redo_window_payout(&block_hash, &rows, &entries, &scripts);
        self.check_store("re-attributed payout", r);
        tracing::info!(block = %block_hash.short(), entries = entries.len(), credited, "federated block re-attributed after the share chain changed");
        self.state.push_entries(entries);
        for (npub, script) in scripts {
            self.state.pay_scripts.insert(npub, ScriptHex(script));
        }
        self.metrics.node_reattributed_blocks += 1;
        Ok(credited)
    }

    /// The parts of `att` this hub has a hub-share for, each to pay the snapshot its
    /// hub-share committed; the rest stays in the hub's wallet and is reported.
    fn paid_shares(
        &mut self,
        block_hash: Key32,
        att: &fed_sidecar::p2pool::Attribution,
    ) -> Vec<PaidShare> {
        let mut paid = Vec::new();
        let mut unattributed = 0u64;
        for (share_hash, sats) in &att.parts {
            // Any hub-share the hub sent, even one the node refused or never answered:
            // the sharechain's window, not that answer, says what was paid.
            match self.hub_share_seq(share_hash) {
                Some(seq) => paid.push(PaidShare {
                    share_hash: *share_hash,
                    snapshot_seq: seq,
                    sats: *sats,
                    paid_on_chain: att.listed_paid.get(share_hash).cloned().unwrap_or_default(),
                }),
                None => unattributed += sats,
            }
        }
        if unattributed > 0 {
            self.metrics.node_unattributed_sats += unattributed;
            self.alert(format!(
                "block {} paid {unattributed} of {} sats for shares with no accepted hub-share",
                block_hash.short(),
                att.hub_sats
            ));
        }
        paid
    }

    /// Whether the hub found `block_hash` on its own template (a standalone
    /// block, or one on an upstream job), rather than through its node.
    pub fn own_block(&self, block_hash: &Key32) -> bool {
        self.state
            .standalone_blocks
            .iter()
            .any(|b| &b.block_hash == block_hash)
    }

    /// The snapshot a hub-share this hub sent committed.
    pub fn hub_share_seq(&self, share: &Key32) -> Option<u32> {
        match self.store.hub_share(share) {
            Ok(row) => row.map(|r| r.snapshot_seq),
            Err(e) => {
                tracing::error!("reading hub-share {}: {e:#}", share.short());
                None
            }
        }
    }

    /// Whether a payout for `block_hash` is already recorded.
    pub fn window_paid(&self, block_hash: &Key32) -> bool {
        self.state
            .window_payouts
            .iter()
            .any(|w| &w.block_hash == block_hash)
    }

    /// Where the block watcher resumes after a restart ([`Store::fedwatch_scan_from`]).
    pub fn fedwatch_scan_from(&self) -> Option<u32> {
        self.store.fedwatch_scan_from().unwrap_or_else(|e| {
            tracing::error!("reading the block watcher's position: {e:#}");
            None
        })
    }

    /// The newest block the block watcher read ([`Store::fedwatch_scanned`]).
    pub fn fedwatch_scanned(&self) -> Option<(u32, Key32)> {
        self.store.fedwatch_scanned().unwrap_or_else(|e| {
            tracing::error!("reading the block watcher's position: {e:#}");
            None
        })
    }

    /// The federated blocks the watcher read that paid the hub and that it has not split yet, kept
    /// for a start without the node: the wallet can spend a matured one, and it is not the hub's.
    pub fn set_undecided(&mut self, blocks: Vec<(u32, Key32, u64)>) {
        if self.exposure.undecided == blocks || self.storage_error.is_some() {
            return;
        }
        let r = self.store.put_fedwatch_undecided(&blocks);
        self.check_store("blocks not split yet", r);
        self.exposure.undecided = blocks;
    }

    /// Where the watcher resumes. Not moved on once the database failed: a payout it could not
    /// take is decided again after a restart.
    pub fn set_fedwatch_position(&mut self, from: u32, scanned: Option<(u32, Key32)>) {
        if self.storage_error.is_some() {
            return;
        }
        let r = self.store.put_fedwatch_position(from, scanned);
        self.check_store("block watcher position", r);
    }

    /// `(height, hash)` of the federated blocks paid out at or after `since_ms`, which
    /// the share chain decided: not the hub's own standalone or upstream blocks.
    pub fn federated_payouts_since(&self, since_ms: u64) -> Vec<(u32, Key32)> {
        self.state
            .window_payouts
            .iter()
            .filter(|w| w.received_ms >= since_ms && !self.own_block(&w.block_hash))
            .map(|w| (w.height, w.block_hash))
            .collect()
    }

    /// The chain backend, for readers that run outside the engine lock.
    pub fn chain(&self) -> Arc<dyn ChainBackend> {
        self.chain.clone()
    }

    /// Mode A: pay every miner whose balance crossed the published minimum, or every
    /// balance above dust when the distribution interval has elapsed. A miner's
    /// balance is the sum of what each path earned it, paid in one output
    /// (TDR 06 §5.1); the payout is one entry per path, each clearing that
    /// path's part, so no path's part is paid twice.
    ///
    /// Through `bitcoind`'s wallet: signed, recorded with its ledger entries, and only then
    /// sent, so that a crash can delay a payment and cannot make a second one. `tip` is the
    /// chain's height: one the wallet could not sign is tried again at the next block. One
    /// that needs more of the wallet's coins than one transaction can spend has them merged
    /// first ([`Self::consolidate`]), and is signed once a block has the merges.
    pub fn distribute(&mut self, tip: u32) {
        if self.distribution_failed_at == Some(tip) {
            return;
        }
        let Some(plan) = self.plan_distribution() else {
            return;
        };
        // Every distribution no block has yet goes to `bitcoind` first. Its wallet keeps
        // the locks on their coins in memory only: restarted, and having lost one it was
        // sent, it would fund this one from that one's coins, and only one of the two
        // could confirm. Sent again, it holds them as spent.
        let followed = self.follow_distributions(usize::MAX, None);
        if !followed.all {
            return;
        }
        // One recorded and still not sent goes first.
        match self.store.unsent_distribution() {
            Ok(false) => {}
            Ok(true) => return,
            Err(e) => {
                tracing::error!("reading distributions: {e:#}");
                return;
            }
        }
        // One round in flight at a time: the next is signed once a block has every transaction
        // of this one. `fundrawtransaction` funds a payment from the wallet's unconfirmed change
        // too, and the change of one a fee bump replaced in this node's mempool can be gone at
        // the next block: one that took the first transaction (a miner that had not seen the
        // bump) makes the bump, its change and whatever spent that change conflicted, a
        // distribution the ledger counts paid and its miners never were.
        if followed.in_flight {
            // Nothing changes before the next block: not every tick under the engine's lock,
            // with a lookup and a resend through `bitcoind` for each one in flight.
            self.distribution_failed_at = Some(tip);
            return;
        }
        // Signed before a block has its merged coins, it could spend them unconfirmed, and
        // chain onto transactions of hundreds of inputs past what a node's mempool takes.
        if !self.follow_consolidations(None) {
            self.distribution_failed_at = Some(tip);
            return;
        }
        // More payouts than one transaction carries: one now, the rest once a block has it.
        let sats = plan.sats();
        let (chunk, count) = plan.first(self.cfg.wallet.max_outputs_per_tx);
        {
            let part = if count > 1 {
                format!(" (the first of {count} transactions)")
            } else {
                String::new()
            };
            let (txid, raw) = match self.chain.sign_payments(&self.payout_script, &chunk.txouts) {
                Ok((txid, raw)) => (Key32(txid), raw),
                Err(e) => {
                    self.distribution_failed_at = Some(tip);
                    if e.is::<TooManyInputs>() {
                        self.consolidate(sats, &e);
                    } else {
                        self.distribution_failing(format!("distribution not sent{part}: {e:#}"));
                    }
                    return;
                }
            };
            self.distribution_failed_at = (count > 1).then_some(tip);
            self.distribution_resumed();
            let fee = self.chain.payment_fee(&raw).ok().flatten();
            let meta = CandidateMeta {
                feerate_sat_vb: fee.map(|f| f.feerate_sat_vb),
                fee_sats: fee.map(|f| f.fee_sats),
                created_height: Some(tip),
            };
            if !self.record_distribution(chunk, txid, DistributionTx::Bitcoind(&raw), Some(meta)) {
                if let Err(e) = self.chain.release_payment(&raw) {
                    tracing::warn!("giving back the coins of a distribution not recorded: {e:#}");
                }
                return;
            }
            let shown = hubledger::btc::display_hex(&txid.0);
            match self.chain.broadcast_payment(&raw) {
                Ok(()) => {
                    let r = self.store.set_distribution_sent(&txid, self.now());
                    self.check_store("distribution", r);
                    tracing::info!(txid = %shown, "distribution sent{part}");
                }
                Err(e) => {
                    // Recorded `built`: it is sent first at the next block, and no other is
                    // signed until it is.
                    self.alert(format!(
                        "sending distribution {shown}{part}: {e:#}; it is recorded, and sent at \
                         the next block"
                    ));
                }
            }
        }
    }

    /// Mode A through `bitcoind`'s wallet, at each new block: see each distribution onto the
    /// chain. One in no block yet is sent again; one that a transaction spending its coins
    /// replaced is alerted, since the ledger has paid what it held and its miners have not
    /// been. Up to `limit` each block, oldest first, so that a hub's first block on a build
    /// that follows them reads its earlier ones a few at a time; all of them before a new
    /// one is signed. Whether each one read was found or sent: if not, `bitcoind` may not
    /// know its coins are spent.
    ///
    /// Each transaction the hub signed for it (the first, and each fee bump) is looked for, so
    /// that whichever a block has is the payment, even the first after a bump was sent: never
    /// read as a replacement from outside. Once a block (`tip`), one still in no block
    /// `rbf_after_blocks` after it was signed is bumped ([`Self::bump_payment`]). Whether one
    /// is still waiting for a block, too: none of a new round is signed until none is.
    fn follow_distributions(&mut self, limit: usize, tip: Option<u32>) -> Followed {
        let pending = match self.store.unconfirmed_distributions(limit) {
            Ok(p) => p,
            Err(e) => {
                tracing::error!("reading distributions: {e:#}");
                return Followed {
                    all: false,
                    in_flight: true,
                };
            }
        };
        let now = self.now();
        let mut all = true;
        let mut in_flight = false;
        for d in pending {
            // The one before may have frozen payments.
            if self.payments_frozen().is_some() {
                return Followed {
                    all: false,
                    in_flight: true,
                };
            }
            let txid = d.txid;
            // As Bitcoin Core and block explorers show it.
            let shown = hubledger::btc::display_hex(&txid.0);
            let candidates = self.payment_candidates(&txid);
            match self.resolve_payment(&txid, &candidates, d.raw.as_deref()) {
                // One the hub kept candidates for is confirmed as whichever a block has.
                Resolved::Confirmed(winner, raw, height) if !candidates.is_empty() => {
                    self.payment_confirmed(&txid, &winner, &raw, height);
                    continue;
                }
                Resolved::Confirmed(_, _, height) => {
                    let r = self.store.set_distribution_mined(&txid, Some(height));
                    self.check_store("distribution", r);
                    self.stuck_distributions.remove(&txid);
                    continue;
                }
                Resolved::Replaced => {
                    let payouts = self.distribution_txouts(&txid);
                    match self.chain.check_replacement(&txid.0, &payouts) {
                        Ok(crate::chain::ReplacementCheck::PaidByReplacement {
                            txid: winner,
                            raw,
                            height,
                        }) => {
                            let winner_key = Key32(winner);
                            if !self.record_replacement(&txid, &winner_key, &raw) {
                                in_flight = true;
                                continue;
                            }
                            self.payment_confirmed(&txid, &winner_key, &raw, height);
                        }
                        Ok(crate::chain::ReplacementCheck::NotPaid) => {
                            self.recredit_replaced_payment(&txid);
                        }
                        Ok(crate::chain::ReplacementCheck::Anchored {
                            txid: by,
                            raw,
                            height,
                        }) => {
                            let at = tip.or(self.cached_tip().map(|t| t.0)).unwrap_or(height);
                            in_flight |= self
                                .anchored_conflict(&txid, &Key32(by), &raw, height, at)
                                .is_none();
                        }
                        Ok(crate::chain::ReplacementCheck::Pending) => {
                            in_flight = true;
                        }
                        Err(e) => {
                            tracing::warn!(
                                tx = %shown,
                                "checking replacement for conflicted distribution: {e:#}; keeping in flight"
                            );
                            in_flight = true;
                        }
                    }
                    continue;
                }
                Resolved::Pending if !d.sent => {
                    in_flight = true;
                    let r = self.store.set_distribution_sent(&txid, now);
                    self.check_store("distribution", r);
                    tracing::info!(txid = %shown, "distribution sent");
                }
                Resolved::Pending => {
                    in_flight = true;
                    if let Some(tip) = tip {
                        let payouts = self.distribution_txouts(&txid);
                        self.bump_payment(&txid, "distribution", &candidates, &payouts, tip);
                    }
                }
                Resolved::Failed(e) => {
                    tracing::warn!(tx = %shown, "following a distribution: {e:#}");
                    // One sent with `sendmany` before the hub kept transactions has none
                    // to send again. One that has failed to go for an hour is alerted below
                    // and holds up no other: its coins are most likely spent elsewhere.
                    all &= d.raw.is_none()
                        || now.saturating_sub(d.created_ms) >= DISTRIBUTION_STUCK_MS;
                }
            }
            if now.saturating_sub(d.created_ms) >= DISTRIBUTION_STUCK_MS
                && self.stuck_distributions.insert(txid)
            {
                self.alert(format!(
                    "distribution {shown} is in no block an hour after it was signed; \
                     it is sent again at each block"
                ));
            }
        }
        Followed { all, in_flight }
    }

    /// `plan` needs more of `bitcoind`'s wallet's coins than one transaction can spend (`why`):
    /// its largest coins are merged into a few, recorded before they are sent as a
    /// distribution is, and followed onto the chain ([`Self::follow_consolidations`]).
    fn consolidate(&mut self, sats: u64, why: &anyhow::Error) {
        let merges = match self.chain.sign_consolidation(sats, &self.payout_script) {
            Ok(m) if m.is_empty() => return self.cannot_consolidate(why, None),
            Ok(m) => m,
            Err(e) => return self.cannot_consolidate(why, Some(&e)),
        };
        let height = self.cached_tip().map(|(h, _)| h);
        let rows: Vec<(Key32, &[u8], Option<CandidateMeta>)> = merges
            .iter()
            .map(|m| {
                let fee = self.chain.payment_fee(&m.raw).ok().flatten();
                let meta = CandidateMeta {
                    feerate_sat_vb: fee.map(|f| f.feerate_sat_vb),
                    fee_sats: fee.map(|f| f.fee_sats),
                    created_height: height,
                };
                (Key32(m.txid), &m.raw[..], Some(meta))
            })
            .collect();
        if !self.record_consolidations(&rows) {
            for m in &merges {
                if let Err(e) = self.chain.release_payment(&m.raw) {
                    tracing::warn!("giving back the coins of a merge not recorded: {e:#}");
                }
            }
            return;
        }
        for m in &merges {
            if let Err(e) = self.chain.broadcast_payment(&m.raw) {
                let shown = hubledger::btc::display_hex(&m.txid);
                tracing::warn!(tx = %shown, "sending a coin merge: {e:#}; it is recorded, and sent at the next block");
            }
        }
        let coins = merges.iter().map(|m| m.inputs).sum();
        let txids: Vec<Key32> = merges.iter().map(|m| Key32(m.txid)).collect();
        self.consolidations_sent(sats, coins, &txids);
    }

    /// See the coins merged for a distribution onto the chain, as [`Self::follow_distributions`]
    /// does distributions: each sent again at each block until one has it. Whether none is
    /// left to wait for. One in no block an hour on is alerted, once, as is one that cannot be
    /// sent for an hour; it is given up only once what spent its coins is final.
    fn follow_consolidations(&mut self, tip: Option<u32>) -> bool {
        let pending = match self.store.unconfirmed_consolidations() {
            Ok(p) => p,
            Err(e) => {
                tracing::error!("reading coin merges: {e:#}");
                return false;
            }
        };
        let now = self.now();
        let mut waiting = Vec::new();
        for (txid, raw, created_ms) in pending {
            let shown = hubledger::btc::display_hex(&txid.0);
            let late = now.saturating_sub(created_ms) >= DISTRIBUTION_STUCK_MS;
            let candidates = self.payment_candidates(&txid);
            let done = match self.resolve_payment(&txid, &candidates, Some(&raw)) {
                Resolved::Confirmed(winner, raw, height) if !candidates.is_empty() => {
                    self.payment_confirmed(&txid, &winner, &raw, height);
                    continue;
                }
                Resolved::Confirmed(_, _, height) => Some(Some(height)),
                Resolved::Replaced => {
                    tracing::warn!(tx = %shown, "a coin merge was replaced by a transaction spending its coins");
                    Some(None)
                }
                Resolved::Pending => {
                    if let Some(tip) = tip {
                        self.bump_payment(&txid, "consolidation", &candidates, &[], tip);
                    }
                    if late && self.stuck_distributions.insert(txid) {
                        self.alert(format!(
                            "coin merge {shown} is in no block an hour after it was signed; \
                             the distribution waits for it, and it is sent again at each block"
                        ));
                    }
                    None
                }
                Resolved::Failed(e) => {
                    tracing::warn!(tx = %shown, "following a coin merge: {e:#}");
                    // Only what spent its coins, once final, ends the wait: until then it may
                    // still confirm.
                    let taken = late.then(|| self.chain.check_replacement(&txid.0, &[]));
                    if matches!(taken, Some(Ok(crate::chain::ReplacementCheck::NotPaid))) {
                        Some(None)
                    } else {
                        if late && self.stuck_distributions.insert(txid) {
                            self.alert(format!(
                                "coin merge {shown} could not be sent for an hour ({e:#}): the \
                                 distribution waits for it, and it is sent again at each block"
                            ));
                        }
                        None
                    }
                }
            };
            match done {
                Some(height) => {
                    let r = self.store.set_wallet_tx_confirmed(&txid, height);
                    self.check_store("coin merge", r);
                    self.stuck_distributions.remove(&txid);
                }
                None => waiting.push(txid),
            }
        }
        if waiting.is_empty() {
            return true;
        }
        self.awaiting_consolidations(&waiting);
        false
    }

    /// Record merges of the wallet's coins ([`ChainBackend::sign_consolidation`]) before they
    /// are sent. Whether they were written: if not, none may be sent.
    #[must_use]
    pub fn record_consolidations(
        &mut self,
        merges: &[(Key32, &[u8], Option<CandidateMeta>)],
    ) -> bool {
        if self.spends_refused() {
            return false;
        }
        let r = self.store.put_consolidations(merges, self.now());
        let written = r.is_ok();
        self.check_store("coin merge", r);
        if written {
            self.metrics.consolidations += merges.len() as u64;
        }
        written
    }

    /// The merges of the wallet's coins that no block has yet: their txids.
    pub fn unconfirmed_consolidations(&self) -> Vec<Key32> {
        match self.store.unconfirmed_consolidations() {
            Ok(m) => m.into_iter().map(|(txid, _, _)| txid).collect(),
            Err(e) => {
                tracing::error!("reading coin merges: {e:#}");
                Vec::new()
            }
        }
    }

    /// A distribution of `sats` waits for `txids`, which merge `coins` of the wallet's coins.
    pub fn consolidations_sent(&mut self, sats: u64, coins: usize, txids: &[Key32]) {
        let shown: Vec<String> = txids
            .iter()
            .map(|t| hubledger::btc::display_hex(&t.0))
            .collect();
        tracing::info!(
            sats,
            coins,
            merges = txids.len(),
            "merging the wallet's coins"
        );
        self.distribution_failing(format!(
            "distribution of {sats} sats needs more of the wallet's coins than one transaction \
             can spend: merging {coins} of them in {} transactions ({}); it is paid once a block \
             has them",
            txids.len(),
            shown.join(", ")
        ));
    }

    /// A distribution its coins could not pay in one transaction (`why`) cannot have them
    /// merged: merging failed (`e`), or would not help, as the coins it needs fit in one.
    pub fn cannot_consolidate(&mut self, why: &anyhow::Error, e: Option<&anyhow::Error>) {
        let merging = match e {
            Some(e) => format!("merging the wallet's coins failed: {e:#}"),
            None => "merging the wallet's coins would not help, as the coins it needs fit in \
                     one transaction"
                .to_string(),
        };
        self.distribution_failing(format!("distribution not sent: {why:#}; {merging}"));
    }

    /// The distribution due waits for merges of coins, `txids`, to confirm. Said once: what
    /// started them said why.
    pub fn awaiting_consolidations(&mut self, txids: &[Key32]) {
        if self.distribution_failure.is_some() {
            return;
        }
        let shown: Vec<String> = txids
            .iter()
            .map(|t| hubledger::btc::display_hex(&t.0))
            .collect();
        self.distribution_failing(format!(
            "distribution waits for {} transactions merging the wallet's coins to confirm ({})",
            txids.len(),
            shown.join(", ")
        ));
    }

    /// A distribution due could not be signed, for `reason`: alerted when the reason changes,
    /// not at each try, and shown in `/health` and the metrics until one is signed.
    pub fn distribution_failing(&mut self, reason: String) {
        let since = match &self.distribution_failure {
            Some((_, old)) if *old == reason => return,
            Some((since, _)) => *since,
            None => self.now(),
        };
        self.alert(reason.clone());
        self.distribution_failure = Some((since, reason));
    }

    /// A distribution was signed: whatever held them up has passed.
    pub fn distribution_resumed(&mut self) {
        if let Some((since, _)) = self.distribution_failure.take() {
            let held_ms = self.now().saturating_sub(since);
            tracing::info!(held_ms, "distributions resumed");
        }
    }

    /// Distributions `bitcoind`'s wallet signed that no block is known to have yet.
    pub fn unconfirmed_distributions(&self) -> Vec<UnconfirmedDistribution> {
        self.store
            .unconfirmed_distributions(usize::MAX)
            .unwrap_or_else(|e| {
                tracing::error!("reading distributions: {e:#}");
                Vec::new()
            })
    }

    /// What is due now, for whichever wallet will pay it. Nothing while the database has
    /// failed: what could not be recorded is not paid. A payout script no wallet can pay,
    /// one with no address, stays owed and is alerted once: it must not hold up the rest.
    pub fn plan_distribution(&mut self) -> Option<DistributionPlan> {
        if self.storage_error.is_some() {
            return None;
        }
        if !self.ehash_redeeming.is_empty() {
            self.ehash_prune_paid();
        }
        let now = self.now();
        let interval_ms = (self.cfg.wallet.distribution_interval_days * 86_400_000.0) as u64;
        let interval_due = now.saturating_sub(self.state.last_distribution_ms) >= interval_ms;
        let mut outs = Vec::new();
        let mut unpayable = Vec::new();
        let anchor = self.anchor_script().map(<[u8]>::to_vec);
        for (npub, script) in &self.state.pay_scripts {
            if script.0.is_empty() {
                continue; // unbound: credited, not paid
            }
            // Nor to the wallet's own anchor: a payment has one output there, the hub's.
            if btc::script_to_address(&script.0, &self.cfg.network.chain).is_err()
                || anchor.as_ref() == Some(&script.0)
            {
                unpayable.push((*npub, script.0.clone()));
                continue;
            }
            // A mode B balance is the miner's to mint until it has been held its days.
            if self.ehash_holds(npub, now) {
                continue;
            }
            let bal = self.state.balance(npub);
            let bal_u = bal.max(0) as u64;
            let by_min = bal_u >= self.cfg.wallet.distribution_min_sats;
            let by_interval = interval_due && self.round_after.is_none_or(|a| *npub > a);
            if bal_u > 0 && bal_u >= self.cfg.wallet.dust_sats && (by_min || by_interval) {
                let parts: Vec<(Path, i64)> = [Path::Federation, Path::Upstream]
                    .into_iter()
                    .map(|p| (p, self.state.path_balance(npub, p)))
                    .filter(|(_, s)| *s != 0)
                    .collect();
                debug_assert_eq!(parts.iter().map(|(_, s)| *s).sum::<i64>(), bal);
                outs.push(PlannedPayout {
                    npub: *npub,
                    script: script.0.clone(),
                    parts,
                    by_interval: !by_min,
                });
            }
        }
        for (npub, script) in unpayable {
            if self.state.balance(&npub) > 0 && self.unpayable_scripts.insert(script.clone()) {
                self.alert(format!(
                    "miner {} is owed {} sats to a payout script no wallet can pay ({}): \
                     it stays owed until the miner binds another",
                    npub_encode(&npub),
                    self.state.balance(&npub),
                    hex::encode(&script[..script.len().min(40)])
                ));
            }
        }
        if outs.is_empty() {
            // Nothing is due, so nothing is held up.
            self.distribution_failure = None;
            // An interval's round that had more to pay than it turned out to is over.
            if self.round_after.take().is_some() {
                self.state.last_distribution_ms = now;
            }
            return None;
        }
        if self.follows_own_payment() {
            return None;
        }
        if let Some(why) = self.payments_shut() {
            self.distribution_failing(why);
            return None;
        }
        // Those over the minimum first; within each, by account.
        outs.sort_by_key(|o| o.by_interval);
        let txouts: Vec<TxOut> = outs
            .iter()
            .map(|o| {
                let bal = o.parts.iter().map(|(_, s)| *s).sum::<i64>() as u64;
                TxOut {
                    value: if self.cfg.cheats.underpay {
                        bal * 9 / 10
                    } else {
                        bal
                    },
                    script: o.script.clone(),
                }
            })
            .collect();
        Some(DistributionPlan {
            outs,
            txouts,
            more: false,
        })
    }

    /// Record a distribution the BDK wallet signed, `raw`, with its ledger entries, before it
    /// is sent; a restart sends it again. Whether it was written: if not, it must not be sent.
    #[must_use]
    pub fn apply_distribution(
        &mut self,
        plan: DistributionPlan,
        txid: Key32,
        raw: &[u8],
        meta: CandidateMeta,
    ) -> bool {
        self.record_distribution(plan, txid, DistributionTx::Wallet(raw), Some(meta))
    }

    /// Record a distribution the BDK wallet built for the external signer (`[wallet]
    /// psbt_dir`), `psbt`, with its ledger entries, before the PSBT is written out: `psbt`
    /// until it comes back signed. Whether it was written: if not, it must not be written out.
    #[must_use]
    pub fn apply_psbt_distribution(
        &mut self,
        plan: DistributionPlan,
        txid: Key32,
        psbt: &[u8],
        meta: CandidateMeta,
    ) -> bool {
        self.record_distribution(plan, txid, DistributionTx::Psbt(psbt), Some(meta))
    }

    /// Record a distribution, its ledger entries and the transaction it is, before it is sent.
    /// Whether it was written: if not, the hub has stopped or a concurrent debit (such as an
    /// interleaved Mode B eHash mint) invalidated the plan, and the ledger is as it was.
    pub(crate) fn record_distribution(
        &mut self,
        plan: DistributionPlan,
        txid: Key32,
        signed: DistributionTx<'_>,
        candidate: Option<CandidateMeta>,
    ) -> bool {
        if self.storage_error.is_some() || self.payments_frozen().is_some() {
            return false;
        }
        // Re-check every planned payout against live balances under the engine lock: the wallet
        // builds and signs transactions off-lock, so a concurrent debit (for example a Mode B
        // eHash mint) can reduce a miner's balance between `plan_distribution` and here.
        let now = self.now();
        for planned in &plan.outs {
            let planned_total: i64 = planned.parts.iter().map(|(_, s)| *s).sum();
            let live_total = self.state.balance(&planned.npub);
            let path_short = planned
                .parts
                .iter()
                .any(|(p, s)| *s > 0 && self.state.path_balance(&planned.npub, *p) < *s);
            if self.ehash_holds(&planned.npub, now) || live_total < planned_total || path_short {
                tracing::warn!(
                    txid = %hubledger::btc::display_hex(&txid.0),
                    miner = %npub_encode(&planned.npub),
                    planned = planned_total,
                    live = live_total,
                    "aborting distribution before broadcast: balance changed while signing"
                );
                return false;
            }
        }
        let more = plan.more;
        let reached = plan
            .outs
            .iter()
            .filter(|o| o.by_interval)
            .map(|o| o.npub)
            .max();
        let (mut d, mut entries) = self.distribution_rows(plan, txid);
        // The BDK wallet keeps the plan's order, after the anchor. `bitcoind`'s orders the outputs
        // its own way and puts the change anywhere, and two miners on one script share one output
        // there: each is recorded where its script is paid.
        let made = match signed {
            DistributionTx::Wallet(raw) | DistributionTx::Bitcoind(raw) => Some(raw.to_vec()),
            DistributionTx::Psbt(p) => crate::chain::unsigned_tx_of_psbt(p),
        };
        let wanted: Vec<(&[u8], u64)> = d.outputs.iter().map(|o| (&o.script[..], o.sats)).collect();
        if let Some(found) = made.and_then(|raw| crate::chain::match_vouts(&raw, &wanted)) {
            for (o, vout) in d.outputs.iter_mut().zip(found) {
                o.vout = vout;
            }
        }
        // An interval's round of several transactions ends with its last.
        let last_distribution_ms = if more {
            self.state.last_distribution_ms
        } else {
            d.created_ms
        };
        let meta = Meta {
            last_distribution_ms,
            ..self.meta()
        };
        let settles: Vec<(Key32, Path, i64)> =
            entries.iter().map(|e| (e.npub, e.path, -e.sats)).collect();
        if self.cfg.cheats.double_settle && self.state.distributions.len() % 2 == 0 {
            entries.clear();
        }
        if let Err(e) =
            self.store
                .put_distribution_with(&d, &entries, &settles, Some(signed), meta, candidate)
        {
            self.storage_failed("distribution", e);
            return false;
        }
        tracing::info!(
            txid = %hubledger::btc::display_hex(&txid.0),
            outputs = d.outputs.len(),
            "distribution signed and recorded"
        );
        self.state.last_distribution_ms = last_distribution_ms;
        self.round_after = if more {
            reached.or(self.round_after)
        } else {
            None
        };
        let fee = candidate.and_then(|c| c.fee_sats).unwrap_or(0);
        self.wallet_paid(d.outputs.iter().map(|o| o.sats).sum::<u64>() + fee);
        self.state.distributions.push(d);
        self.state.push_entries(entries);
        true
    }

    /// A distribution of `plan` as `txid`, and the ledger entries that pay it.
    fn distribution_rows(
        &self,
        plan: DistributionPlan,
        txid: Key32,
    ) -> (Distribution, Vec<LedgerEntry>) {
        let now = self.now();
        let mut d_outs = Vec::new();
        let mut entries = Vec::new();
        for (i, (planned, o)) in plan.outs.iter().zip(&plan.txouts).enumerate() {
            for (path, sats) in &planned.parts {
                entries.push(LedgerEntry {
                    npub: planned.npub,
                    path: *path,
                    kind: EntryKind::Payout,
                    sats: -*sats,
                    block_hash: None,
                    snapshot_seq: None,
                    txid: Some(txid),
                    created_ms: now,
                    period_day: None,
                });
            }
            d_outs.push(DistributionOutput {
                vout: i as u32,
                npub: planned.npub,
                script: planned.script.clone(),
                sats: o.value,
            });
        }
        let d = Distribution {
            txid,
            created_ms: now,
            outputs: d_outs,
        };
        (d, entries)
    }

    /// Note a transaction the wallet signed, before it leaves. Whether it was written: if
    /// not, it must not be sent, since nothing would follow it.
    #[must_use]
    pub fn record_wallet_tx(
        &mut self,
        txid: &Key32,
        raw: &[u8],
        kind: &str,
        meta: Option<CandidateMeta>,
    ) -> bool {
        if self.spends_refused() {
            return false;
        }
        let at = self.now();
        let r = self.store.put_wallet_tx(txid, raw, kind, at, meta);
        let written = r.is_ok();
        self.check_store("wallet transaction", r);
        written
    }

    /// What the wallet signed that the chain has not confirmed.
    pub fn unconfirmed_wallet_txs(&self) -> Vec<(Key32, Vec<u8>)> {
        self.store.unconfirmed_wallet_txs().unwrap_or_else(|e| {
            tracing::error!("reading wallet transactions: {e:#}");
            Vec::new()
        })
    }

    /// A transaction the wallet signed is in a block, at `height` when known.
    pub fn wallet_tx_confirmed(&mut self, txid: &Key32, height: Option<u32>) {
        let r = self.store.set_wallet_tx_confirmed(txid, height);
        self.check_store("wallet transaction", r);
    }

    /// B10: Atomically mark a replaced/conflicted payment closed on both Core and BDK
    /// wallets and re-credit every miner whose payout was debited by `origin`, so the
    /// next distribution round pays them on-chain. Idempotent if called twice.
    pub fn recredit_replaced_payment(&mut self, origin: &Key32) -> Vec<(String, Key32)> {
        let now = self.now();
        match self.store.recredit_replaced_payment(origin, now) {
            Ok((entries, dropped)) => {
                self.stuck_distributions.remove(origin);
                if !entries.is_empty() {
                    let sats: i64 = entries.iter().map(|e| e.sats).sum();
                    let count = entries.len();
                    self.state.push_entries(entries);
                    self.distribution_failed_at = None;
                    let shown = hubledger::btc::display_hex(&origin.0);
                    self.alert(format!(
                        "distribution {shown} was replaced by a transaction spending its coins: \
                         re-credited {sats} sats across {count} ledger entries for repayment"
                    ));
                }
                dropped
            }
            Err(e) => {
                self.storage_failed("replaced payment", e);
                Vec::new()
            }
        }
    }

    /// The transactions signed for the payment `origin` (`tx_candidates`), first to newest;
    /// none for one recorded before the hub kept them.
    pub fn payment_candidates(&self, origin: &Key32) -> Vec<Candidate> {
        self.store.candidates(origin).unwrap_or_else(|e| {
            tracing::error!("reading a payment's transactions: {e:#}");
            Vec::new()
        })
    }

    /// Which of a payment's transactions a block has, if one does, as `bitcoind`'s wallet says:
    /// its txid, the transaction and the height.
    fn candidate_mined(&self, candidates: &[Candidate]) -> Option<(Key32, Vec<u8>, u32)> {
        if candidates.len() < 2 {
            return None;
        }
        candidates.iter().find_map(|c| {
            match self.chain.payment_status(&c.txid.0) {
                Ok(PaymentState::Confirmed(h)) => Some((c.txid, c.raw.clone(), h)),
                Ok(_) => None,
                Err(e) => {
                    tracing::warn!(tx = %hubledger::btc::display_hex(&c.txid.0), "looking up a payment: {e:#}");
                    None
                }
            }
        })
    }

    /// Through `bitcoind`'s wallet: where the payment `origin` stands, its newest transaction
    /// (`raw` when it has no candidates) sent again if no block has it. One the node calls
    /// conflicted is replaced only if every transaction the hub signed for it is: a block may
    /// have taken the first after a bump was sent, or the newest may conflict with an older one
    /// still live, which is then the one sent.
    fn resolve_payment(
        &mut self,
        origin: &Key32,
        candidates: &[Candidate],
        raw: Option<&[u8]>,
    ) -> Resolved {
        if let Some((winner, raw, height)) = self.candidate_mined(candidates) {
            return Resolved::Confirmed(winner, raw, height);
        }
        let (live, live_raw) = match candidates.last() {
            Some(c) if candidates.len() > 1 => (c.txid, Some(c.raw.clone())),
            _ => (*origin, raw.map(<[u8]>::to_vec)),
        };
        match self.chain.resend_payment(&live.0, live_raw.as_deref()) {
            Ok(PaymentState::Confirmed(h)) => {
                Resolved::Confirmed(live, live_raw.unwrap_or_default(), h)
            }
            Ok(PaymentState::Pending) => Resolved::Pending,
            Ok(PaymentState::Conflicted) if candidates.len() > 1 => {
                let mut live_left = false;
                for c in candidates.iter().rev().filter(|c| c.txid != live) {
                    match self.chain.payment_status(&c.txid.0) {
                        Ok(PaymentState::Confirmed(h)) => {
                            return Resolved::Confirmed(c.txid, c.raw.clone(), h)
                        }
                        Ok(PaymentState::Conflicted) => {}
                        // Not known to be conflicted: kept, and sent if none is yet.
                        Ok(PaymentState::Pending) | Err(_) if live_left => {}
                        Ok(PaymentState::Pending) | Err(_) => {
                            live_left = true;
                            match self.chain.resend_payment(&c.txid.0, Some(&c.raw)) {
                                Ok(PaymentState::Confirmed(h)) => {
                                    return Resolved::Confirmed(c.txid, c.raw.clone(), h)
                                }
                                Ok(PaymentState::Conflicted) => live_left = false,
                                Ok(PaymentState::Pending) | Err(_) => {}
                            }
                        }
                    }
                }
                if live_left {
                    Resolved::Pending
                } else {
                    Resolved::Replaced
                }
            }
            Ok(PaymentState::Conflicted) => Resolved::Replaced,
            Err(e) => Resolved::Failed(e),
        }
    }

    /// Through `bitcoind`'s wallet, at each block: each payment confirmed and not yet final
    /// ([`crate::chain::PAYMENT_FINALITY`]) looked up again, in case a reorganisation took its
    /// block ([`Self::settle_watched`]).
    fn watch_payments(&mut self, tip: u32) {
        let watched = self.store.watched_payments().unwrap_or_else(|e| {
            tracing::error!("reading payments not yet final: {e:#}");
            Vec::new()
        });
        for (origin, key, _, height) in watched {
            let candidates = self.payment_candidates(&origin);
            let mut confirmed: Option<(Key32, Vec<u8>, u32)> = None;
            let mut unknown = false;
            for c in &candidates {
                match self.chain.payment_status(&c.txid.0) {
                    Ok(PaymentState::Confirmed(h)) => {
                        if c.txid == key || confirmed.is_none() {
                            confirmed = Some((c.txid, c.raw.clone(), h));
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(tx = %hubledger::btc::display_hex(&c.txid.0), "looking up a payment: {e:#}");
                        unknown = true;
                    }
                }
            }
            self.settle_watched(&origin, &key, height, confirmed, unknown, &candidates, tip);
        }
    }

    /// A payment confirmed as `key` at `height`, not yet final, looked up again at `tip`:
    /// `confirmed` is which of its `candidates` a block has now, if any (`unknown`: some could
    /// not be looked up). Still `key`: final once deep enough. Another: re-keyed to it, as a
    /// reorganisation made it the payment. None: no longer confirmed, so re-keyed to its first
    /// transaction and sent again from its newest, and bumped as it waits. Whatever it dropped
    /// that waited for the external signer.
    #[allow(clippy::too_many_arguments)]
    pub fn settle_watched(
        &mut self,
        origin: &Key32,
        key: &Key32,
        height: Option<u32>,
        confirmed: Option<(Key32, Vec<u8>, u32)>,
        unknown: bool,
        candidates: &[Candidate],
        tip: u32,
    ) -> Vec<(String, Key32)> {
        let shown = hubledger::btc::display_hex(&key.0);
        match confirmed {
            Some((txid, raw, h)) if txid == *key => {
                // Re-mined at another height (a reorganisation while the hub was away), the
                // height is put right first, final or not.
                let mut r = if height != Some(h) {
                    self.store.payment_height(origin, key, h)
                } else {
                    Ok(())
                };
                let mut is_final = false;
                if r.is_ok()
                    && tip.saturating_add(1) >= h.saturating_add(crate::chain::PAYMENT_FINALITY)
                {
                    r = self.store.payment_final(origin);
                    is_final = r.is_ok();
                }
                self.check_store("payment", r);
                if is_final {
                    self.release_losing_bump(&txid, &raw, candidates);
                }
                Vec::new()
            }
            Some((txid, raw, h)) => {
                tracing::warn!(
                    from = %shown,
                    tx = %hubledger::btc::display_hex(&txid.0),
                    "a reorganisation confirmed another of a payment's transactions"
                );
                self.payment_moved(origin, key, &txid, &raw, &raw, Some(h))
            }
            None if unknown || candidates.is_empty() => Vec::new(),
            None => {
                let newest = candidates.last().expect("not empty");
                let first = candidates
                    .iter()
                    .find(|c| c.txid == *origin)
                    .unwrap_or(newest);
                self.alert(format!(
                    "payment {shown} left the chain in a reorganisation: it is sent again, and \
                     bumped if it waits"
                ));
                let (first_raw, newest_raw) = (first.raw.clone(), newest.raw.clone());
                self.payment_moved(origin, key, origin, &first_raw, &newest_raw, None)
            }
        }
    }

    /// Off-lock variant of [`Self::settle_watched`] for `core_wallet`: returns any
    /// losing fee-bump `(newest_raw, winner_raw, newest_txid)` for the caller to
    /// unlock via `chain.release_bump` outside `Arc<Mutex<Engine>>`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn settle_watched_off_lock(
        &mut self,
        origin: &Key32,
        key: &Key32,
        height: Option<u32>,
        confirmed: Option<(Key32, Vec<u8>, u32)>,
        unknown: bool,
        candidates: &[Candidate],
        tip: u32,
    ) -> Option<(Vec<u8>, Vec<u8>, Key32)> {
        let shown = hubledger::btc::display_hex(&key.0);
        match confirmed {
            Some((txid, raw, h)) if txid == *key => {
                let mut r = if height != Some(h) {
                    self.store.payment_height(origin, key, h)
                } else {
                    Ok(())
                };
                let mut is_final = false;
                if r.is_ok()
                    && tip.saturating_add(1) >= h.saturating_add(crate::chain::PAYMENT_FINALITY)
                {
                    r = self.store.payment_final(origin);
                    is_final = r.is_ok();
                }
                self.check_store("payment", r);
                if is_final && self.cfg.wallet.descriptor_file.is_none() {
                    if let Some(newest) = candidates.last() {
                        if newest.txid != txid && candidates.iter().any(|c| c.txid == txid) {
                            return Some((newest.raw.clone(), raw, newest.txid));
                        }
                    }
                }
                None
            }
            Some((txid, raw, h)) => {
                tracing::warn!(
                    from = %shown,
                    tx = %hubledger::btc::display_hex(&txid.0),
                    "a reorganisation confirmed another of a payment's transactions"
                );
                self.payment_moved(origin, key, &txid, &raw, &raw, Some(h));
                None
            }
            None if unknown || candidates.is_empty() => None,
            None => {
                let newest = candidates.last().expect("not empty");
                let first = candidates
                    .iter()
                    .find(|c| c.txid == *origin)
                    .unwrap_or(newest);
                self.alert(format!(
                    "payment {shown} left the chain in a reorganisation: it is sent again, and \
                     bumped if it waits"
                ));
                let (first_raw, newest_raw) = (first.raw.clone(), newest.raw.clone());
                self.payment_moved(origin, key, origin, &first_raw, &newest_raw, None);
                None
            }
        }
    }

    pub(crate) fn check_store_pub(&mut self, what: &str, r: anyhow::Result<()>) {
        self.check_store(what, r);
    }

    pub(crate) fn alert_pub(&mut self, msg: String) {
        self.alert(msg);
    }

    pub(crate) fn alert_once_pub(&mut self, msg: String) {
        self.alert_once(msg);
    }

    pub(crate) fn cannot_consolidate_pub(
        &mut self,
        why: &anyhow::Error,
        e: Option<&anyhow::Error>,
    ) {
        self.cannot_consolidate(why, e);
    }

    /// Through `bitcoind`'s wallet, a payment final as `winner` (`raw`) when a fee bump of it
    /// was signed after it: the coins that bump added, locked in the wallet's memory and spent
    /// by no transaction a block has, are given back. Each bump spends what the one before it
    /// spent, so the newest holds them all. Only at finality: a reorganisation before it could
    /// still confirm the bump.
    fn release_losing_bump(&self, winner: &Key32, raw: &[u8], candidates: &[Candidate]) {
        if self.cfg.wallet.descriptor_file.is_some() {
            return;
        }
        let Some(newest) = candidates.last() else {
            return;
        };
        if newest.txid == *winner || !candidates.iter().any(|c| c.txid == *winner) {
            return;
        }
        if let Err(e) = self.chain.release_bump(&newest.raw, raw) {
            // A restarted node holds no locks: there is nothing to give back.
            tracing::info!(
                tx = %hubledger::btc::display_hex(&newest.txid.0),
                "unlocking the coins a fee bump added: {e:#}"
            );
        }
    }

    /// Payments confirmed and not yet final: `(origin, txid keyed by now, kind, height)`.
    pub fn watched_payments(&self) -> Vec<crate::store::WatchedPayment> {
        self.store.watched_payments().unwrap_or_else(|e| {
            tracing::error!("reading payments not yet final: {e:#}");
            Vec::new()
        })
    }

    /// A distribution's payouts, as its transaction pays them: what a fee bump pays again.
    pub fn distribution_txouts(&self, txid: &Key32) -> Vec<TxOut> {
        self.state
            .distributions
            .iter()
            .rev()
            .find(|d| d.txid == *txid)
            .map(|d| {
                d.outputs
                    .iter()
                    .map(|o| TxOut {
                        value: o.sats,
                        script: o.script.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Through `bitcoind`'s wallet: replace the newest of `candidates`, the transactions of the
    /// payment `origin` (a `kind`), with one paying the same `payouts` (none for a coin merge)
    /// at a higher fee, if one is due at `tip` ([`crate::chain::rbf_next_feerate`]); recorded
    /// before it is sent.
    fn bump_payment(
        &mut self,
        origin: &Key32,
        kind: &str,
        candidates: &[Candidate],
        payouts: &[TxOut],
        tip: u32,
    ) {
        // One recorded before the hub kept its fee rate and fee is not bumped: BIP-125's rules
        // are reckoned from both.
        let Some(newest) = candidates.last() else {
            return;
        };
        let (Some(rate), Some(height), Some(prev_fee)) = (
            newest.meta.feerate_sat_vb,
            newest.meta.created_height,
            newest.meta.fee_sats,
        ) else {
            return;
        };
        let Some(next) = crate::chain::rbf_next_feerate(&self.cfg.wallet, rate, height, tip) else {
            return;
        };
        if kind == "distribution" && payouts.is_empty() {
            return;
        }
        let shown = hubledger::btc::display_hex(&origin.0);
        let bump = crate::chain::Bump {
            raw: &newest.raw,
            payouts,
            feerate_sat_vb: next,
            prev_fee_sats: Some(prev_fee),
            avoid_script: &self.payout_script,
            max_feerate_sat_vb: self.cfg.wallet.max_feerate_sat_vb,
            anchor: None,
        };
        let (txid, raw) = match self.chain.bump_payment(&bump) {
            Ok(b) => b,
            Err(e) => {
                self.alert_once(format!(
                    "{kind} {shown} is in no block {} blocks after it was sent, and its fee \
                     bump to {next} sat/vB was not signed: {e:#}",
                    tip.saturating_sub(height)
                ));
                return;
            }
        };
        let fee = self.chain.payment_fee(&raw).ok().flatten();
        let release = |e: &Self| {
            // Only what the bump added: the transaction it was to replace still spends its own.
            if let Err(err) = e.chain.release_bump(&raw, &newest.raw) {
                tracing::warn!("giving back the coins of a fee bump not sent: {err:#}");
            }
        };
        // BIP-125 rule 4: at least the old fee and 1 sat/vB of its own size more.
        if let Some(f) = fee {
            let vsize =
                (f.fee_sats as f64 / f.feerate_sat_vb.max(f64::MIN_POSITIVE)).round() as u64;
            if !crate::chain::pays_for_replacement(prev_fee, f.fee_sats, vsize) {
                release(self);
                self.alert_once(format!(
                    "{kind} {shown}: its fee bump pays {} sats for {vsize} vbytes, under the {} \
                     sats it replaces and 1 sat/vB more: not sent",
                    f.fee_sats, prev_fee
                ));
                return;
            }
        }
        let meta = CandidateMeta {
            feerate_sat_vb: Some(fee.map_or(next, |f| f.feerate_sat_vb)),
            fee_sats: fee.map(|f| f.fee_sats),
            created_height: Some(tip),
        };
        let txid = Key32(txid);
        if !self.record_bump(origin, kind, &txid, &raw, meta) {
            release(self);
            return;
        }
        let bumped = hubledger::btc::display_hex(&txid.0);
        match self.chain.broadcast_payment(&raw) {
            Ok(()) => {
                tracing::info!(origin = %shown, tx = %bumped, feerate = next, "{kind} fee bumped")
            }
            Err(e) => {
                tracing::warn!(tx = %bumped, "sending a fee bump: {e:#}; it is recorded, and sent at the next block")
            }
        }
    }

    /// Record a fee bump `txid` of the payment `origin` (a `kind`) before it is sent. Whether it
    /// was written: if not, it must not be sent.
    #[must_use]
    pub fn record_bump(
        &mut self,
        origin: &Key32,
        kind: &str,
        txid: &Key32,
        raw: &[u8],
        meta: CandidateMeta,
    ) -> bool {
        if self.spends_refused() {
            return false;
        }
        let r = self
            .store
            .put_bump(origin, kind, txid, raw, meta, self.now());
        let written = r.is_ok();
        self.check_store("fee bump", r);
        if written {
            self.metrics.rbf_bumps += 1;
        }
        written
    }

    /// Whether nothing new may be signed, built for the external signer or recorded to be sent:
    /// the hub has stopped, or payments are frozen (B9).
    fn spends_refused(&self) -> bool {
        self.storage_error.is_some() || self.payments_frozen().is_some()
    }

    /// A block has `txid` (`raw`), which pays what the payment `origin` does and which the hub
    /// did not have as one of its transactions: from now on it is. It left already, so that a
    /// freeze does not stop this. Whether it was written.
    #[must_use]
    pub(crate) fn record_replacement(&mut self, origin: &Key32, txid: &Key32, raw: &[u8]) -> bool {
        if self.storage_error.is_some() {
            return false;
        }
        let kind = self
            .payment_candidates(origin)
            .first()
            .map_or_else(|| "distribution".to_string(), |c| c.kind.clone());
        let r = self.store.put_bump(
            origin,
            &kind,
            txid,
            raw,
            CandidateMeta::default(),
            self.now(),
        );
        let written = r.is_ok();
        self.check_store("a payment's replacement", r);
        written
    }

    /// The external signer signed `p` and sent it itself: a block has it, as `raw`, at
    /// `height`. It is recorded as signed and its payment confirmed as it, whether or not the
    /// signer ever answers. What of it still waited for the signer, `p` first; `None` if it was
    /// not written.
    pub fn psbt_confirmed(
        &mut self,
        p: &PendingPsbt,
        raw: &[u8],
        height: u32,
    ) -> Option<Vec<(String, Key32)>> {
        let mut dropped = vec![(p.kind.clone(), p.txid)];
        match self.store.finish_psbt(p, raw, self.now()) {
            Ok(true) => {
                if p.kind == "bump" {
                    self.metrics.rbf_bumps += 1;
                }
                dropped.extend(self.payment_confirmed(&p.origin, &p.txid, raw, height));
            }
            // Its payment is confirmed as another, or was credited again, already.
            Ok(false) => {}
            Err(e) => self.storage_failed("signed transaction", e),
        }
        self.storage_error.is_none().then_some(dropped)
    }

    /// A block has `winner`, one of the transactions signed for the payment `origin` (keyed by
    /// `origin` until now), at `height`: it is confirmed as that one ([`Self::payment_moved`]).
    pub fn payment_confirmed(
        &mut self,
        origin: &Key32,
        winner: &Key32,
        raw: &[u8],
        height: u32,
    ) -> Vec<(String, Key32)> {
        self.payment_moved(origin, origin, winner, raw, raw, Some(height))
    }

    /// The payment `origin`, keyed by `from`, is keyed by `to` (`to_raw`) from now on, sent
    /// again from `send_raw`: confirmed at `height`, or no longer confirmed (`None`). Its
    /// outputs are matched to where `to_raw` pays them, in the database and in memory alike
    /// ([`Store::set_payment`]). What it dropped that waited for the external signer.
    pub fn payment_moved(
        &mut self,
        origin: &Key32,
        from: &Key32,
        to: &Key32,
        to_raw: &[u8],
        send_raw: &[u8],
        height: Option<u32>,
    ) -> Vec<(String, Key32)> {
        let dropped = match self
            .store
            .set_payment(origin, from, to, to_raw, send_raw, height)
        {
            Ok(d) => d,
            Err(e) => {
                self.storage_failed("payment", e);
                return Vec::new();
            }
        };
        if height.is_some() {
            self.stuck_distributions.remove(origin);
        }
        for d in self
            .state
            .distributions
            .iter_mut()
            .filter(|d| d.txid == *from)
        {
            d.txid = *to;
            let wanted: Vec<(&[u8], u64)> =
                d.outputs.iter().map(|o| (&o.script[..], o.sats)).collect();
            if let Some(v) = crate::chain::match_vouts(to_raw, &wanted) {
                for (o, vout) in d.outputs.iter_mut().zip(v) {
                    o.vout = vout;
                }
            }
        }
        if to != from {
            for entry in self.state.ledger_entries.iter_mut() {
                if entry.txid == Some(*from) {
                    entry.txid = Some(*to);
                }
            }
            tracing::info!(
                from = %hubledger::btc::display_hex(&from.0),
                tx = %hubledger::btc::display_hex(&to.0),
                confirmed = height.is_some(),
                "a payment re-keyed to another of its transactions"
            );
        }
        dropped
    }

    /// Record a transaction built for the external signer (`[wallet] psbt_dir`): a coin merge,
    /// a sweep, or a fee bump of `origin`, before its PSBT is written out.
    #[must_use]
    pub fn record_psbt(
        &mut self,
        txid: &Key32,
        kind: &str,
        origin: &Key32,
        psbt: &[u8],
        meta: CandidateMeta,
    ) -> bool {
        if self.spends_refused() {
            return false;
        }
        let r = self
            .store
            .put_psbt(txid, kind, origin, psbt, meta, self.now());
        let written = r.is_ok();
        self.check_store("transaction for the external signer", r);
        written
    }

    /// What the external signer has yet to sign.
    pub fn pending_psbts(&self) -> Vec<PendingPsbt> {
        self.store.pending_psbts().unwrap_or_else(|e| {
            tracing::error!("reading transactions for the external signer: {e:#}");
            Vec::new()
        })
    }

    /// `p` came back signed and checked as `raw`: recorded before it is sent. Whether it was
    /// written: if not, it must not be sent.
    #[must_use]
    pub fn finish_psbt(&mut self, p: &PendingPsbt, raw: &[u8]) -> Option<bool> {
        if self.spends_refused() {
            return None;
        }
        match self.store.finish_psbt(p, raw, self.now()) {
            Ok(recorded) => {
                if recorded && p.kind == "bump" {
                    self.metrics.rbf_bumps += 1;
                }
                Some(recorded)
            }
            Err(e) => {
                self.storage_failed("signed transaction", e);
                None
            }
        }
    }

    /// What the ledger's accounts are owed.
    pub fn total_owed_sats(&self) -> u64 {
        self.state
            .balances
            .values()
            .map(|b| (*b).max(0) as u64)
            .sum()
    }

    /// What no sweep may touch: what the ledger owes; for the days not settled yet, what the
    /// upstream pool paid, or what the hub reckons it will owe for the work credited if that is
    /// more (B11); `[upstream] fee_reserve_sats`; and rewards not split yet. Those days' obligations are credited only
    /// when they settle, a day or more after the pool's payment arrives, and meanwhile it looks
    /// like money nobody is owed.
    pub fn sweep_reserve_sats(&self) -> u64 {
        let unsettled = self
            .store
            .upstream_payments_sats_after(self.fpps.last_settled)
            .unwrap_or_else(|e| {
                tracing::error!("reading the pool's payments: {e:#}");
                // Not knowing, keep everything.
                u64::MAX / 2
            });
        let owed = self.total_owed_sats().saturating_add(self.undecided_sats());
        let Some(u) = &self.cfg.upstream else {
            return owed.saturating_add(unsettled);
        };
        owed.saturating_add(unsettled.max(self.fpps_open_reserve_sats().unwrap_or(u64::MAX / 2)))
            .saturating_add(u.fee_reserve_sats)
    }

    /// [`Self::alert`], once for each message in a row: the wallet retries every cycle.
    /// Raised again, it is still true, so its day in `/health` runs from now.
    pub fn alert_once(&mut self, msg: String) {
        if self.alerts.last().is_some_and(|last| last.ends_with(&msg)) {
            let now = self.now();
            if let Some(at) = self.alert_times_ms.last_mut() {
                *at = now;
            }
        } else {
            self.alert(msg);
        }
    }

    /// Validate and apply a 38380 payout-binding event (from a relay or POST /binding).
    /// Anyone can send one, so it is bounded (`engine::bindings`): its size, its date,
    /// how often a key rebinds, and how many keys that never mined hold one.
    pub fn apply_binding(&mut self, ev: &Event) -> Result<(), String> {
        if ev.kind != kinds::PAYOUT_BINDING {
            return Err(format!("expected kind {}", kinds::PAYOUT_BINDING));
        }
        // The cheap checks first: a flood is refused before its signatures are.
        self.binding_shape(ev)?;
        let npub = parse_pubkey(&ev.pubkey).map_err(|e| e.to_string())?;
        self.binding_allowed(&npub)?;
        if !ev.verify() {
            return Err("bad event id or signature".into());
        }
        match ev.tag("d") {
            Some("any") => {}
            // A binding made before a key rotation names the key it knew.
            Some(d) if parse_pubkey(d).is_ok_and(|k| self.store.keys().contains(&k)) => {}
            _ => return Err("d tag must be this hub's pubkey or \"any\"".into()),
        }
        if let Some(c) = ev.tag("chain") {
            if c != self.cfg.network.chain {
                return Err(format!("binding is for chain {c}"));
            }
        }
        let script = match ev.tag("script") {
            Some(s) => hex::decode(s).map_err(|_| "script tag must be hex".to_string())?,
            None => return Err("missing script tag".into()),
        };
        // What a payee list can carry and the node takes (TDR 05): any other script
        // would be refused in the share chain's payee list, or by the wallet paying it.
        if !btc::is_standard_payout_script(&script) {
            return Err(
                "script must be a standard payout script: P2PKH, P2SH, P2WPKH, P2WSH or P2TR"
                    .into(),
            );
        }
        if let Some(addr) = ev.tag("addr") {
            let s2 = btc::address_to_script(addr, Some(&self.cfg.network.chain))
                .map_err(|e| e.to_string())?;
            if s2 != script {
                return Err("script and addr tags disagree".into());
            }
        }
        let donation_bps = match ev.tag("donation_bps") {
            Some(v) => {
                let b: u16 = v
                    .parse()
                    .map_err(|_| "donation_bps must be an integer".to_string())?;
                if b > 10_000 {
                    return Err("donation_bps must be 0-10000".into());
                }
                Some(b)
            }
            None => None,
        };
        // Mode B (amendment 54) is taken whether or not this hub mints: a hub without
        // `[ehash]` pays every balance by mode A, and holds none.
        let payout_mode = hubledger::nostr::PayoutMode::from_tags(&ev.tags)?;
        let alias = ev.tag("alias").map(|a| a.to_lowercase());
        if let Some(a) = &alias {
            let ok = (3..=24).contains(&a.len())
                && a.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
            if !ok {
                return Err("alias must be 3-24 chars of [a-z0-9-]".into());
            }
            if parse_pubkey(a).is_ok() {
                return Err("alias must not look like a key".into());
            }
            if btc::address_to_script(a, None).is_ok() {
                return Err("alias must not look like an address".into());
            }
            if let Some(owner) = self.state.aliases.get(a) {
                if *owner != npub {
                    return Err(format!("alias {a} is taken"));
                }
            }
        }
        let existing = self.state.bindings.get(&npub).cloned().unwrap_or_default();
        let newest = existing
            .pending
            .as_ref()
            .or(existing.active.as_ref())
            .map(|b| b.created_at)
            .unwrap_or(0);
        if ev.created_at <= newest {
            return Err("older than an applied binding".into());
        }
        // The tip `tick` last read: a request never waits on bitcoind under the lock.
        let script_changes = existing
            .active
            .as_ref()
            .is_some_and(|a| a.payout_script != script);
        // Mode A to mode B waits as a new script does: a mode B balance can be minted
        // into bearer tokens and redeemed to any address, so a thief with the miner's
        // key must not turn a mode A balance into them at once. A first binding, and
        // mode B to mode A, take effect at once. The mode in effect is what counts: a
        // pending mode A binding is in effect over an active mode B one.
        use hubledger::nostr::PayoutMode;
        let to_mode_b = payout_mode == PayoutMode::B
            && existing.active.is_some()
            && self.payout_mode(&npub) == PayoutMode::A;
        if let (true, Some(p)) = (
            to_mode_b
                && existing
                    .active
                    .as_ref()
                    .is_some_and(|a| a.payout_mode == PayoutMode::B),
            existing.pending.as_ref(),
        ) {
            // Replacing that pending binding would put the active mode B one back in
            // effect at once: back to mode B waits until the mode A one is active.
            return Err(format!(
                "mode A is pending with a new payout script until block {}: a change back \
                 to mode B waits until then",
                p.effective_block
            ));
        }
        let delayed = script_changes || to_mode_b;
        let tip = if delayed {
            // A change counted from block 0, or from where the chain was while bitcoind has not
            // answered since, would take effect at once, or early: the delay is what slows a
            // thief with the miner's key.
            self.tip_seen.fresh(self.now(), self.tip_fresh_ms()).ok_or(
                "the hub has not read the chain's tip lately, which a change of payout \
                     script or to mode B waits from: try again in a minute",
            )?
        } else {
            self.tip_seen.height.unwrap_or(0)
        };
        let effective_block = if delayed {
            tip + self.cfg.identity.payout_change_delay_blocks
        } else {
            tip
        };
        let b = Binding {
            event_id: ev.id.clone(),
            payout_script: script,
            donation_bps,
            alias: alias.clone(),
            public: ev.tag("public") == Some("true"),
            created_at: ev.created_at,
            effective_block,
            raw_event: Some(ev.clone()),
            payout_mode,
        };
        // A new alias takes the old one's place, which stays the miner's a while
        // (`ALIAS_HOLD_MS`): its rigs still using it go on crediting it, and no one
        // else takes it at once. A binding with no alias keeps the one it had.
        if let Some(a) = &alias {
            let previous = self.state.miners.get(&npub).and_then(|m| m.alias.clone());
            if let Some(p) = previous.filter(|p| p != a) {
                self.release_alias(&p);
            }
            self.state.aliases.insert(a.clone(), npub);
            self.claim_alias(a);
        }
        let now = self.now();
        let m = self.state.miners.entry(npub).or_insert(MinerRow {
            alias: None,
            first_seen_ms: now,
            last_seen_ms: now,
        });
        if alias.is_some() {
            m.alias = alias;
        }
        // A key that has not mined keeps its binding this long from here.
        m.last_seen_ms = now;
        let miner = m.clone();
        let st = self.state.bindings.entry(npub).or_default();
        if delayed {
            st.pending = Some(b.clone());
        } else {
            st.active = Some(b.clone());
            st.pending = None;
        }
        let st = st.clone();
        if let Err(e) = self
            .store
            .put_binding(&npub, &b, &st, &self.state.aliases, &miner)
        {
            self.storage_failed("binding", e);
            return Err("hub storage unavailable".into());
        }
        self.binding_applied(&npub);
        Ok(())
    }

    // ---- API bodies (spec §9, Reference schemas "API schemas") ----

    pub fn hub_body(&self) -> Value {
        let listen = |path: &str| {
            self.cfg
                .stratum
                .iter()
                .find(|s| s.path == path && s.protocol == "sv1")
                .map(|s| s.listen.clone())
        };
        let sv2: Vec<Value> = self
            .sv2_authority_pubkey
            .as_ref()
            .map(|authority_pubkey| {
                self.cfg
                    .stratum
                    .iter()
                    .filter(|s| s.protocol == "sv2")
                    .map(|s| {
                        json!({
                            "listen": s.listen,
                            "path": s.path,
                            "authority_pubkey": authority_pubkey,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut paths = vec!["federation"];
        if self.upstream_served() {
            paths.push("upstream");
        }
        // The upstream path mines for the pool `[upstream]` names (TDR 06
        // §5.2), else solo to the hub (step 1).
        let upstream = self.upstream_enabled().then(|| {
            let mut u = self.upstream_body();
            u["listen"] = json!(listen("upstream"));
            u
        });
        json!({
            "npub": npub_encode(&self.hub),
            "pubkey": self.hub.hex(),
            "chain": self.cfg.network.chain,
            "mode": if (self.sidecar.is_some() || self.node_has_work) && !self.standalone_fallback { "federated" } else { "standalone" },
            "federation_id": self.federation_id,
            "params_hash": self.federation_id,
            "genesis_share_hash": self.node_genesis.as_deref()
                .or(self.network_params.as_ref().map(|p| p.genesis_share_hash.as_str())),
            "api_version": hubledger::canon::API_VERSION,
            "software_version": env!("CARGO_PKG_VERSION"),
            "fee_bps": self.cfg.identity.fee_bps,
            "donation_bps": self.cfg.identity.donation_bps,
            "project_script": self.project_script.as_ref().map(hex::encode),
            "project_address": self.project_script.as_ref().and_then(|s| btc::script_to_address(s, &self.cfg.network.chain).ok()),
            "donation_owed_sats": self.state.balance(&PROJECT_ACCOUNT).max(0),
            // The default mode; with `[ehash]` a miner may bind mode B (amendment 54).
            "payout_mode": "A",
            "payout_modes": if self.mint.is_some() { json!(["A", "B"]) } else { json!(["A"]) },
            "payout_script": hex::encode(&self.payout_script),
            "distribution": {
                "interval_days": self.cfg.wallet.distribution_interval_days,
                "min_sats": self.cfg.wallet.distribution_min_sats,
                "dust_sats": self.cfg.wallet.dust_sats,
            },
            "coinbase_maturity": self.cfg.wallet.coinbase_maturity,
            "hub_share_days": self.cfg.storage.hub_share_days,
            "wallet": if self.cfg.wallet.descriptor_file.is_some() { "bdk" } else { "bitcoind" },
            "payout_change_delay_blocks": self.cfg.identity.payout_change_delay_blocks,
            "template_source": "gbt",
            "template_refresh_secs": self.cfg.bitcoind.template_refresh_secs,
            "template_policy": { "node": "core", "options": {} },
            "stratum": {
                "federation": listen("federation"),
                "upstream": listen("upstream"),
                "split": listen("split"),
                "sv2": sv2,
            },
            "split": self.cfg.stratum.iter().any(|s| s.path == "split").then(|| self.split_hub_body()),
            "paths": paths,
            "upstream": upstream,
            "upstream_pool": self.cfg.upstream.as_ref().map(|u| u.pool.clone()),
            "relays": self.cfg.identity.relays,
            // The origin a NIP-98 token without `hub=` must name (`nip98`).
            "public_base_url": self.cfg.api.public_base_url,
            "p2pool_api": (self.cfg.sidecar.node_url.is_some()
                && self.cfg.api.public_base_url.starts_with("https://")
                && std::env::var("HB_NODE_API").as_deref() == Ok("true"))
                .then(|| format!("{}/node",self.cfg.api.public_base_url.trim_end_matches('/'))),
            "seeds": [],
            "mint_url": self.ehash_hub_json().map(|e| e["mint_url"].clone()),
            "ehash": self.ehash_hub_json(),
            "receipts_retention_days": self.cfg.storage.receipts_days_after_maturity,
            "alpha_fp": self.state.federation.ledger.alpha_fp.to_string(),
            "scoring_version": if self.state.federation.ledger.clock.is_some(){2}else{1},
            "q_work":self.state.federation.ledger.clock.map(|c| c.q_work.to_string()),
            "rescale_log2_threshold": self.state.federation.ledger.rescale_log2_threshold,
        })
    }

    fn receipt_json(sr: &StoredReceipt) -> Value {
        let r = &sr.receipt;
        json!({
            "seq": sr.seq,
            "share_hash": r.share_hash,
            "path": r.path,
            "miner_npub": r.miner_npub,
            "local_target": r.local_target,
            "snapshot_seq": r.snapshot_seq,
            "scale_gen": r.scale_gen,
            "d_fp_after": r.d_fp_after.to_string(),
            "stored_score_after": r.stored_score_after.to_string(),
            "total_stored_after": r.total_stored_after.to_string(),
            "unix_ms": r.unix_ms,
            "sig": hex::encode(r.sig),
            "hex": hex::encode(r.to_bytes()),
        })
    }

    /// The miner's receipts on `path` after `since`.
    pub fn receipts_body(&self, path: Path, npub: &Key32, since: u64, limit: usize) -> Value {
        let limit = limit.clamp(1, 1000);
        let mut page = self
            .store
            .receipts_after(path, npub, since, limit + 1)
            .unwrap_or_else(|e| {
                tracing::error!("reading receipts: {e:#}");
                vec![]
            });
        let more = page.len() > limit;
        page.truncate(limit);
        json!({
            "path": path,
            "receipts": page.iter().map(Self::receipt_json).collect::<Vec<_>>(),
            "next": if more { page.last().map(|r| r.seq) } else { None },
        })
    }

    fn served_header(&self, s: &StoredSnapshot) -> SnapshotHeader {
        let mut h = s.header.clone();
        if self.cfg.cheats.stale_proof {
            h.total_stored = h.total_stored.wrapping_add(1);
        }
        h
    }

    pub fn ledger_body(&self, path: Path, seq: u32) -> Result<Value, ApiError> {
        let s = self.snapshot(path, seq)?;
        let h = self.served_header(&s);
        Ok(json!({
            "header": h,
            "header_hex": hex::encode(h.to_bytes()),
            "hub_ledger_root": hex::encode(h.hub_ledger_root()),
            "referenced_by": s.referenced_by,
            "donation_bps_committed": h.donation_bps_committed,
        }))
    }

    /// A snapshot of `path` from the memory cache or the store.
    fn load_snapshot(&self, path: Path, seq: u32) -> Option<StoredSnapshot> {
        self.read_snapshot(path, seq).unwrap_or_else(|e| {
            tracing::error!("{e:#}");
            None
        })
    }

    /// [`Self::load_snapshot`], one the database could not give apart from one it does not have:
    /// what is owed is never reckoned without a snapshot that was not read.
    fn read_snapshot(&self, path: Path, seq: u32) -> anyhow::Result<Option<StoredSnapshot>> {
        use anyhow::Context as _;
        if let Some(s) = self.state.path(path).snapshots.get(&seq) {
            return Ok(Some(s.clone()));
        }
        self.store
            .snapshot(path, seq)
            .with_context(|| format!("reading {} snapshot {seq}", path.as_str()))
    }

    fn snapshot(&self, path: Path, seq: u32) -> Result<StoredSnapshot, ApiError> {
        match self.load_snapshot(path, seq) {
            Some(s) => Ok(s),
            None if seq > 0 && seq < self.state.path(path).next_snapshot_seq => Err(
                ApiError::Gone(format!("{} snapshot {seq} was pruned", path.as_str())),
            ),
            None => Err(ApiError::NotFound(format!(
                "no snapshot {seq} on path {}",
                path.as_str()
            ))),
        }
    }

    /// The kind-38381 event for a snapshot header (Reference schemas): signed
    /// by the hub, `d = <path>:<seq>`, the header's bytes as its content. An
    /// upstream snapshot has no share chain coinbase to commit its root, so
    /// this signature is its commitment (spec §8, audit rule 3 on that path).
    /// It is built from the stored header with a fixed `created_at` and
    /// deterministic signatures, so the same snapshot always gives the same
    /// event and the hub need not store it.
    pub fn snapshot_event(&self, h: &SnapshotHeader, referenced_by: Option<Key32>) -> Event {
        Self::snapshot_event_by(&self.key, &self.cfg.network.chain, h, referenced_by)
    }

    /// [`Self::snapshot_event`] by `key` on `chain`, for a caller that has let go of
    /// the engine.
    pub fn snapshot_event_by(
        key: &SigningKey,
        chain: &str,
        h: &SnapshotHeader,
        referenced_by: Option<Key32>,
    ) -> Event {
        use hubledger::nostr::tag;
        let mut tags = vec![
            tag("d", format!("{}:{}", h.path.as_str(), h.snapshot_seq)),
            tag("path", h.path.as_str()),
            tag("seq", h.snapshot_seq.to_string()),
            tag("scale_gen", h.scale_gen.to_string()),
            tag("root", hex::encode(h.hub_ledger_root())),
            tag("tree_root", h.tree_root.hex()),
            tag("total_stored", h.total_stored.to_string()),
            tag("leaf_count", h.leaf_count.to_string()),
            tag("chain", chain),
        ];
        if let Some(s) = referenced_by {
            tags.push(tag("share", s.hex()));
        }
        Event::new_signed(
            key,
            kinds::SNAPSHOT_HEADER,
            tags,
            hex::encode(h.to_bytes()),
            h.taken_at_ms / 1000,
        )
    }

    /// The snapshots the hub keeps on `path` after `after`, oldest first, at most
    /// `limit` (1 to 1000), and whether there are more: what `/snapshots` lists. A read
    /// of the store alone, which the API makes on its own connection, off the engine
    /// lock.
    pub fn snapshot_rows(
        store: &Store,
        path: Path,
        after: u32,
        limit: usize,
    ) -> (Vec<HeaderRow>, bool) {
        let limit = limit.clamp(1, 1000);
        let mut rows = store
            .snapshot_headers(path, after, limit + 1)
            .unwrap_or_else(|e| {
                tracing::error!("reading {} snapshots: {e:#}", path.as_str());
                vec![]
            });
        let more = rows.len() > limit;
        rows.truncate(limit);
        (rows, more)
    }

    /// `/snapshots`: [`Self::snapshot_rows`], each with its kind-38381 event: on the
    /// upstream path, the auditor's list of what to check (rules 1, 3 and 4; TDR 06
    /// §5.9). A thousand signatures take a while, so the API makes them with the key
    /// and chain it copied out of the engine.
    pub fn snapshots_body(
        key: &SigningKey,
        chain: &str,
        path: Path,
        rows: &[HeaderRow],
        more: bool,
    ) -> Value {
        let list: Vec<Value> = rows
            .iter()
            .map(|(h, by)| {
                json!({
                    "snapshot_seq": h.snapshot_seq,
                    "taken_at_ms": h.taken_at_ms,
                    "hub_ledger_root": hex::encode(h.hub_ledger_root()),
                    "referenced_by": by,
                    "event": Self::snapshot_event_by(key, chain, h, *by),
                })
            })
            .collect();
        json!({
            "path": path,
            "snapshots": list,
            "next": if more { rows.last().map(|(h, _)| h.snapshot_seq) } else { None },
        })
    }

    pub fn proof_body(&mut self, path: Path, seq: u32, npub: &Key32) -> Result<Value, ApiError> {
        self.metrics.proof_requests += 1;
        let s = self.snapshot(path, seq)?;
        let idx = s
            .leaves
            .iter()
            .position(|l| &l.miner_npub == npub)
            .ok_or_else(|| {
                ApiError::NotFound(format!("{} has no leaf in snapshot {seq}", npub.short()))
            })?;
        let hashes: Vec<Hash32> = s.leaves.iter().map(|l| l.hash()).collect();
        let path = merkle::proof(&hashes, idx);
        let leaf = &s.leaves[idx];
        let h = self.served_header(&s);
        Ok(json!({
            "path": path,
            "snapshot_seq": seq,
            "leaf": leaf,
            "leaf_hex": hex::encode(leaf.to_bytes()),
            "path": path,
            "tree_root": h.tree_root,
            "header_hex": hex::encode(h.to_bytes()),
        }))
    }

    /// The hub's key rotations (kind 1382), oldest first: how an auditor who knows
    /// any of its keys reaches the current one.
    pub fn key_rotations_body(&self) -> Result<Value, ApiError> {
        let pairs = self
            .store
            .key_rotations()
            .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
        Ok(json!({
            "rotations": pairs
                .iter()
                .map(|(r, c)| json!({ "rotation": r, "confirmation": c }))
                .collect::<Vec<_>>(),
        }))
    }

    pub fn rescales_body(&self, path: Path) -> Value {
        json!({
            "path": path,
            "rescales": self.state.path(path).rescales.iter().map(|r| json!({
                "scale_gen_old": r.scale_gen_old,
                "scale_gen_new": r.scale_gen_new,
                "factor_fp": r.factor_fp.to_string(),
                "at_snapshot_seq": r.at_snapshot_seq,
                "sig": hex::encode(r.sig),
                "hex": hex::encode(r.to_bytes()),
            })).collect::<Vec<_>>()
        })
    }

    pub fn window_body(&self, block: &Key32) -> Result<Value, ApiError> {
        if let Some(w) = self
            .state
            .window_payouts
            .iter()
            .find(|w| &w.block_hash == block)
        {
            let shares = self
                .store
                .payout_shares(block)
                .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
            return Ok(json!({
                "block_hash": w.block_hash,
                "path": Path::Federation,
                "height": w.height,
                "total_sats": w.total_sats,
                "donation_sats": w.donation_sats,
                "matured": true,
                "shares": shares.iter().map(|s| json!({"share_hash": s.share_hash, "snapshot_seq": s.snapshot_seq, "sats": s.sats})).collect::<Vec<_>>(),
            }));
        }
        // A standalone block before maturity: the block is the hub-share and names
        // the snapshot its coinbase committed, so auditors can check it right away.
        // A block found on an upstream job names its upstream snapshot: no
        // federation snapshot is paid from it, and an auditor of the
        // federation path leaves it out.
        let b = self
            .state
            .standalone_blocks
            .iter()
            .find(|b| &b.block_hash == block)
            .ok_or_else(|| ApiError::NotFound("no payout for that block".into()))?;
        Ok(json!({
            "block_hash": b.block_hash,
            "path": b.path,
            "height": b.height,
            "total_sats": b.value,
            "donation_sats": 0,
            "matured": false,
            "shares": [{"share_hash": b.block_hash, "snapshot_seq": b.snapshot_seq, "sats": b.value}],
        }))
    }

    /// The hub-shares that committed a snapshot in `from..=to`, oldest first,
    /// at most `limit`, whatever the node made of them: those after the
    /// hub-share `after` (the last answer's `next`), else from `offset` rows in.
    /// Each has its proof at `/hubshare`: audit rule 7 counts the proven work of
    /// those the sharechain does not show, since a share the node refused (past
    /// median time in a burst) or the chain orphaned was still mined, and still
    /// credited. A read of the store alone, which the API makes on its own
    /// connection, off the engine lock.
    pub fn hub_shares_body(
        store: &Store,
        from: u32,
        to: u32,
        after: Option<&Key32>,
        offset: usize,
        limit: usize,
    ) -> Result<Value, ApiError> {
        let page = match after {
            Some(a) => store
                .hub_shares_after(from, to, a, limit)
                .map_err(|e| ApiError::Internal(format!("{e:#}")))?
                .ok_or_else(|| {
                    ApiError::Gone(format!(
                        "no hub-share {a} to page from: it was pruned, start again"
                    ))
                })?,
            None => store
                .hub_shares_page(from, to, offset, limit)
                .map_err(|e| ApiError::Internal(format!("{e:#}")))?,
        };
        let truncated = page.len() == limit;
        let next = page.last().filter(|_| truncated).map(|r| r.share_hash);
        let rows: Vec<Value> = page
            .iter()
            .map(|r| {
                json!({
                    "share_hash": r.share_hash,
                    "snapshot_seq": r.snapshot_seq,
                    "accepted": r.accepted,
                    "reason": r.reason,
                })
            })
            .collect();
        Ok(json!({
            "from_seq": from,
            "to_seq": to,
            "truncated": truncated,
            "next": next,
            "hub_shares": rows,
        }))
    }

    /// Those of `shares` in flight to the node, with what the engine knows of them: in
    /// the store, their row still says what a restart would have to assume.
    pub fn hub_shares_in_flight(&self, shares: &[Key32]) -> HashMap<Key32, HubShareRow> {
        shares
            .iter()
            .filter_map(|s| self.node_pending.get(s).map(|p| (*s, p.row.clone())))
            .collect()
    }

    /// A hub-share sent to the P2Poolv2 node: the snapshot it committed, and the
    /// header, coinbase and merkle branch that prove the commitment. `in_flight`
    /// is [`Self::hub_shares_in_flight`]; the rest is read from `store`, off the
    /// engine lock.
    pub fn hubshare_body(
        store: &Store,
        in_flight: &HashMap<Key32, HubShareRow>,
        share: &Key32,
    ) -> Result<Value, ApiError> {
        Self::hub_share_proof_json(store, in_flight, share)
            .map_err(|e| ApiError::Internal(format!("{e:#}")))?
            .ok_or_else(|| ApiError::NotFound("no hub-share with that hash".into()))
    }

    /// `hubshare_body`'s answer for each of `shares` the hub still has, to spare an
    /// auditor a request per share.
    pub fn hub_share_proofs_body(
        store: &Store,
        in_flight: &HashMap<Key32, HubShareRow>,
        shares: &[Key32],
    ) -> Result<Value, ApiError> {
        let mut proofs = Vec::with_capacity(shares.len());
        for share in shares {
            let proof = Self::hub_share_proof_json(store, in_flight, share)
                .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
            proofs.extend(proof);
        }
        Ok(json!({ "proofs": proofs }))
    }

    fn hub_share_proof_json(
        store: &Store,
        in_flight: &HashMap<Key32, HubShareRow>,
        share: &Key32,
    ) -> anyhow::Result<Option<Value>> {
        let row = match in_flight.get(share) {
            Some(row) => Some(row.clone()),
            None => store.hub_share(share)?,
        };
        let Some(row) = row else {
            return Ok(None);
        };
        let Some((header, coinbase, branch)) = store.hub_share_proof(share)? else {
            return Ok(None);
        };
        Ok(Some(json!({
            "share_hash": row.share_hash,
            "snapshot_seq": row.snapshot_seq,
            "accepted": row.accepted,
            "header_hex": hex::encode(header),
            "coinbase_hex": hex::encode(coinbase),
            "branch": branch.iter().map(hex::encode).collect::<Vec<_>>(),
        })))
    }

    pub fn is_public_miner(&self, npub: &Key32) -> bool {
        self.state
            .bindings
            .get(npub)
            .and_then(|b| b.active.as_ref())
            .is_some_and(|b| b.public)
    }

    /// The miner's page. Both ledgers, every worker and the balance by path;
    /// Aggregate hub hashrate and miner/worker counts from in-memory worker stats.
    pub fn hub_stats(&self) -> Value {
        let now = self.now();
        let max_vardiff = self
            .cfg
            .stratum
            .iter()
            .map(|s| s.vardiff_target_secs)
            .max()
            .unwrap_or(15);
        let expected = max_vardiff
            .saturating_mul(2)
            .saturating_mul(1000)
            .min(600_000);
        let online_window = expected.max(60_000);
        let cut_5m = now.saturating_sub(300_000);
        let cut_1h = now.saturating_sub(3_600_000);
        let cut_24h = now.saturating_sub(86_400_000);

        // Single pass over workers; group split-port rows so a worker counts once.
        let mut by_worker: HashMap<(Key32, &str), u64> = HashMap::new();
        let mut w5m = 0.0_f64;
        let mut w1h = 0.0_f64;
        let mut w24h = 0.0_f64;
        for (k, w) in &self.state.workers {
            let start = w.recent.partition_point(|(t, _)| *t < cut_24h);
            for &(t, wt) in w.recent.range(start..) {
                let d = wt as f64 / 65536.0;
                w24h += d;
                if t >= cut_1h {
                    w1h += d;
                    if t >= cut_5m {
                        w5m += d;
                    }
                }
            }
            let entry = by_worker.entry((k.npub, k.name.as_str())).or_insert(0);
            if w.last_share_ms > *entry {
                *entry = w.last_share_ms;
            }
        }
        let mut total_miners: std::collections::HashSet<Key32> = std::collections::HashSet::new();
        let mut active_miners: std::collections::HashSet<Key32> = std::collections::HashSet::new();
        let mut online_workers = 0u64;
        for ((npub, _), last_ms) in &by_worker {
            total_miners.insert(*npub);
            if now.saturating_sub(*last_ms) <= online_window {
                online_workers += 1;
                active_miners.insert(*npub);
            }
        }
        json!({
            "hashrate_5m": w5m * 4_294_967_296.0 / 300.0,
            "hashrate_1h": w1h * 4_294_967_296.0 / 3600.0,
            "hashrate_24h": w24h * 4_294_967_296.0 / 86_400.0,
            "active_miners": active_miners.len(),
            "total_miners": total_miners.len(),
            "online_workers": online_workers,
            "total_workers": by_worker.len(),
            "blocks_found": self.metrics.blocks_found,
        })
    }

    /// The miner's page. Both ledgers, every worker's stats, and `receipts_recent` on `path`.
    pub fn miner_body(&self, path: Path, npub: &Key32) -> Value {
        let now = self.now();
        let binding = self.state.bindings.get(npub).cloned().unwrap_or_default();
        let bview = |b: &Binding| {
            // An address miner's binding has no event; its address is its script's.
            let addr = match &b.raw_event {
                Some(ev) => ev.tag("addr").map(str::to_string),
                None => btc::script_to_address(&b.payout_script, &self.cfg.network.chain).ok(),
            };
            json!({
                "event_id": b.raw_event.as_ref().map(|_| &b.event_id),
                "script": hex::encode(&b.payout_script),
                "addr": addr,
                "donation_bps": b.donation_bps,
                "effective_block": b.effective_block,
            })
        };
        let ledger_view = |p: Path| {
            let pl = self.state.path(p);
            let stored = pl.ledger.stored(npub);
            let total = pl.ledger.total_stored;
            json!({
                "stored_score": stored.to_string(),
                "real_score": mul_q64(stored, pl.ledger.d_fp).to_string(),
                "share_of_hub_ppm": if total == 0 { 0 } else { (U256::from(stored) * U256::from(1_000_000u64) / U256::from(total)).low_u64() },
                "snapshot_seq": pl.newest_seq(),
                "scale_gen": pl.ledger.scale_gen,
            })
        };
        // One entry per worker. A worker on a split port has a row per path
        // (TDR 06 §5.3): its counters and hashrates add up, `by_path` and
        // `work_today` keep the paths apart, and `split` and `path` are its
        // session's while it is connected.
        let mut named: BTreeMap<&str, [Option<&WorkerStats>; 2]> = BTreeMap::new();
        for (k, w) in self.state.workers.iter().filter(|(k, _)| &k.npub == npub) {
            named.entry(k.name.as_str()).or_default()[k.path.byte() as usize] = Some(w);
        }
        let rate = |w: &WorkerStats, secs: u64| {
            let cutoff = now.saturating_sub(secs * 1000);
            let work: f64 = w
                .recent
                .iter()
                .filter(|(t, _)| *t >= cutoff)
                .map(|(_, wt)| *wt as f64 / 65536.0)
                .sum();
            work * 4_294_967_296.0 / secs as f64
        };
        let expected = (2 * self.cfg.stratum[0].vardiff_target_secs * 1000).min(600_000);
        let paths = [Path::Federation, Path::Upstream];
        let workers: Vec<Value> = named
            .iter()
            .map(|(name, rows)| {
                let all = || rows.iter().flatten();
                let sum = |f: &dyn Fn(&WorkerStats) -> u64| all().map(|w| f(w)).sum::<u64>();
                let hashrate = |secs| all().map(|w| rate(w, secs)).sum::<f64>();
                let last_share_ms = all().map(|w| w.last_share_ms).max().unwrap_or(0);
                let route = self.routes.get(&(*npub, name.to_string()));
                // Its session's path, else the path of its newest share.
                let path = route.map(|r| r.path).or_else(|| {
                    paths
                        .iter()
                        .filter_map(|p| rows[p.byte() as usize].map(|w| (w.last_share_ms, *p)))
                        .max_by_key(|(t, p)| (*t, std::cmp::Reverse(p.byte())))
                        .map(|(_, p)| p)
                });
                let by_path = |p: Path| {
                    rows[p.byte() as usize].map(|w| {
                        json!({
                            "accepted": w.accepted,
                            "stale": w.stale,
                            "rejected": w.rejected,
                            "last_share_ms": w.last_share_ms,
                            "hashrate_1h": rate(w, 3600),
                        })
                    })
                };
                let today = |p: Path| {
                    rows[p.byte() as usize]
                        .map_or(0, |w| w.today.today(now))
                        .to_string()
                };
                json!({
                    "name": name,
                    "path": path,
                    "split": route.map(|r| r.split.label()),
                    "split_upstream_bps": route.map(|r| r.bps),
                    "switches": route.map(|r| r.switches),
                    "online": now.saturating_sub(last_share_ms) <= expected.max(60_000),
                    "last_share_ms": last_share_ms,
                    "hashrate_5m": hashrate(300),
                    "hashrate_1h": hashrate(3600),
                    "hashrate_24h": hashrate(86_400),
                    "hashrate_is_estimate": true,
                    "accepted": sum(&|w| w.accepted),
                    "stale": sum(&|w| w.stale),
                    "rejected": sum(&|w| w.rejected),
                    "best_share_diff": all().map(|w| w.best_share_diff).fold(0.0, f64::max),
                    "work_today": { "federation": today(Path::Federation), "upstream": today(Path::Upstream) },
                    "by_path": { "federation": by_path(Path::Federation), "upstream": by_path(Path::Upstream) },
                })
            })
            .collect();
        // The miner's own entries and payouts, from the store's indexes by account: not a
        // walk over every ledger entry and distribution under the lock, on a public page.
        let mut by_block: BTreeMap<(String, Path), i64> = BTreeMap::new();
        for (b, p, sats) in self.store.miner_block_sums(npub).unwrap_or_else(|e| {
            tracing::error!("reading a miner's entries: {e:#}");
            vec![]
        }) {
            *by_block.entry((b.hex(), p)).or_default() += sats;
        }
        // What each payment settled: an id met twice on chain is one obligation paid twice
        // (rule 5, amendment 62).
        let mut settled: HashMap<Key32, Vec<Value>> = HashMap::new();
        for (txid, p, id, sats) in self.store.miner_obligations(npub).unwrap_or_else(|e| {
            tracing::error!("reading what a miner's payouts settled: {e:#}");
            vec![]
        }) {
            settled
                .entry(txid)
                .or_default()
                .push(json!({ "path": p, "id": id.hex(), "sats": sats }));
        }
        let payouts: Vec<Value> = self
            .store
            .miner_payouts(npub)
            .unwrap_or_else(|e| {
                tracing::error!("reading a miner's payouts: {e:#}");
                vec![]
            })
            .into_iter()
            // The txid as Bitcoin Core and block explorers show it.
            .map(|(txid, vout, sats, height)| json!({"txid": btc::display_hex(&txid.0), "vout": vout, "sats": sats, "confirmed_height": height, "obligations": settled.get(&txid).cloned().unwrap_or_default()}))
            .collect();
        let recent: Vec<Value> = self
            .store
            .receipts_recent(path, npub, RECEIPTS_IN_MINER_VIEW)
            .unwrap_or_else(|e| {
                tracing::error!("reading receipts: {e:#}");
                vec![]
            })
            .iter()
            .map(Self::receipt_json)
            .collect();
        json!({
            "npub": npub_encode(npub),
            "alias": self.state.miners.get(npub).and_then(|m| m.alias.clone()),
            "binding": binding.active.as_ref().map(|b| {
                let mut v = bview(b);
                v["pending"] = binding.pending.as_ref().map(bview).unwrap_or(Value::Null);
                v
            }),
            "warning": if binding.active.is_none() { Some("no payout binding: shares are credited but nothing is paid until you bind a payout script") } else { None },
            "ledgers": {
                "federation": ledger_view(Path::Federation),
                "upstream": if self.upstream_served() { ledger_view(Path::Upstream) } else { Value::Null },
            },
            "workers": workers,
            "balance": {
                "pending_sats": self.state.balance(npub),
                "by_path": {
                    "federation": self.state.path_balance(npub, Path::Federation),
                    "upstream": self.state.path_balance(npub, Path::Upstream),
                },
                "by_block": by_block.into_iter().map(|((b, p), s)| json!({"block_hash": b, "path": p, "sats": s, "matured": true})).collect::<Vec<_>>(),
            },
            "payouts": payouts,
            "receipts_path": path,
            "receipts_recent": recent,
            "audit": { "last_run_ms": null, "rules": {} },
        })
    }

    /// How old the tip the driver last read may be and still be the chain's.
    fn tip_fresh_ms(&self) -> u64 {
        (10 * self.cfg.bitcoind.tip_poll_ms).max(30_000)
    }

    /// What `/health` answers. bitcoind is as `tick` last read it, which it does every
    /// `tip_poll_ms`: the request never waits on it.
    pub fn health_body(&self) -> Value {
        let now = self.now();
        let t = self.tip_seen;
        let reachable = t.fresh(now, self.tip_fresh_ms()).is_some();
        // True for as long as the fork or the other rules are, and never crowded out: first.
        let mut standing = self.guard_alerts();
        standing.extend(self.node_alerts());
        standing.extend(self.exposure_alerts());
        json!({
            "ok": reachable && !self.jobs.is_empty() && self.storage_error.is_none(),
            "bitcoind": { "reachable": reachable, "height": t.height, "read_ms_ago": now.saturating_sub(t.at_ms) },
            "sidecar": { "configured": self.sidecar.is_some() || self.node_configured(), "standalone_fallback": self.standalone_fallback, "missed_refreshes": self.missed_refreshes },
            // The node cannot follow the federation's share chain, and is to be resynced.
            "node_fork": self.node_fork_json(),
            // The node was built with other rules than the federation's, and is to be rebuilt.
            "node_rules": self.node_rules_json(),
            // The node refuses the payout lists the hub names it.
            "node_root_refused": self.node_root_json(),
            "last_snapshot_ms": self.last_snapshot_ms,
            "last_hub_share_ms": self.last_hub_share_ms,
            "uptime_ms": now.saturating_sub(self.started_ms),
            "upstream": self.cfg.upstream.as_ref().map(|_| json!({
                "link": if self.upstream_session_up() { "up" } else { "down" },
                "protocol": self.upstream_active_pool().1.protocol,
                "outage": self.sv2.outage.as_ref().map(|o| json!({ "since_ms": o.start_ms, "reason": o.reason, "routed_ms": o.routed_ms })),
            })),
            // A distribution due and not signed: the wallet cannot fund it, or waits for its
            // coins to be merged.
            "distribution": self.distribution_failure.as_ref().map(|(since, reason)| json!({ "failing_since_ms": since, "reason": reason })),
            // What the wallet may pay, and why it may not (B9).
            "payments": self.guard_json(),
            "alerts": standing.iter().copied().chain(self
                .alerts
                .iter()
                .zip(self.alert_times_ms.iter())
                .rev()
                // An alert is gone a day after it was last raised, but for a store
                // failure's: that stops the hub until it is restarted, and is true for
                // as long.
                .filter(|(msg, ts)| {
                    now.saturating_sub(**ts) <= 86_400_000
                        || self.storage_error.as_ref().is_some_and(|e| msg.ends_with(e.as_str()))
                })
                .map(|(msg, _)| msg.as_str())
                .filter(|msg| !standing.iter().any(|s| msg.ends_with(s)))
                .take(10usize.saturating_sub(standing.len())))
                .collect::<Vec<_>>(),
        })
    }

    pub fn metrics_text(&self) -> String {
        let m = &self.metrics;
        let now = self.now();
        let lag = now.saturating_sub(self.last_snapshot_ms) as f64 / 1000.0;
        // Per-path series (TDR 06 step 1), labelled by path.
        let mut by_path = String::new();
        for (name, kind, values) in [
            ("hb_path_jobs_total", "counter", m.path_jobs),
            ("hb_path_receipts_total", "counter", m.path_receipts),
            ("hb_path_snapshots_total", "counter", m.path_snapshots),
            ("hb_path_blocks_total", "counter", m.path_blocks),
        ] {
            by_path.push_str(&format!("# TYPE {name} {kind}\n"));
            for p in [Path::Federation, Path::Upstream] {
                by_path.push_str(&format!(
                    "{name}{{path=\"{}\"}} {}\n",
                    p.as_str(),
                    values[p.byte() as usize]
                ));
            }
        }
        // Work accepted per path since 00:00 UTC, in share-weight units
        // (difficulty × 65536), and the split ports' path switches (TDR 06
        // §5.3).
        by_path.push_str("# TYPE hb_path_accepted_work_today gauge\n");
        for p in [Path::Federation, Path::Upstream] {
            by_path.push_str(&format!(
                "hb_path_accepted_work_today{{path=\"{}\"}} {}\n",
                p.as_str(),
                m.path_today[p.byte() as usize].today(now)
            ));
        }
        by_path.push_str(&format!(
            "# TYPE hb_split_switches_total counter\nhb_split_switches_total {}\n",
            m.split_switches
        ));
        by_path.push_str(&self.auto_metrics());
        by_path.push_str(&format!(
            "# TYPE hb_hub_shares_pruned_total counter\nhb_hub_shares_pruned_total {}\n\
             # TYPE hb_share_commit_batches_total counter\nhb_share_commit_batches_total {}\n",
            m.hub_shares_pruned, m.share_commit_batches
        ));
        by_path.push_str(&format!(
            "# TYPE hb_owed_sats gauge\nhb_owed_sats {}\n",
            self.total_owed_sats()
        ));
        if self.node_configured() {
            by_path.push_str(&format!(
                "# TYPE hb_node_unresolvable_fork gauge\nhb_node_unresolvable_fork {}\n\
                 # TYPE hb_node_other_rules gauge\nhb_node_other_rules {}\n\
                 # TYPE hb_node_root_refused gauge\nhb_node_root_refused {}\n\
                 # TYPE hb_node_unanswered_shares gauge\nhb_node_unanswered_shares {}\n",
                self.node_forked() as u8,
                self.node_rules.is_some() as u8,
                self.node_root_refusal.is_some() as u8,
                self.node_pending.len()
            ));
            let f = &m.node_window_fold;
            for (name, scripts, weight) in [
                ("hb_window", f.scripts, f.weight),
                ("hb_window_folded", f.folded_scripts, f.folded_weight),
                ("hb_window_dropped", f.dropped_scripts, f.dropped_weight),
            ] {
                by_path.push_str(&format!(
                    "# TYPE {name}_scripts gauge\n{name}_scripts {scripts}\n\
                     # TYPE {name}_weight gauge\n{name}_weight {weight}\n"
                ));
            }
        }
        if self.cfg.wallet.descriptor_file.is_some() || self.wallet_spendable().is_some() {
            by_path.push_str(&format!(
                "# TYPE hb_wallet_spendable_sats gauge\nhb_wallet_spendable_sats {}\n\
                 # TYPE hb_wallet_total_sats gauge\nhb_wallet_total_sats {}\n",
                m.wallet_spendable_sats, m.wallet_total_sats
            ));
        }
        by_path.push_str(&format!(
            "# TYPE hb_distribution_failing gauge\nhb_distribution_failing {}\n\
             # TYPE hb_consolidations_total counter\nhb_consolidations_total {}\n\
             # TYPE hb_rbf_bumps_total counter\nhb_rbf_bumps_total {}\n",
            self.distribution_failure.is_some() as u8,
            m.consolidations,
            m.rbf_bumps
        ));
        by_path.push_str(&self.guard_metrics());
        if self.cfg.upstream.is_some() {
            by_path.push_str(&self.upstream_metrics());
            by_path.push_str(&self.exposure_metrics());
        }
        by_path.push_str("# TYPE hb_share_rejections_total counter\n");
        for (reason, n) in &m.share_rejections {
            by_path.push_str(&format!(
                "hb_share_rejections_total{{reason=\"{reason}\"}} {n}\n"
            ));
        }
        by_path.push_str("# TYPE hb_path_snapshot_age_seconds gauge\n");
        for p in [Path::Federation, Path::Upstream] {
            let at = m.path_snapshot_ms[p.byte() as usize];
            if at > 0 {
                by_path.push_str(&format!(
                    "hb_path_snapshot_age_seconds{{path=\"{}\"}} {}\n",
                    p.as_str(),
                    now.saturating_sub(at) as f64 / 1000.0
                ));
            }
        }
        format!(
            "# TYPE hb_shares_accepted_total counter\nhb_shares_accepted_total {}\n\
             # TYPE hb_shares_rejected_total counter\nhb_shares_rejected_total {}\n\
             # TYPE hb_receipts_issued_total counter\nhb_receipts_issued_total {}\n\
             # TYPE hb_hub_shares_sent_total counter\nhb_hub_shares_sent_total {}\n\
             # TYPE hb_hub_shares_rejected_total counter\nhb_hub_shares_rejected_total {}\n\
             # TYPE hb_blocks_found_total counter\nhb_blocks_found_total {}\n\
             # TYPE hb_snapshots_taken_total counter\nhb_snapshots_taken_total {}\n\
             # TYPE hb_proof_requests_total counter\nhb_proof_requests_total {}\n\
             # TYPE hb_sidecar_failures_total counter\nhb_sidecar_failures_total {}\n\
             # TYPE hb_node_jobs_total counter\nhb_node_jobs_total {}\n\
             # TYPE hb_node_live gauge\nhb_node_live {}\n\
             # TYPE hb_node_window_payouts_total counter\nhb_node_window_payouts_total {}\n\
             # TYPE hb_node_reattributed_blocks_total counter\nhb_node_reattributed_blocks_total {}\n\
             # TYPE hb_node_unattributed_sats_total counter\nhb_node_unattributed_sats_total {}\n\
             # TYPE hb_stale_blocks_total counter\nhb_stale_blocks_total {}\n\
             # TYPE hb_snapshot_age_seconds gauge\nhb_snapshot_age_seconds {lag}\n\
             # TYPE hb_standalone_fallback gauge\nhb_standalone_fallback {}\n\
             # TYPE hb_miners gauge\nhb_miners {}\n\
             # TYPE hb_account_links_active gauge\nhb_account_links_active {}\n\
             # TYPE hb_account_receipts_total counter\nhb_account_receipts_total {}\n\
             # TYPE hb_account_outages_total counter\nhb_account_outages_total {}\n{by_path}",
            m.shares_accepted,
            m.shares_rejected,
            m.receipts_issued,
            m.hub_shares_sent,
            m.hub_shares_rejected,
            m.blocks_found,
            m.snapshots_taken,
            m.proof_requests,
            m.sidecar_failures,
            m.node_jobs,
            self.node_live as u8,
            m.node_window_payouts,
            m.node_reattributed_blocks,
            m.node_unattributed_sats,
            m.stale_blocks,
            self.standalone_fallback as u8,
            self.state.miners.len(),
            self.accounts.active_count(),
            m.account_receipts,
            m.account_outages,
        ) + &self.relay_metrics()
    }
}

// ---- the SV2 upstream link (TDR 06 §5.2, steps 3 and 4; `crate::sv2_upstream`) ----

impl Engine {
    /// The easiest target the hub takes for its pool channel
    /// (`OpenExtendedMiningChannel.max_target`, little-endian): that of the
    /// lowest `min_difficulty` among its upstream ports. The pool clamps its
    /// target to it; with no nominal hashrate it is the pool's first target.
    /// A port with a higher floor can still find the pool's difficulty below
    /// it: its sessions stay at the floor and the hub asks for a re-target
    /// ([`Self::upstream_retarget_due`]).
    pub fn upstream_max_target(&self) -> Hash32 {
        let d = self
            .cfg
            .stratum
            .iter()
            .filter(|s| HubConfig::serves(s).has(Path::Upstream))
            .map(|s| s.min_difficulty)
            .fold(f64::INFINITY, f64::min);
        let d = if d.is_finite() && d > 0.0 {
            d
        } else {
            1.0 / 65536.0
        };
        sv2_upstream::target_le(hubledger::target::target_from_difficulty(d))
    }

    fn upstream_prune_capped(&mut self, now: u64) {
        while self
            .sv2
            .capped
            .front()
            .is_some_and(|(ms, _)| now.saturating_sub(*ms) > sv2_upstream::RETARGET_WINDOW_MS)
        {
            self.sv2.capped.pop_front();
        }
    }

    /// `UpdateChannel`'s nominal hashrate and max target when the pool's
    /// channel needs a new target, at most once per
    /// [`sv2_upstream::RETARGET_WINDOW_MS`]: when at least
    /// [`sv2_upstream::RETARGET_MIN_SHARES`] upstream shares in that window
    /// were mined above their job's pool difficulty. A pool's vardiff lowers
    /// an idle channel's target, down to the max target, and a session held
    /// at its port's floor above it is credited at the pool's difficulty (lab,
    /// 2026-10-31: an hour without upstream work took the pool's difficulty
    /// to 1/65536, the lowest port floor, under the S21's port floor of 16).
    /// The hashrate asked for is the larger of `nominal_hashrate` and the
    /// window's work; the pool sets the target from it, and the job set after
    /// the pool's answer is declared at once.
    pub fn upstream_retarget_due(&mut self) -> Option<(f32, Hash32)> {
        let nominal = self.cfg.upstream.as_ref()?.nominal_hashrate;
        self.sv2.channel.as_ref()?;
        let now = self.now();
        self.upstream_prune_capped(now);
        if self.sv2.capped.len() < sv2_upstream::RETARGET_MIN_SHARES
            || now.saturating_sub(self.sv2.retarget_ms) < sv2_upstream::RETARGET_WINDOW_MS
        {
            return None;
        }
        let work: f64 = self.sv2.capped.iter().map(|(_, d)| d).sum();
        let measured = work * 4_294_967_296.0 / (sv2_upstream::RETARGET_WINDOW_MS as f64 / 1000.0);
        let hashrate = measured.max(nominal);
        self.sv2.retarget_ms = now;
        self.sv2.retarget_pending = true;
        self.metrics.upstream_retargets += 1;
        tracing::info!(
            shares = self.sv2.capped.len(),
            hashrate,
            "upstream shares mined above the pool's difficulty: asking the pool to re-target the channel"
        );
        Some((hashrate as f32, self.upstream_max_target()))
    }

    /// A session is up with this channel: declare a job set at once.
    /// Returns the session's number, which its jobs and shares carry.
    pub fn upstream_link_up(&mut self, info: ChannelInfo) -> anyhow::Result<u64> {
        anyhow::ensure!(
            info.extranonce_size >= MINER_EXTRANONCE,
            "the pool lets the hub roll {} extranonce bytes; it needs {MINER_EXTRANONCE}",
            info.extranonce_size
        );
        anyhow::ensure!(
            !info.pool_outputs.is_empty(),
            "the JDS gave no coinbase outputs"
        );
        self.sv2.session += 1;
        self.sv2.declaring = None;
        self.sv2.failed_tip = None;
        self.sv2.redeclare = true;
        self.sv2.stale_retries = 0;
        self.metrics.upstream_sessions += 1;
        tracing::info!(
            channel = info.channel_id,
            prefix = %hex::encode(&info.extranonce_prefix),
            extranonce_size = info.extranonce_size,
            difficulty = sv2_link::coinbase::target_to_difficulty(&info.target),
            "upstream SV2 link up"
        );
        self.sv2.channel = Some(info);
        Ok(self.sv2.session)
    }

    /// Whether an upstream session is up: an SV2 channel or an SV1 session.
    pub fn upstream_session_up(&self) -> bool {
        self.sv2.channel.is_some() || self.sv2.sv1.is_some()
    }

    /// The session ended (or never started): the job set in flight died
    /// with it, shares it never sent are dropped, sent ones without a verdict
    /// are unconfirmed, and the upstream path is in an outage until a custom
    /// job (or an SV1 pool's job) is active again.
    pub fn upstream_link_down(&mut self, why: &str) {
        let was_up = self.sv2.channel.take().is_some() | self.sv2.sv1.take().is_some();
        self.sv2.declaring = None;
        self.sv2.standby_in_flight = false;
        self.sv2.probe.failback_gen = self.sv2.probe.failback_gen.wrapping_add(1);
        for o in std::mem::take(&mut self.sv2.outbox) {
            if let Outgoing::Share { tag, .. } | Outgoing::Sv1Share { tag, .. } = o {
                self.pool_share_final(tag, PoolVerdict::Dropped, Some("link-down".into()), None);
            }
        }
        let tags: Vec<u64> = self.sv2.pending.keys().copied().collect();
        for tag in tags {
            let unsent = self.sv2.deferred.remove(&tag);
            let verdict = match self.sv2.pending[&tag].seq {
                Some(_) if !unsent => PoolVerdict::Unconfirmed,
                _ => PoolVerdict::Dropped,
            };
            self.pool_share_final(tag, verdict, Some("link-down".into()), None);
        }
        let now = self.now();
        self.sv2.trouble_ms.get_or_insert(now);
        self.sv2.probe.primary_since = None;
        let reason = match (self.sv2.switching.take(), was_up) {
            // The hub ended the session itself, to move to another pool.
            (Some(why), _) => {
                self.upstream_close_period(&why);
                why
            }
            (None, true) => format!("link lost: {why}"),
            (None, false) => format!("no link: {why}"),
        };
        self.upstream_outage_begin(&reason);
    }

    /// A handle to the hub's Bitcoin backend, for off-lock template reads
    /// during upstream probes and standby failback.
    pub(crate) fn chain_backend(&self) -> Arc<dyn ChainBackend> {
        self.chain.clone()
    }

    /// The configured pools, the primary first; none without `[upstream]`.
    pub fn upstream_pools(&self) -> Vec<crate::config::PoolCfg> {
        self.cfg
            .upstream
            .as_ref()
            .map(|u| u.pools())
            .unwrap_or_default()
    }

    /// The pool the hub mines for now, and its index. Needs `[upstream]`.
    pub fn upstream_active_pool(&self) -> (usize, crate::config::PoolCfg) {
        let pools = self.upstream_pools();
        let i = self.sv2.active.min(pools.len().saturating_sub(1));
        (i, pools[i].clone())
    }

    /// The pool to fail over to: the next one, when the active pool's
    /// trouble is `failover_secs` old and there is another (TDR 06b §4.4).
    fn upstream_failover_due(&self) -> Option<usize> {
        let u = self.cfg.upstream.as_ref()?;
        let n = 1 + u.backup.len();
        let since = self.sv2.trouble_ms?;
        (n > 1 && self.now() >= since.saturating_add(u.failover_secs * 1000))
            .then_some((self.sv2.active + 1) % n)
    }

    /// Milliseconds remaining until forward failover is due from the active
    /// pool, or `None` when there is only one pool or no trouble is open.
    pub fn upstream_failover_remaining_ms(&self) -> Option<u64> {
        let u = self.cfg.upstream.as_ref()?;
        if u.backup.is_empty() {
            return None;
        }
        let since = self.sv2.trouble_ms?;
        let due = since.saturating_add(u.failover_secs.saturating_mul(1000));
        Some(due.saturating_sub(self.now()))
    }

    /// Current status of an in-session make-before-break forward failover from
    /// pool `from` to pool `target` (amendment 51).
    pub fn upstream_failover_status(
        &self,
        from: usize,
        target: usize,
    ) -> sv2_upstream::FailoverStatus {
        if self.storage_error.is_some()
            || self.sv2.active != from
            || !self.upstream_session_up()
            || self.sv2.trouble_ms.is_none()
        {
            return sv2_upstream::FailoverStatus::Cancelled;
        }
        let Some(u) = self.cfg.upstream.as_ref() else {
            return sv2_upstream::FailoverStatus::Cancelled;
        };
        let n = 1 + u.backup.len();
        if n <= 1 || target != (from + 1) % n {
            return sv2_upstream::FailoverStatus::Cancelled;
        }
        if self.upstream_failover_due() == Some(target) {
            sv2_upstream::FailoverStatus::Due
        } else {
            sv2_upstream::FailoverStatus::Waiting
        }
    }

    /// Clear `standby_in_flight` when an in-session standby was aborted or
    /// cancelled (e.g. the active pool recovered before `failover_secs`).
    pub fn upstream_standby_cancel(&mut self) {
        self.sv2.standby_in_flight = false;
    }

    /// Whether the active session should end to fail over to another pool, and
    /// why; the session loop polls it only as a fallback when no
    /// make-before-break standby could start ([`Self::upstream_standby_due`]).
    /// Primary failback never tears down here ([`Self::upstream_failback_due`]).
    pub fn upstream_switch_due(&mut self) -> Option<String> {
        if self.sv2.standby_in_flight {
            return None;
        }
        if let Some(why) = &self.sv2.switching {
            return Some(why.clone());
        }
        let next = self.upstream_failover_due()?;
        let why = format!("failing over to {}", self.upstream_pools()[next].name);
        self.sv2.next_active = Some((next, false));
        self.sv2.switching = Some(why.clone());
        Some(why)
    }

    /// The pool the run loop connects to next: the one a session decided to
    /// move to, or with no session up the next one once the active pool's
    /// trouble is `failover_secs` old; else the active pool.
    pub fn upstream_next_pool(&mut self) -> usize {
        self.sv2.switching = None;
        let next = match self.sv2.next_active.take() {
            Some(n) => Some(n),
            None if !self.upstream_session_up() => self.upstream_failover_due().map(|n| (n, false)),
            None => None,
        };
        if let Some((next, back)) = next.filter(|(n, _)| *n != self.sv2.active) {
            self.upstream_move(next, back);
        }
        self.sv2.active
    }

    /// Move to pool `next`, failing back to the primary (`back`) or over: it
    /// has `failover_secs` from now to take a job.
    fn upstream_move(&mut self, next: usize, back: bool) {
        let now = self.now();
        let pools = self.upstream_pools();
        let (from, to) = (&pools[self.sv2.active], &pools[next]);
        let why = format!(
            "failing {} to {}",
            if back { "back" } else { "over" },
            to.name
        );
        self.upstream_close_period(&why);
        if back {
            tracing::info!(from = %from.name, to = %to.name, pool = %to.pool, "upstream: {why}");
            self.metrics.upstream_failbacks += 1;
            self.sv2.probe.failed_back_ms = Some(now);
        } else {
            tracing::warn!(from = %from.name, to = %to.name, pool = %to.pool, "upstream: {why}");
            self.metrics.upstream_failovers += 1;
            // A primary that takes the hub but not its job sets: wait longer.
            let flapped = self.sv2.active == 0
                && self
                    .sv2
                    .probe
                    .failed_back_ms
                    .is_some_and(|t| now.saturating_sub(t) < sv2_upstream::FAILBACK_FLAP_MS);
            if flapped {
                // Counted once: a later failover off the primary is not this failback's.
                self.sv2.probe.failed_back_ms = None;
                self.sv2.probe.wait_ms =
                    (self.upstream_failback_wait_ms() * 2).min(sv2_upstream::FAILBACK_MAX_WAIT_MS);
                tracing::warn!(
                    wait_s = self.sv2.probe.wait_ms / 1000,
                    "upstream: the primary failed again soon after the hub went back to it"
                );
            }
            // Once per outage: a hub cycling through dead pools moves often.
            if next != 0 && !self.sv2.backup_alerted {
                self.sv2.backup_alerted = true;
                self.alert(format!(
                    "upstream on backup pool {} ({}): {} stopped taking jobs",
                    to.name, to.pool, from.name
                ));
            }
        }
        self.sv2.active = next;
        self.sv2.trouble_ms = Some(now);
        self.sv2.standby_in_flight = false;
        let p = &mut self.sv2.probe;
        p.ok_since = None;
        p.ready_tip = None;
        p.primary_since = None;
        p.next_ms = p.next_after(now);
        p.failback_gen = p.failback_gen.wrapping_add(1);
    }

    /// How long the primary must pass probes before the hub fails back to
    /// it: `failback_secs`, longer after failbacks that failed soon.
    pub fn upstream_failback_wait_ms(&self) -> u64 {
        match self.sv2.probe.wait_ms {
            0 => self
                .cfg
                .upstream
                .as_ref()
                .map_or(0, |u| u.failback_secs * 1000),
            w => w,
        }
    }

    /// The primary to probe, when the hub mines for a backup, fails back on
    /// its own, and a probe is due (each [`sv2_upstream::PROBE_INTERVAL_MS`]).
    /// The probe runs outside the engine's lock.
    pub fn upstream_probe_due(&mut self) -> Option<crate::config::PoolCfg> {
        if self.storage_error.is_some() {
            return None;
        }
        let u = self.cfg.upstream.as_ref()?;
        if self.sv2.active == 0 || u.failback_secs == 0 || self.sv2.standby_in_flight {
            return None;
        }
        let now = self.now();
        let p = &mut self.sv2.probe;
        if now < p.next_ms {
            return None;
        }
        p.next_ms = p.next_after(now);
        p.probe_gen = p.failback_gen;
        self.upstream_pools().into_iter().next()
    }

    /// A probe of the primary passed or failed; a failure starts the wait
    /// over. Ignored once the hub is back on the primary or if a failback
    /// attempt ran while the probe was in flight.
    pub fn upstream_probe_result(&mut self, ok: bool) {
        if self.sv2.active == 0 {
            return;
        }
        let now = self.now();
        let p = &mut self.sv2.probe;
        if p.probe_gen != p.failback_gen {
            return;
        }
        match ok {
            true => {
                p.ok_since.get_or_insert(now);
            }
            false => {
                p.ok_since = None;
                p.ready_tip = None;
            }
        }
    }

    /// Whether the hub fails back now: on a backup, the primary has passed
    /// its probes for the wait, and the tip has moved since it had (the
    /// switch restarts every miner's job, as a new tip does anyway).
    fn upstream_failback_ready_with_tip(&mut self, tip: Option<Hash32>) -> bool {
        let Some(u) = &self.cfg.upstream else {
            return false;
        };
        if self.sv2.active == 0 || u.failback_secs == 0 {
            return false;
        }
        let Some(ok) = self.sv2.probe.ok_since else {
            return false;
        };
        if self.now() < ok.saturating_add(self.upstream_failback_wait_ms()) {
            return false;
        }
        let Some(tip) = tip else {
            return false;
        };
        match self.sv2.probe.ready_tip {
            None => {
                self.sv2.probe.ready_tip = Some(tip);
                false
            }
            Some(t) => t != tip,
        }
    }

    fn build_standby_plan(
        &self,
        kind: sv2_upstream::StandbyKind,
        pool: &crate::config::PoolCfg,
    ) -> Option<sv2_upstream::StandbyPlan> {
        let u = self.cfg.upstream.as_ref()?;
        let transport = if pool.protocol == "sv1" {
            sv2_upstream::StandbyTransport::Sv1 {
                cfg: crate::sv1_upstream::client_config(u, pool),
                job_timeout: crate::sv1_upstream::job_timeout(u),
                chain: self.chain.clone(),
            }
        } else {
            match sv2_upstream::client_config(u, pool, self.upstream_max_target()) {
                Ok(cfg) => sv2_upstream::StandbyTransport::Sv2 {
                    cfg,
                    chain: self.chain.clone(),
                },
                Err(e) => {
                    let what = if kind.is_failback() {
                        "failback"
                    } else {
                        "failover"
                    };
                    tracing::error!(pool = %pool.name, "upstream {what} config invalid: {e:#}");
                    return None;
                }
            }
        };
        Some(sv2_upstream::StandbyPlan {
            kind,
            pool_name: pool.name.clone(),
            transport,
        })
    }

    fn upstream_failback_due_with_tip(
        &mut self,
        tip: Option<Hash32>,
    ) -> Option<sv2_upstream::StandbyPlan> {
        if self.storage_error.is_some()
            || self.sv2.standby_in_flight
            || !self.upstream_session_up()
            || self.sv2.switching.is_some()
            || !self.upstream_failback_ready_with_tip(tip)
        {
            return None;
        }
        let pool = self.upstream_pools().into_iter().next()?;
        let plan = self.build_standby_plan(sv2_upstream::StandbyKind::Failback, &pool)?;
        self.sv2.standby_in_flight = true;
        Some(plan)
    }

    /// Whether a make-before-break standby primary failback should start while
    /// the backup session keeps mining uninterrupted (sync wrapper for direct tests).
    pub fn upstream_failback_due(&mut self) -> Option<sv2_upstream::StandbyPlan> {
        let tip = self.read_tip().ok().map(|t| t.1);
        self.upstream_failback_due_with_tip(tip)
    }

    /// Whether a pre-warmed make-before-break forward failover standby to
    /// `(active + 1) % n` should start while the active session is in trouble
    /// (amendment 51). Cutover is still held until `failover_secs` elapses and
    /// aborted cleanly if the active pool recovers first.
    pub fn upstream_failover_standby_due(&mut self) -> Option<sv2_upstream::StandbyPlan> {
        if self.storage_error.is_some()
            || self.sv2.standby_in_flight
            || !self.upstream_session_up()
            || self.sv2.switching.is_some()
        {
            return None;
        }
        let u = self.cfg.upstream.as_ref()?;
        let n = 1 + u.backup.len();
        if n <= 1 {
            return None;
        }
        let since = self.sv2.trouble_ms?;
        let due = since.saturating_add(u.failover_secs.saturating_mul(1000));
        let lead = sv2_upstream::failover_prewarm_ms(u);
        if self.now() < due.saturating_sub(lead) {
            return None;
        }
        let from = self.sv2.active;
        let target = (from + 1) % n;
        let pool = self.upstream_pools().into_iter().nth(target)?;
        let plan =
            self.build_standby_plan(sv2_upstream::StandbyKind::Failover { from, target }, &pool)?;
        self.sv2.standby_in_flight = true;
        Some(plan)
    }

    /// The next make-before-break standby plan to start on the active session:
    /// forward failover when in trouble, else primary failback when ready.
    /// Runtime off-lock variant of [`Self::upstream_standby_due`] using the cached tip.
    pub fn upstream_standby_due_cached(&mut self) -> Option<sv2_upstream::StandbyPlan> {
        let tip = self.cached_tip().map(|t| t.1);
        if self.sv2.trouble_ms.is_some() {
            self.upstream_failover_standby_due()
        } else {
            self.upstream_failback_due_with_tip(tip)
        }
    }

    pub fn upstream_standby_due(&mut self) -> Option<sv2_upstream::StandbyPlan> {
        if self.sv2.trouble_ms.is_some() {
            self.upstream_failover_standby_due()
        } else {
            self.upstream_failback_due()
        }
    }

    /// Freeze an upstream snapshot and build the target pool's first committed
    /// custom job set for a standby connection (failback or forward failover)
    /// without disturbing the active session's `sv2` state.
    pub fn upstream_standby_prepare(
        &mut self,
        kind: sv2_upstream::StandbyKind,
        info: &ChannelInfo,
        mut template: Template,
    ) -> anyhow::Result<sv2_upstream::Declaring> {
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        match kind {
            sv2_upstream::StandbyKind::Failback => {
                anyhow::ensure!(
                    self.sv2.active != 0 && self.upstream_session_up(),
                    "backup session is no longer active"
                );
            }
            sv2_upstream::StandbyKind::Failover { from, target } => {
                anyhow::ensure!(
                    self.sv2.active == from && target != from && self.upstream_session_up(),
                    "active session is no longer active"
                );
                anyhow::ensure!(self.sv2.trouble_ms.is_some(), "active pool recovered");
            }
        }
        anyhow::ensure!(
            info.extranonce_size >= MINER_EXTRANONCE,
            "the pool lets the hub roll {} extranonce bytes; it needs {MINER_EXTRANONCE}",
            info.extranonce_size
        );
        anyhow::ensure!(
            !info.pool_outputs.is_empty(),
            "the JDS gave no coinbase outputs"
        );
        let template_id = self.state.next_template_id;
        self.state.next_template_id += 1;
        let header = self.take_snapshot(Path::Upstream, template_id)?;
        let root = Key32(header.hub_ledger_root());
        let min_ntime = template.curtime;
        let commit_root = self.cfg.upstream.as_ref().is_some_and(|u| u.commit_root);
        let set = sv2_upstream::build_job_set(
            &template,
            info,
            commit_root.then_some(&root.0),
            min_ntime,
        )?;
        template.mintime = min_ntime;
        template.curtime = template.curtime.max(min_ntime);
        self.metrics.upstream_declared += 1;
        Ok(sv2_upstream::Declaring {
            session: 0,
            template_id,
            snapshot_seq: header.snapshot_seq,
            template,
            set,
            sv2_job: None,
        })
    }

    /// Validate that a make-before-break cutover for `kind` is still eligible.
    pub(super) fn ensure_standby_cutover_eligible(
        &self,
        kind: sv2_upstream::StandbyKind,
    ) -> anyhow::Result<()> {
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        match kind {
            sv2_upstream::StandbyKind::Failback => {
                anyhow::ensure!(
                    self.sv2.active != 0 && self.upstream_session_up(),
                    "backup session is no longer active"
                );
            }
            sv2_upstream::StandbyKind::Failover { from, target } => {
                let pools = self.upstream_pools();
                anyhow::ensure!(
                    self.sv2.active == from
                        && target < pools.len()
                        && target != from
                        && self.upstream_session_up(),
                    "active session is no longer active"
                );
                anyhow::ensure!(self.sv2.trouble_ms.is_some(), "active pool recovered");
                anyhow::ensure!(
                    self.upstream_failover_due() == Some(target),
                    "failover deadline not reached yet"
                );
            }
        }
        Ok(())
    }

    /// Apply the shared pool/period/metrics/outbox transition for an atomic
    /// make-before-break cutover (SV2 or SV1 target, failback or forward
    /// failover). Returns `(target_pool_name, old_outbox, old_outbox_share_tags)`.
    pub(super) fn upstream_cutover_transition(
        &mut self,
        kind: sv2_upstream::StandbyKind,
        now: u64,
    ) -> (String, Vec<Outgoing>, Vec<u64>) {
        let pools = self.upstream_pools();
        let target = kind.target();
        let from_name = pools[self.sv2.active].name.clone();
        let to_name = pools[target].name.clone();
        let to_pool = pools[target].pool.clone();
        let why = format!(
            "failing {} to {to_name}",
            if kind.is_failback() { "back" } else { "over" }
        );
        let share_code = if kind.is_failback() {
            "failback"
        } else {
            "failover"
        };

        let old_out = self.take_upstream_out();
        let mut out_tags = Vec::new();
        for o in &old_out {
            // The old session may be SV2 or SV1 (amendment 50).
            if let Outgoing::Share { tag, .. } | Outgoing::Sv1Share { tag, .. } = o {
                out_tags.push(*tag);
            }
        }
        let tags: Vec<u64> = self
            .sv2
            .pending
            .keys()
            .copied()
            .filter(|t| !out_tags.contains(t))
            .collect();
        for tag in tags {
            // One held back for its block's `submitblock` was never sent.
            let verdict = if self.sv2.deferred.remove(&tag) {
                PoolVerdict::Dropped
            } else {
                PoolVerdict::Unconfirmed
            };
            self.pool_share_final(tag, verdict, Some(share_code.into()), None);
        }

        self.upstream_close_period_at(now, &why);
        if kind.is_failback() {
            tracing::info!(from = %from_name, to = %to_name, pool = %to_pool, "upstream: {why}");
            self.metrics.upstream_failbacks += 1;
            let p = &mut self.sv2.probe;
            p.ok_since = None;
            p.ready_tip = None;
            p.failed_back_ms = Some(now);
            p.primary_since = Some(now);
            p.next_ms = p.next_after(now);
            p.failback_gen = p.failback_gen.wrapping_add(1);
        } else {
            tracing::warn!(from = %from_name, to = %to_name, pool = %to_pool, "upstream: {why}");
            self.metrics.upstream_failovers += 1;
            let flapped = self.sv2.active == 0
                && self
                    .sv2
                    .probe
                    .failed_back_ms
                    .is_some_and(|t| now.saturating_sub(t) < sv2_upstream::FAILBACK_FLAP_MS);
            if flapped {
                self.sv2.probe.failed_back_ms = None;
                self.sv2.probe.wait_ms =
                    (self.upstream_failback_wait_ms() * 2).min(sv2_upstream::FAILBACK_MAX_WAIT_MS);
                tracing::warn!(
                    wait_s = self.sv2.probe.wait_ms / 1000,
                    "upstream: the primary failed again soon after the hub went back to it"
                );
            }
            if target != 0 && !self.sv2.backup_alerted {
                self.sv2.backup_alerted = true;
                self.alert(format!(
                    "upstream on backup pool {to_name} ({to_pool}): {from_name} stopped taking jobs"
                ));
            }
            let p = &mut self.sv2.probe;
            p.ok_since = None;
            p.ready_tip = None;
            p.primary_since = (target == 0).then_some(now);
            p.next_ms = p.next_after(now);
            p.failback_gen = p.failback_gen.wrapping_add(1);
        }

        self.sv2.active = target;
        self.sv2.next_active = None;
        self.sv2.switching = None;
        self.sv2.trouble_ms = None;
        self.sv2.retarget_pending = false;
        self.sv2.capped.clear();

        (to_name, old_out, out_tags)
    }

    /// Record a cutover validation failure (channel invalid, stale tip, etc.)
    /// according to `kind`: backoff on failback, or advance `active` on
    /// forward failover so the run loop cascades onward.
    pub(super) fn on_standby_cutover_rejected(
        &mut self,
        kind: sv2_upstream::StandbyKind,
        msg: &str,
    ) {
        match kind {
            sv2_upstream::StandbyKind::Failback => self.upstream_failback_failed(msg),
            sv2_upstream::StandbyKind::Failover { from, target } => {
                let _ = self.upstream_failover_failed(from, target, msg);
            }
        }
    }

    /// Atomically cut over from the live session (SV2 or SV1) to a standby SV2
    /// session whose first custom job just activated (`Event::JobActive`),
    /// targeting either primary failback or forward failover (amendments 48, 51).
    /// Closes the old `upstream_pool_periods` row, closes any open outage, and
    /// opens the target pool's period at `now`. Returns `(new_session, notify,
    /// old_outbox, outbox_share_tags)`.
    #[allow(clippy::too_many_arguments)]
    pub fn upstream_standby_cutover(
        &mut self,
        kind: sv2_upstream::StandbyKind,
        info: ChannelInfo,
        d: sv2_upstream::Declaring,
        sv2_job: u64,
        pool_job_id: u32,
        target: Hash32,
        missing_tx_rounds: u32,
    ) -> anyhow::Result<(u64, JobNotify, Vec<Outgoing>, Vec<u64>)> {
        self.sv2.standby_in_flight = false;
        self.ensure_standby_cutover_eligible(kind)?;
        if !self.may_issue_job("the standby pool's first job") {
            anyhow::bail!("no job may be issued now");
        }
        if info.extranonce_size < MINER_EXTRANONCE {
            let msg = format!(
                "the pool lets the hub roll {} extranonce bytes; it needs {MINER_EXTRANONCE}",
                info.extranonce_size
            );
            self.on_standby_cutover_rejected(kind, &msg);
            anyhow::bail!("{msg}");
        }
        if info.pool_outputs.is_empty() {
            let msg = "the JDS gave no coinbase outputs";
            self.on_standby_cutover_rejected(kind, msg);
            anyhow::bail!("{msg}");
        }
        if self
            .cached_tip()
            .is_some_and(|(_, t)| t != d.template.prev_hash)
        {
            let msg = if kind.is_failback() {
                "tip moved before failback cutover"
            } else {
                "tip moved before failover cutover"
            };
            self.on_standby_cutover_rejected(kind, msg);
            anyhow::bail!("{msg}");
        }

        let now = self.now();
        let (to_name, old_out, out_tags) = self.upstream_cutover_transition(kind, now);

        self.sv2.session += 1;
        let new_session = self.sv2.session;
        // The previous session may have been an SV1 pool (amendment 50).
        self.sv2.sv1 = None;
        self.sv2.channel = Some(info.clone());
        self.sv2.declaring = None;
        self.sv2.declared_tip = Some(d.template.prev_hash);
        self.sv2.failed_tip = None;
        self.sv2.redeclare = false;
        self.sv2.stale_retries = 0;
        self.sv2.min_ntime = Some((d.template.prev_hash, d.set.request.min_ntime));
        self.sv2.next_ms = now + self.cfg.bitcoind.template_refresh_secs * 1000;
        self.metrics.upstream_sessions += 1;
        self.metrics.upstream_missing_tx_rounds += missing_tx_rounds as u64;

        tracing::info!(
            pool = %to_name,
            channel = info.channel_id,
            prefix = %hex::encode(&info.extranonce_prefix),
            extranonce_size = info.extranonce_size,
            difficulty = sv2_link::coinbase::target_to_difficulty(&info.target),
            "upstream SV2 link cut over"
        );

        let pool_target = U256::from_little_endian(&target);
        let job_id = self.next_job_id;
        self.next_job_id += 1;
        let job = Job {
            job_id,
            path: Path::Upstream,
            account: None,
            template_id: d.template_id,
            snapshot_seq: d.snapshot_seq,
            fed_bits: d.template.bits,
            branch: btc::merkle_branch(&d.template.txids),
            coinb1: d.set.coinb1,
            coinb2: d.set.coinb2,
            template: d.template,
            federated: false,
            clean: true,
            node: None,
            sv2: Some(Sv2Job {
                session: new_session,
                pool: to_name,
                sv2_job,
                pool_job_id,
                channel_id: info.channel_id,
                pool_target,
                pool_bits: to_compact(pool_target),
                fixed: d.set.fixed,
                min_ntime: d.set.request.min_ntime,
            }),
            sv1: None,
        };
        self.upstream_tip = Some(job.template.prev_hash);
        let notify = JobNotify {
            max_difficulty: Some(difficulty_from_target(pool_target)),
            ..Self::notify_for(&job)
        };
        self.insert_job(job);
        self.upstream_refresh_ms = now;
        self.metrics.upstream_jobs_active += 1;
        self.upstream_took_job_at(now);
        self.persist();
        Ok((new_session, notify, old_out, out_tags))
    }

    /// Convenience wrapper for primary failback cutover (used by unit tests).
    pub fn upstream_failback_cutover(
        &mut self,
        info: ChannelInfo,
        d: sv2_upstream::Declaring,
        sv2_job: u64,
        pool_job_id: u32,
        target: Hash32,
        missing_tx_rounds: u32,
    ) -> anyhow::Result<(u64, JobNotify, Vec<Outgoing>, Vec<u64>)> {
        self.upstream_standby_cutover(
            sv2_upstream::StandbyKind::Failback,
            info,
            d,
            sv2_job,
            pool_job_id,
            target,
            missing_tx_rounds,
        )
    }

    /// Shares a session could not take (its command queue full): dropped.
    pub fn upstream_drop_shares(&mut self, tags: &[u64], code: &str) {
        for &tag in tags {
            if !self.sv1_requeue(tag, code) {
                self.pool_share_final(tag, PoolVerdict::Dropped, Some(code.into()), None);
            }
        }
    }

    /// Finalize old session outbox shares drained during make-before-break cutover.
    pub fn upstream_finish_standby_out(
        &mut self,
        tags: &[u64],
        sent: bool,
        kind: sv2_upstream::StandbyKind,
    ) {
        let (verdict, code) = if sent {
            let reason = if kind.is_failback() {
                "failback"
            } else {
                "failover"
            };
            (PoolVerdict::Unconfirmed, reason)
        } else {
            (PoolVerdict::Dropped, "link-down")
        };
        for &tag in tags {
            self.pool_share_final(tag, verdict, Some(code.into()), None);
        }
    }

    /// Finalize backup outbox shares drained during make-before-break failback.
    pub fn upstream_finish_backup_out(&mut self, tags: &[u64], sent: bool) {
        self.upstream_finish_standby_out(tags, sent, sv2_upstream::StandbyKind::Failback);
    }

    /// A standby primary failback attempt failed before activation: keep the
    /// backup session running uninterrupted and apply exponential flap backoff.
    pub fn upstream_failback_failed(&mut self, why: &str) {
        self.sv2.standby_in_flight = false;
        if self.sv2.active == 0 {
            return;
        }
        let now = self.now();
        let next_wait =
            (self.upstream_failback_wait_ms() * 2).min(sv2_upstream::FAILBACK_MAX_WAIT_MS);
        let p = &mut self.sv2.probe;
        p.wait_ms = next_wait;
        p.ok_since = None;
        p.ready_tip = None;
        p.failed_back_ms = None;
        p.next_ms = p.next_after(now);
        p.failback_gen = p.failback_gen.wrapping_add(1);
        tracing::warn!(
            wait_s = next_wait / 1000,
            reason = %why,
            "upstream: primary failback failed before activation; keeping backup session"
        );
    }

    /// A standby forward failover to `target` failed once `failover_secs`
    /// elapsed: advance `active` to `target` (`upstream_move(target, false)`)
    /// with a fresh `trouble_ms = Some(now)` so the run loop dials `target`
    /// immediately and cascades onward to `(target + 1) % n` if `target` is
    /// also down or refusing jobs (amendment 51). Returns `Some(reason)` when
    /// the old session must now end.
    pub fn upstream_failover_failed(
        &mut self,
        from: usize,
        target: usize,
        why: &str,
    ) -> Option<String> {
        self.sv2.standby_in_flight = false;
        if self.sv2.active != from || !self.upstream_session_up() {
            return None;
        }
        if self.upstream_failover_due() != Some(target) {
            return None;
        }
        let pools = self.upstream_pools();
        if target >= pools.len() || target == from {
            return None;
        }
        let to_name = pools[target].name.clone();
        tracing::warn!(
            from = %pools[from].name,
            to = %to_name,
            reason = %why,
            "upstream: standby forward failover failed; advancing to next pool"
        );
        self.upstream_move(target, false);
        let switch_why = format!("failing over to {to_name} (standby failed: {why})");
        self.sv2.switching = Some(switch_why.clone());
        Some(switch_why)
    }

    /// The active pool took a custom job: its trouble is over, an outage
    /// ends, its period opens; on the primary, a day of jobs sets the
    /// failback's wait back to `failback_secs`.
    fn upstream_took_job(&mut self) {
        let now = self.now();
        self.upstream_took_job_at(now);
    }

    fn upstream_took_job_at(&mut self, now: u64) {
        self.sv2.backup_alerted = false;
        if self.cfg.cheats.fake_outage {
            // The cheat: an outage while the pool takes jobs, routed at once.
            if self.sv2.outage.is_none() {
                self.upstream_outage_begin("link lost: fake");
                if let Some(o) = self.sv2.outage.as_mut() {
                    o.routed_ms = Some(o.start_ms);
                    let (id, at) = (o.id, o.start_ms);
                    let r = self.store.set_outage_routed(id, at);
                    self.check_store("upstream outage", r);
                }
            }
        } else if self.exposure_stopped() {
            // The hub takes no upstream work (B11): the outage is its own, not the pool's.
            self.sv2.trouble_ms = None;
            return;
        } else {
            self.upstream_outage_end();
        }
        self.sv2.trouble_ms = None;
        if self.sv2.period.is_none() {
            let (_, pool) = self.upstream_active_pool();
            match self.store.open_pool_period(&pool.name, now) {
                Ok(id) => self.sv2.period = Some(id),
                Err(e) => self.storage_failed("upstream pool period", e),
            }
        }
        if self.sv2.active == 0 {
            let since = *self.sv2.probe.primary_since.get_or_insert(now);
            if now.saturating_sub(since) >= sv2_upstream::FAILBACK_RESET_MS {
                self.sv2.probe.wait_ms = 0;
            }
        }
    }

    /// Close the open pool period, if any, for `why`.
    fn upstream_close_period(&mut self, why: &str) {
        let now = self.now();
        self.upstream_close_period_at(now, why);
    }

    fn upstream_close_period_at(&mut self, now: u64, why: &str) {
        if let Some(id) = self.sv2.period.take() {
            let r = self.store.close_pool_period(Some(id), now, why).map(|_| ());
            self.check_store("upstream pool period", r);
        }
    }

    /// The upstream path's job set is due when a session is up and none is
    /// in flight, and the tip moved, the channel changed, a retry is due, or
    /// the refresh interval (after a failure, `retry_secs`) passed. Then
    /// freeze an upstream snapshot, take the node's template and build the
    /// job set on the channel (TDR 06 §5.1: the snapshot is frozen and its
    /// root in the coinbase before the job goes out). Returns the job set's
    /// Check (off-chain-I/O) whether a new SV2 custom job declaration is due for `tip` (ADR-0010 / B13).
    pub fn upstream_job_needed(&self, tip: Hash32) -> anyhow::Result<bool> {
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        if self.sv2.channel.is_none() || self.sv2.declaring.is_some() {
            return Ok(false);
        }
        let now = self.now();
        let covered = self.sv2.declared_tip == Some(tip) || self.sv2.failed_tip == Some(tip);
        Ok(!(covered && !self.sv2.redeclare && now < self.sv2.next_ms))
    }

    /// Build a new SV2 custom job declaration from a template fetched off-lock (ADR-0010 / B13).
    /// Re-checks `storage_error`, active channel, and `declaring.is_none()` under lock.
    pub fn upstream_job_build(
        &mut self,
        mut template: Template,
        live_tip: Option<Hash32>,
    ) -> anyhow::Result<Option<(u64, JobRequest)>> {
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        let Some(ch) = self.sv2.channel.clone() else {
            return Ok(None);
        };
        if self.sv2.declaring.is_some() {
            return Ok(None);
        }
        let now = self.now();
        let template_id = self.state.next_template_id;
        self.state.next_template_id += 1;
        let header = self.take_snapshot(Path::Upstream, template_id)?;
        let root = Key32(header.hub_ledger_root());
        let min_ntime =
            sv2_upstream::min_ntime(self.sv2.min_ntime, &template.prev_hash, template.curtime);
        let commit_root = self.cfg.upstream.as_ref().is_some_and(|u| u.commit_root);
        let set = match sv2_upstream::build_job_set(
            &template,
            &ch,
            commit_root.then_some(&root.0),
            min_ntime,
        ) {
            Ok(set) => set,
            Err(e) => {
                let prev = template.prev_hash;
                self.upstream_set_failed_with_tip(
                    prev,
                    JobStage::Declare,
                    &format!("invalid-request: {e:#}"),
                    live_tip,
                );
                return Err(e);
            }
        };
        // P-M8: Only advance `declared_tip` and clear `redeclare` after the
        // job set builds cleanly so a failed build neither suppresses retry on
        // a new tip nor prematurely marks active shares on the previous tip as
        // stale. Clear any prior `failed_tip` on success.
        self.sv2.before_declare = (self.sv2.declared_tip, self.sv2.min_ntime);
        self.sv2.declared_tip = Some(template.prev_hash);
        self.sv2.failed_tip = None;
        self.sv2.redeclare = false;
        self.sv2.min_ntime = Some((template.prev_hash, min_ntime));
        self.sv2.next_ms = now + self.cfg.bitcoind.template_refresh_secs * 1000;
        // The pool takes no share with an ntime before the job set's
        // `min_ntime`: neither does the hub.
        template.mintime = min_ntime;
        template.curtime = template.curtime.max(min_ntime);
        let request = set.request.clone();
        self.sv2.declaring = Some(Declaring {
            session: self.sv2.session,
            template_id,
            snapshot_seq: header.snapshot_seq,
            template,
            set,
            sv2_job: None,
        });
        self.metrics.upstream_declared += 1;
        Ok(Some((template_id, request)))
    }

    /// Synchronous wrapper for direct unit tests; `sv2_upstream` calls
    /// `upstream_job_needed` -> off-lock `chain.template()` -> `upstream_job_build`.
    pub fn upstream_job_due(&mut self) -> anyhow::Result<Option<(u64, JobRequest)>> {
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        if self.sv2.channel.is_none() || self.sv2.declaring.is_some() {
            return Ok(None);
        }
        let (_, tip) = self.read_tip()?;
        if !self.upstream_job_needed(tip)? {
            return Ok(None);
        }
        let template = self.chain.template()?;
        self.upstream_job_build(template, Some(tip))
    }

    /// The session took the job set as `sv2_job`, or refused it locally (using off-lock `live_tip`).
    pub fn upstream_declared_with_tip(
        &mut self,
        template_id: u64,
        r: Result<u64, String>,
        live_tip: Option<Hash32>,
    ) {
        let Some(d) = self
            .sv2
            .declaring
            .as_mut()
            .filter(|d| d.template_id == template_id)
        else {
            return;
        };
        match r {
            Ok(id) => d.sv2_job = Some(id),
            Err(e) => {
                let prev = d.template.prev_hash;
                self.upstream_undeclare();
                self.upstream_set_failed_with_tip(
                    prev,
                    JobStage::Declare,
                    &format!("invalid-request: {e}"),
                    live_tip,
                );
            }
        }
    }

    /// The job set in flight never reached the pool: the one before it is still the pool's latest,
    /// and shares on its jobs are not stale for this one's tip.
    fn upstream_undeclare(&mut self) {
        self.sv2.declaring = None;
        (self.sv2.declared_tip, self.sv2.min_ntime) = self.sv2.before_declare;
    }

    /// The session had no room for the job set. That is no fault of the pool's or the set's, so
    /// no outage: another is built shortly, or at once on a new tip. A session that takes nothing
    /// for long ends itself (`ClientConfig::write_timeout`).
    pub fn upstream_declare_refused(&mut self, template_id: u64) {
        let Some(d) = (self.sv2.declaring.as_ref()).filter(|d| d.template_id == template_id) else {
            return;
        };
        tracing::warn!("the upstream session has no room for a job set: it is built again");
        self.sv2.failed_tip = Some(d.template.prev_hash);
        self.sv2.next_ms = self.now() + sv2_upstream::DECLARE_AGAIN_MS;
        self.upstream_undeclare();
    }

    /// The session took the job set as `sv2_job`, or refused it locally.
    pub fn upstream_declared(&mut self, template_id: u64, r: Result<u64, String>) {
        let live_tip = self.cached_tip().map(|t| t.1);
        self.upstream_declared_with_tip(template_id, r, live_tip);
    }

    /// An event of session `session` (with its channel and off-lock `live_tip`).
    /// Returns the job to publish when the pool took a custom job.
    pub fn upstream_event_with_tip(
        &mut self,
        session: u64,
        ev: Sv2Event,
        info: ChannelInfo,
        live_tip: Option<Hash32>,
    ) -> Option<JobNotify> {
        if session != self.sv2.session || self.sv2.channel.is_none() {
            return None;
        }
        self.upstream_channel(info);
        match ev {
            Sv2Event::JobDeclared {
                missing_tx_rounds, ..
            } => self.metrics.upstream_missing_tx_rounds += missing_tx_rounds as u64,
            Sv2Event::JobActive {
                job,
                pool_job_id,
                target,
            } => return self.upstream_job_active_with_tip(job, pool_job_id, target, live_tip),
            Sv2Event::JobFailed { job, stage, code } => {
                let d = self
                    .sv2
                    .declaring
                    .as_ref()
                    .filter(|d| d.sv2_job == Some(job))?;
                let prev = d.template.prev_hash;
                self.sv2.declaring = None;
                self.upstream_set_failed_with_tip(prev, stage, &code, live_tip);
            }
            Sv2Event::ShareSubmitted { tag, seq, .. } => {
                let now = self.now();
                if let Some(row) = self.sv2.pending.get_mut(&tag) {
                    row.seq = Some(seq);
                    row.verdict = PoolVerdict::Submitted;
                    row.updated_ms = now;
                    let row = row.clone();
                    self.metrics.upstream_pool_shares[1] += 1;
                    let r = self.store.put_pool_share(&row);
                    self.check_store("pool share", r);
                }
            }
            Sv2Event::ShareRejected { tag, code, .. } => {
                self.pool_share_final(tag, PoolVerdict::Rejected, Some(code), None)
            }
            Sv2Event::SharesAccepted {
                shares,
                last_seq,
                shares_sum,
                ..
            } => {
                self.metrics.upstream_shares_sum =
                    self.metrics.upstream_shares_sum.saturating_add(shares_sum);
                for (tag, _) in shares {
                    self.pool_share_final(tag, PoolVerdict::Accepted, None, Some(last_seq));
                }
            }
            Sv2Event::SharesUnconfirmed { shares } => {
                for (tag, _) in shares {
                    self.pool_share_final(
                        tag,
                        PoolVerdict::Unconfirmed,
                        Some("no-verdict".into()),
                        None,
                    );
                }
            }
            Sv2Event::ShareDropped { tag, reason, .. } => {
                self.pool_share_final(tag, PoolVerdict::Dropped, Some(reason), None)
            }
            Sv2Event::ChannelError { code } => {
                self.alert(format!("the upstream pool refused UpdateChannel: {code}"))
            }
            Sv2Event::SolutionPushed { job } => {
                self.metrics.upstream_solutions_pushed += 1;
                tracing::info!(job, "PushSolution sent to the JDS");
            }
            Sv2Event::SolutionNotPushed { job, reason } => {
                self.metrics.upstream_solutions_not_pushed += 1;
                tracing::warn!(job, "PushSolution not sent: {reason}");
            }
            // The channel's changes are read from `info`; the session's end
            // ends the task's session loop.
            Sv2Event::TargetChanged { .. }
            | Sv2Event::ExtranoncePrefixChanged { .. }
            | Sv2Event::PoolOutputsChanged { .. }
            | Sv2Event::Disconnected { .. } => {}
        }
        None
    }

    /// The channel as the session sees it now. A new extranonce prefix (or
    /// length) or new pool outputs make a job set due at once; a new target
    /// binds the job sets the pool takes from now on.
    fn upstream_channel(&mut self, info: ChannelInfo) {
        let Some(old) = &self.sv2.channel else {
            return;
        };
        if old.extranonce_prefix != info.extranonce_prefix
            || old.extranonce_size != info.extranonce_size
            || old.pool_outputs != info.pool_outputs
        {
            tracing::info!(prefix = %hex::encode(&info.extranonce_prefix), "the pool changed the channel's extranonce prefix or outputs: declaring a new job set");
            self.sv2.failed_tip = None;
            self.sv2.redeclare = true;
        }
        if old.target != info.target {
            tracing::info!(
                difficulty = sv2_link::coinbase::target_to_difficulty(&info.target),
                "the pool set a new channel target: later job sets take it"
            );
            if std::mem::take(&mut self.sv2.retarget_pending) {
                self.sv2.failed_tip = None;
                self.sv2.redeclare = true;
            }
        }
        self.sv2.channel = Some(info);
    }

    /// Wrapper for direct unit tests; runtime callers use [`Self::upstream_event_with_tip`].
    pub fn upstream_event(
        &mut self,
        session: u64,
        ev: Sv2Event,
        info: ChannelInfo,
    ) -> Option<JobNotify> {
        let live_tip = self.cached_tip().map(|t| t.1);
        self.upstream_event_with_tip(session, ev, info, live_tip)
    }

    /// The pool took the job set: issue its job, ceiling the difficulty of
    /// the target the pool bound to it, and end any outage.
    fn upstream_job_active_with_tip(
        &mut self,
        sv2_job: u64,
        pool_job_id: u32,
        target: Hash32,
        live_tip: Option<Hash32>,
    ) -> Option<JobNotify> {
        if self
            .sv2
            .declaring
            .as_ref()
            .is_none_or(|d| d.sv2_job != Some(sv2_job))
        {
            tracing::debug!(
                sv2_job,
                "the pool took a job set the hub no longer waits for"
            );
            return None;
        }
        let d = self.sv2.declaring.take()?;
        // Its snapshot was taken when it was declared. The ledger may have been frozen since.
        if !self.may_issue_job("a job set the pool took") {
            self.sv2.redeclare = true;
            return None;
        }
        // The hub's node left the job set's tip while it was in flight: its
        // work is stale, and the next job set is on the new tip.
        let tip = live_tip.or_else(|| self.cached_tip().map(|t| t.1));
        if tip.is_some_and(|t| t != d.template.prev_hash) {
            tracing::debug!(
                sv2_job,
                "the pool took a job set on a tip the hub's node has left"
            );
            self.sv2.redeclare = true;
            return None;
        }
        let channel_id = self.sv2.channel.as_ref()?.channel_id;
        let pool_name = self.upstream_active_pool().1.name;
        let pool_target = U256::from_little_endian(&target);
        let clean = self.upstream_tip != Some(d.template.prev_hash);
        let job_id = self.next_job_id;
        self.next_job_id += 1;
        let job = Job {
            job_id,
            path: Path::Upstream,
            account: None,
            template_id: d.template_id,
            snapshot_seq: d.snapshot_seq,
            fed_bits: d.template.bits,
            branch: btc::merkle_branch(&d.template.txids),
            coinb1: d.set.coinb1,
            coinb2: d.set.coinb2,
            template: d.template,
            federated: false,
            clean,
            node: None,
            sv2: Some(Sv2Job {
                session: d.session,
                pool: pool_name,
                sv2_job,
                pool_job_id,
                channel_id,
                pool_target,
                pool_bits: to_compact(pool_target),
                fixed: d.set.fixed,
                min_ntime: d.set.request.min_ntime,
            }),
            sv1: None,
        };
        tracing::debug!(
            job_id,
            pool_job_id,
            snapshot = job.snapshot_seq,
            "upstream custom job active"
        );
        self.upstream_tip = Some(job.template.prev_hash);
        let notify = JobNotify {
            max_difficulty: Some(difficulty_from_target(pool_target)),
            ..Self::notify_for(&job)
        };
        self.insert_job(job);
        self.upstream_refresh_ms = self.now();
        self.sv2.stale_retries = 0;
        self.metrics.upstream_jobs_active += 1;
        self.upstream_took_job();
        self.persist();
        Some(notify)
    }

    #[cfg(test)]
    fn upstream_job_active(
        &mut self,
        sv2_job: u64,
        pool_job_id: u32,
        target: Hash32,
    ) -> Option<JobNotify> {
        let live_tip = self.cached_tip().map(|t| t.1);
        self.upstream_job_active_with_tip(sv2_job, pool_job_id, target, live_tip)
    }

    /// A job set on `prev` failed with `code` ([`sv2_upstream::on_failure`]).
    fn upstream_set_failed_with_tip(
        &mut self,
        prev: Hash32,
        stage: JobStage,
        code: &str,
        live_tip: Option<Hash32>,
    ) {
        let tip = live_tip.or_else(|| self.cached_tip().map(|t| t.1));
        let tip_moved = tip.is_some_and(|t| t != prev);
        match sv2_upstream::on_failure(code, tip_moved, self.sv2.stale_retries) {
            OnFailure::Redeclare => {
                tracing::info!(code, "upstream job set out of date: declaring a new one");
                self.metrics.upstream_redeclares += 1;
                self.sv2.failed_tip = None;
                self.sv2.redeclare = true;
            }
            OnFailure::RetryNewTip => {
                tracing::info!(
                    code,
                    "upstream job set on an old tip: declaring on the new one"
                );
                self.metrics.upstream_redeclares += 1;
                self.sv2.stale_retries += 1;
                self.sv2.failed_tip = None;
                self.sv2.redeclare = true;
            }
            OnFailure::Outage => {
                self.metrics.upstream_job_failures += 1;
                self.sv2.stale_retries = 0;
                let now = self.now();
                self.sv2.trouble_ms.get_or_insert(now);
                self.sv2.probe.primary_since = None;
                let retry = self.cfg.upstream.as_ref().map_or(5, |u| u.retry_secs);
                self.sv2.failed_tip = Some(prev);
                self.sv2.redeclare = false;
                self.sv2.next_ms = self.now() + retry * 1000;
                let what = match stage {
                    JobStage::Declare => "declaration",
                    JobStage::CustomJob => "custom job",
                };
                tracing::warn!(code, "upstream {what} failed");
                self.upstream_outage_begin(&format!("{what} failed: {code}"));
            }
        }
    }

    #[cfg(test)]
    fn upstream_set_failed(&mut self, prev: Hash32, stage: JobStage, code: &str) {
        let live_tip = self.cached_tip().map(|t| t.1);
        self.upstream_set_failed_with_tip(prev, stage, code, live_tip);
    }

    /// Open an outage, unless one is open: upstream jobs become solo jobs
    /// at once (the driver's next tick).
    fn upstream_outage_begin(&mut self, reason: &str) {
        self.upstream_close_period(&format!("outage: {reason}"));
        if self.sv2.outage.is_some() {
            tracing::debug!("upstream outage continues: {reason}");
            return;
        }
        let now = self.now();
        let id = match self.store.open_outage(now, reason) {
            Ok(id) => id,
            Err(e) => {
                self.storage_failed("upstream outage", e);
                0
            }
        };
        self.sv2.outage = Some(OutageRow {
            id,
            start_ms: now,
            end_ms: None,
            routed_ms: None,
            reason: reason.to_string(),
        });
        self.sv2.day_outages.push(outage::OutageSpan {
            start_ms: now,
            end_ms: None,
        });
        self.metrics.upstream_outages += 1;
        self.upstream_refresh_ms = 0;
        let solo = self.cfg.upstream.as_ref().map_or(0, |u| u.outage_solo_secs);
        // A failback's gap is the hub's own, and seconds long; a stop of the hub's own
        // (B11) routes at once and raises its own alert.
        if reason.starts_with("failing back to ") || self.exposure_stopped() {
            return;
        }
        self.alert(format!(
            "upstream outage ({reason}): solo jobs for {solo} s, then every port mines the federation"
        ));
    }

    /// An outage of the hub's own making (B11): routed to the federation at once, since solo
    /// jobs' work is owed for too.
    fn upstream_outage_routed(&mut self, reason: &str) {
        let open = self.sv2.outage.is_some();
        self.upstream_outage_begin(reason);
        let now = self.now();
        let Some(o) = self.sv2.outage.as_mut().filter(|o| o.routed_ms.is_none()) else {
            return;
        };
        // One it opened is routed from its first moment.
        let now = if open { now } else { o.start_ms };
        o.routed_ms = Some(now);
        let id = o.id;
        let r = self.store.set_outage_routed(id, now);
        self.check_store("upstream outage", r);
        // One more job on the path, for its sessions to move by.
        self.upstream_refresh_ms = 0;
    }

    /// Whether work credited at `now` is left out of the routing balance:
    /// inside an outage, within the first [`outage::MAX_OUTAGE_SECS_PER_DAY`]
    /// of the day's outage time, as rule 10 counts it.
    fn outage_left_out(&mut self, now: u64) -> bool {
        let today = now / DAY_MS * DAY_MS;
        self.sv2
            .day_outages
            .retain(|o| o.end_ms.is_none_or(|e| e > today));
        if self.sv2.day_outages.is_empty() {
            return false;
        }
        let spans = outage::left_out(
            &self.sv2.day_outages,
            outage::MAX_OUTAGE_SECS_PER_DAY * 1000,
            now.saturating_add(1),
        );
        outage::is_left_out(&spans, now)
    }

    fn upstream_outage_end(&mut self) {
        let Some(o) = self.sv2.outage.take() else {
            return;
        };
        let now = self.now();
        if let Some(d) = self
            .sv2
            .day_outages
            .last_mut()
            .filter(|d| d.end_ms.is_none())
        {
            d.end_ms = Some(now);
        }
        let r = self.store.close_outage(Some(o.id), now).map(|_| ());
        self.check_store("upstream outage", r);
        tracing::info!(
            secs = now.saturating_sub(o.start_ms) / 1000,
            reason = %o.reason,
            "upstream outage over: the pool takes custom jobs again"
        );
    }

    /// Move an outage past `outage_solo_secs` to federation routing; true
    /// when this call did.
    pub fn upstream_outage_tick(&mut self) -> bool {
        let Some(solo_ms) = self
            .cfg
            .upstream
            .as_ref()
            .map(|u| u.outage_solo_secs * 1000)
        else {
            return false;
        };
        let now = self.now();
        let Some(o) = self.sv2.outage.as_mut() else {
            return false;
        };
        if o.routed_ms.is_some() || now < o.start_ms + solo_ms {
            return false;
        }
        o.routed_ms = Some(now);
        let id = o.id;
        let r = self.store.set_outage_routed(id, now);
        self.check_store("upstream outage", r);
        self.alert(format!(
            "upstream outage past {} s: every port routes all work to the federation until a pool takes jobs again",
            solo_ms / 1000
        ));
        true
    }

    /// Whether split and upstream ports route all work to the federation: an
    /// upstream outage is past its solo window (TDR 06 §5.2, TDR 06b §4.6).
    pub fn upstream_routes_federation(&self) -> bool {
        self.sv2
            .outage
            .as_ref()
            .is_some_and(|o| o.routed_ms.is_some())
    }

    /// What the session sends next, in order.
    pub fn take_upstream_out(&mut self) -> Vec<Outgoing> {
        self.sv1_drop_cleaned_retries();
        std::mem::take(&mut self.sv2.outbox)
    }

    /// `session` had no room for these yet: they go out before anything queued since. Those of a
    /// session that has ended went with it ([`Self::upstream_link_down`]).
    pub(crate) fn upstream_out_again(&mut self, session: u64, again: Vec<Outgoing>) {
        if session == self.sv2.session && self.sv2.channel.is_some() {
            self.sv2.outbox.splice(0..0, again);
        }
    }

    /// Dispatch an SV2 custom-job solution (`PushSolution`) and/or pool share
    /// (deferring onto `pending_block` when async block submission is enabled so
    /// `bitcoind` always gets Attempt 1 first).
    #[allow(clippy::too_many_arguments)]
    fn dispatch_sv2_share(
        &mut self,
        job: &Job,
        s: &Sv2Job,
        share_hash: Key32,
        hash: &Hash32,
        p: &SubmitParams,
        meets_bitcoin: bool,
        pending_block: &mut Option<PendingBlockSubmit>,
    ) {
        let share = sv2_upstream::share(
            &s.fixed,
            &p.extranonce1,
            &p.extranonce2,
            p.ntime,
            p.nonce,
            p.version,
        );
        if meets_bitcoin && s.session == self.sv2.session && self.sv2.channel.is_some() {
            let sol = Outgoing::Solution {
                sv2_job: s.sv2_job,
                share: share.clone(),
            };
            if let Some(pb) = pending_block.as_mut() {
                pb.deferred_sv2_solution = Some((s.session, sol));
            } else {
                self.sv2.outbox.push(sol);
            }
        }
        if meets(hash, s.pool_target) || meets_bitcoin {
            let before_len = self.sv2.outbox.len();
            self.queue_pool_share(job, s, share_hash, share, meets_bitcoin);
            if let Some(pb) = pending_block.as_mut() {
                if self.sv2.outbox.len() > before_len {
                    if let Some(out_share) = self.sv2.outbox.pop() {
                        if let Outgoing::Share { tag, .. } = &out_share {
                            self.sv2.deferred.insert(*tag);
                        }
                        pb.deferred_sv2_pool_share = Some((s.session, out_share));
                    }
                }
            }
        }
    }

    /// Queue a share that met its custom job's pool target, and record it.
    /// A share for a session that ended, or on a tip the hub's node has left
    /// (the pool would still take it until the next custom job, but the
    /// work is stale, TDR 06a §5.4), is recorded as dropped.
    fn queue_pool_share(
        &mut self,
        job: &Job,
        s: &Sv2Job,
        share_hash: Key32,
        share: sv2_link::client::Share,
        block: bool,
    ) {
        let now = self.now();
        let tag = self.sv2.next_tag;
        self.sv2.next_tag += 1;
        let mut row = PoolShareRow {
            share_hash,
            job_id: job.job_id,
            pool_job_id: s.pool_job_id,
            channel_id: s.channel_id,
            target: s.pool_bits,
            seq: None,
            verdict: PoolVerdict::Pending,
            code: None,
            ack_seq: None,
            block,
            created_ms: now,
            updated_ms: now,
            pool: Some(s.pool.clone()),
        };
        let skip = if s.session != self.sv2.session || self.sv2.channel.is_none() {
            Some("link-down")
        } else if self
            .sv2
            .declared_tip
            .is_some_and(|t| t != job.template.prev_hash)
        {
            Some("stale-tip")
        } else {
            None
        };
        match skip {
            Some(why) => {
                row.verdict = PoolVerdict::Dropped;
                row.code = Some(why.into());
                self.metrics.upstream_pool_shares[5] += 1;
            }
            None => {
                self.sv2.outbox.push(Outgoing::Share {
                    sv2_job: s.sv2_job,
                    tag,
                    share,
                    is_block: block,
                });
                self.sv2.pending.insert(tag, row.clone());
                self.metrics.upstream_pool_shares[0] += 1;
            }
        }
        let r = self.store.put_pool_share(&row);
        self.check_store("pool share", r);
    }

    /// A pool share's last verdict.
    fn pool_share_final(
        &mut self,
        tag: u64,
        verdict: PoolVerdict,
        code: Option<String>,
        ack_seq: Option<u32>,
    ) {
        let Some(mut row) = self.sv2.pending.remove(&tag) else {
            return;
        };
        let code = code.map(|c| {
            if c.len() > 128 {
                c.chars().take(128).collect()
            } else {
                c
            }
        });
        row.verdict = verdict;
        row.code = code;
        row.ack_seq = ack_seq;
        row.updated_ms = self.now();
        if let Some(i) = PoolVerdict::ALL.iter().position(|v| *v == verdict) {
            self.metrics.upstream_pool_shares[i] += 1;
        }
        match verdict {
            PoolVerdict::Accepted => {
                self.count_pool_accepted(row.target, row.created_ms);
                self.note_pool_verdict(true)
            }
            PoolVerdict::Rejected => {
                let code = row.code.clone().unwrap_or_default();
                tracing::debug!(share = %row.share_hash.short(), seq = ?row.seq, %code, "the pool rejected a share");
                let key = if self.metrics.upstream_rejections.contains_key(&code)
                    || self.metrics.upstream_rejections.len() < 64
                {
                    code
                } else {
                    "other".to_string()
                };
                *self.metrics.upstream_rejections.entry(key).or_default() += 1;
                self.note_pool_verdict(false);
            }
            _ => {}
        }
        let r = match self.sv1_blocks.remove(&tag) {
            Some(_) => self.store.finish_sv1_block(&row),
            None => self.store.put_pool_share(&row),
        };
        self.check_store("pool share", r);
    }

    /// Alert when 10% or more of the last 100 verdicts (at least 20) are
    /// rejections; re-arm below 5%.
    fn note_pool_verdict(&mut self, accepted: bool) {
        let v = &mut self.sv2.verdicts;
        v.push_back(accepted);
        while v.len() > 100 {
            v.pop_front();
        }
        let (n, rejected) = (v.len(), v.iter().filter(|a| !**a).count());
        if !self.sv2.rejection_alerted && n >= 20 && rejected * 10 >= n {
            self.sv2.rejection_alerted = true;
            self.alert(format!(
                "the upstream pool rejected {rejected} of the last {n} shares: {:?}",
                self.metrics.upstream_rejections
            ));
        } else if self.sv2.rejection_alerted && rejected * 20 < n {
            self.sv2.rejection_alerted = false;
        }
    }

    /// `/hub`'s `upstream`: the pool the upstream path mines for (public
    /// config, no secrets) and the link's state, or solo jobs (step 1).
    pub fn upstream_body(&self) -> Value {
        let Some(u) = &self.cfg.upstream else {
            return json!({ "pool": null, "jobs": "solo" });
        };
        let ch = self.sv2.channel.as_ref();
        let current = self.current_job_on(Path::Upstream);
        let jobs = if self.sv2.outage.is_some() {
            "solo"
        } else if current.is_some_and(|j| j.sv2.is_some()) {
            "sv2"
        } else if current.is_some_and(|j| j.sv1.is_some()) {
            "sv1"
        } else {
            "none"
        };
        let now = self.now();
        let in_force = hubledger::fpps::in_force(&self.terms, now);
        let active = self.upstream_active_pool().1;
        // Public config only: never the SV1 password (amendment 50).
        json!({
            "pool": u.pool,
            "jds": u.jds,
            "authority_pubkey": u.authority_pubkey,
            "user_identity": u.user_identity,
            "protocol": active.protocol,
            "agent": self.sv2.sv1.as_ref().map(|l| l.agent_str()),
            "mode": u.mode(),
            "commit_root": u.commit_root && active.protocol == "sv2",
            "outage_solo_secs": u.outage_solo_secs,
            "nominal_hashrate": u.nominal_hashrate,
            "scheme": u.scheme,
            "arrangements": in_force
                .map(|v| v.terms.arrangements.clone())
                .unwrap_or_else(|| if u.allow_miner_accounts { vec![1, 2] } else { vec![1] }),
            "allow_miner_accounts": u.allow_miner_accounts,
            "exposure": self.exposure_json(),
            "miner_accounts": u.allow_miner_accounts.then(|| json!({
                "in_force": self.miner_accounts_in_force(),
                "active": self.accounts.active_count(),
                "max": u.max_miner_accounts,
                "allowlist": !u.allowed_miner_accounts.is_empty(),
            })),
            "fpps_method": hubledger::fpps::METHOD,
            "terms_seq": in_force.map(|v| v.terms.seq),
            "terms_pending": self.terms.last().filter(|v| v.effective_ms() > now).map(|v| json!({ "seq": v.terms.seq, "effective_from": v.terms.effective_from })),
            "pool_fee_bps": in_force.map(|v| v.terms.pool_fee_bps()),
            "settle_days": in_force.map(|v| v.terms.settle_days),
            "payout_address": in_force.map(|v| v.terms.payout_address.clone()),
            "settled_through": self.fpps.last_settled.map(sv2_upstream::day_label),
            "link": if self.upstream_session_up() { "up" } else { "down" },
            "jobs": jobs,
            "channel": ch.map(|c| json!({
                "channel_id": c.channel_id,
                "extranonce_prefix": hex::encode(&c.extranonce_prefix),
                "extranonce_size": c.extranonce_size,
                "difficulty": sv2_link::coinbase::target_to_difficulty(&c.target),
            })),
            "outage": self.sv2.outage.as_ref().map(|o| json!({
                "since_ms": o.start_ms,
                "reason": o.reason,
                "routing": if o.routed_ms.is_some() { "federation" } else { "solo" },
            })),
            "active_pool": self.upstream_active_pool().1.name,
            "pools": self.upstream_pools_json(),
        })
    }

    /// The configured pools, in order, each with its label against this
    /// build's vetted list (TDR 06b §4.2): public config, no secrets.
    fn upstream_pools_json(&self) -> Vec<Value> {
        let list = crate::pools::PoolList::builtin(&self.cfg.network.chain);
        self.upstream_pools()
            .iter()
            .map(|p| {
                let label =
                    list.label_with_protocol(&p.protocol, &p.pool, &p.jds, &p.authority_pubkey);
                let (verified, near_miss) = match &label {
                    crate::pools::PoolLabel::Vetted { verified, .. } => {
                        (Some(verified.clone()), None)
                    }
                    crate::pools::PoolLabel::Custom { near_miss } => (None, near_miss.clone()),
                };
                json!({
                    "name": p.name,
                    "protocol": p.protocol,
                    "pool": p.pool,
                    "jds": p.jds,
                    "authority_pubkey": p.authority_pubkey,
                    "user_identity": p.user_identity,
                    "scheme": p.scheme,
                    "pool_fee_bps": p.pool_fee_bps,
                    "label": label.as_str(),
                    "verified": verified,
                    "near_miss": near_miss,
                })
            })
            .collect()
    }

    /// `/upstream/pools` (TDR 06b §4.8): the configured pools with their
    /// labels, the one the hub mines for, and the periods it mined for each
    /// that overlap `[from_ms, to_ms)`.
    pub fn upstream_pools_body(&self, from_ms: u64, to_ms: u64) -> Result<Value, ApiError> {
        self.no_sv2()?;
        let periods = self
            .store
            .pool_periods(from_ms, to_ms)
            .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
        Ok(json!({
            "from_ms": from_ms,
            "to_ms": to_ms,
            "active": self.upstream_active_pool().1.name,
            "pools": self.upstream_pools_json(),
            "periods": periods.iter().map(period_json).collect::<Vec<_>>(),
        }))
    }

    fn no_sv2(&self) -> Result<(), ApiError> {
        match self.cfg.upstream {
            Some(_) => Ok(()),
            None => Err(ApiError::NotFound(
                "this hub has no upstream pool ([upstream])".into(),
            )),
        }
    }

    /// `/upstream/outages`: the outages that overlap `[from_ms, to_ms)`.
    pub fn upstream_outages_body(&self, from_ms: u64, to_ms: u64) -> Result<Value, ApiError> {
        self.no_sv2()?;
        let rows = self
            .store
            .outages(from_ms, to_ms)
            .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
        Ok(
            json!({ "from_ms": from_ms, "to_ms": to_ms, "outages": rows.iter().map(outage_json).collect::<Vec<_>>() }),
        )
    }

    /// Conservative timestamp watermark for `GET /upstream/accounts/:miner/receipts`
    /// (`N1`): captured while holding the engine lock (so every prior `submit_batch`
    /// has already committed to SQLite WAL before `read_store` opens its snapshot),
    /// minus `group_commit_ms` when file-backed so no staged-but-uncommitted receipt
    /// can precede the signed `at` while missing from the reader page.
    pub fn account_receipts_read_cut_ms(&self) -> u64 {
        let coalesce_ms = if self.cfg.storage.db_path.is_some() {
            self.cfg.storage.group_commit_ms
        } else {
            0
        };
        self.now().saturating_sub(coalesce_ms)
    }

    /// `GET /upstream/accounts/:miner/receipts?after=&limit=` (B#6, amendment 53),
    /// read off the engine lock via the API's store reader (L3).
    pub fn upstream_account_receipts_body(
        store: &Store,
        has_upstream: bool,
        npub: &Key32,
        after: u64,
        limit: usize,
    ) -> Result<Value, ApiError> {
        let internal = |e: anyhow::Error| ApiError::Internal(format!("{e:#}"));
        if !has_upstream && !store.has_any_account_data(npub).map_err(internal)? {
            return Err(ApiError::NotFound(
                "this hub has no upstream pool ([upstream])".into(),
            ));
        }
        let (rows, next) = store
            .account_receipts(npub, after, limit)
            .map_err(internal)?;
        Ok(json!({
            "miner": npub,
            "receipts": rows.iter().map(|r| json!({
                "seq": r.seq,
                "hex": hex::encode(r.receipt.to_bytes()),
            })).collect::<Vec<_>>(),
            "next": next,
        }))
    }

    /// `GET /upstream/accounts/:miner/pool_shares?after=&limit=&from=&to=` (B#6, M1),
    /// paged off the engine lock via the API's store reader.
    pub fn upstream_account_pool_shares_body(
        store: &Store,
        has_upstream: bool,
        npub: &Key32,
        after: u64,
        from_ms: u64,
        to_ms: u64,
        limit: usize,
    ) -> Result<Value, ApiError> {
        let internal = |e: anyhow::Error| ApiError::Internal(format!("{e:#}"));
        if !has_upstream && !store.has_any_account_data(npub).map_err(internal)? {
            return Err(ApiError::NotFound(
                "this hub has no upstream pool ([upstream])".into(),
            ));
        }
        let (rows, next) = store
            .account_pool_shares_paged(npub, after, from_ms, to_ms, limit)
            .map_err(internal)?;
        Ok(json!({
            "miner": npub,
            "shares": rows.iter().map(|(seq, sh)| json!({
                "seq": seq,
                "share_hash": sh.share_hash,
                "account_id": sh.account_id,
                "pool": sh.pool,
                "target": sh.target,
                "verdict": sh.verdict.as_str(),
                "code": sh.code,
                "created_ms": sh.created_ms,
                "updated_ms": sh.updated_ms,
            })).collect::<Vec<_>>(),
            "next": next,
        }))
    }

    /// Live status map of currently loaded miner accounts (keyed by `account_id`,
    /// never raw `pool_user`) for [`Self::upstream_account_summary_body`].
    pub fn account_live_statuses(&self) -> HashMap<Key32, &'static str> {
        self.accounts
            .links
            .values()
            .map(|a| (a.account_id, a.state.as_str()))
            .collect()
    }

    /// `GET /upstream/accounts/:miner?from=&to=` (B#6, amendment 53, M1): lightweight
    /// per-day aggregates and outages read off the engine lock via the API's store
    /// reader. Individual pool shares are served via paged
    /// `GET /upstream/accounts/:miner/pool_shares`. Never exposes raw `pool_user`.
    pub fn upstream_account_summary_body(
        store: &Store,
        has_upstream: bool,
        live_statuses: &HashMap<Key32, &'static str>,
        npub: &Key32,
        from_ms: u64,
        to_ms: u64,
    ) -> Result<Value, ApiError> {
        let internal = |e: anyhow::Error| ApiError::Internal(format!("{e:#}"));
        if !has_upstream && !store.has_any_account_data(npub).map_err(internal)? {
            return Err(ApiError::NotFound(
                "this hub has no upstream pool ([upstream])".into(),
            ));
        }
        let accounts = store.miner_accounts(npub).map_err(internal)?;
        let pool_by_acct: HashMap<Key32, String> = accounts
            .iter()
            .map(|a| (a.account_id, a.pool.clone()))
            .collect();
        let receipt_groups = store
            .account_receipt_work_by_day(npub, from_ms, to_ms)
            .map_err(internal)?;
        let share_groups = store
            .account_pool_share_summary_by_day(npub, from_ms, to_ms)
            .map_err(internal)?;
        let mut ids: Vec<Key32> = accounts.iter().map(|a| a.account_id).collect();
        for (_, aid, _, _) in &receipt_groups {
            if !ids.contains(aid) {
                ids.push(*aid);
            }
        }
        for (_, aid, _, _, _, _) in &share_groups {
            if !ids.contains(aid) {
                ids.push(*aid);
            }
        }
        let outages = store
            .account_outages_for_ids(&ids, from_ms, to_ms)
            .map_err(internal)?;

        #[derive(Default)]
        struct DayAgg {
            pool: String,
            work: u128,
            receipts: u64,
            counts: [u64; 6],
            accepted_pool_work: u128,
            accepted_pool_shares: u64,
        }
        let mut by_day: BTreeMap<(u64, Key32), DayAgg> = BTreeMap::new();
        for (day, aid, local_target, count) in receipt_groups {
            let e = by_day.entry((day, aid)).or_default();
            if e.pool.is_empty() {
                e.pool = pool_by_acct.get(&aid).cloned().unwrap_or_default();
            }
            e.work = e.work.saturating_add(
                u128::from(count).saturating_mul(u128::from(share_weight(local_target))),
            );
            e.receipts = e.receipts.saturating_add(count);
        }
        for (day, aid, pool, verdict, target, count) in share_groups {
            let e = by_day.entry((day, aid)).or_default();
            if e.pool.is_empty() {
                e.pool = pool;
            }
            if let Some(i) = PoolVerdict::ALL.iter().position(|v| *v == verdict) {
                e.counts[i] = e.counts[i].saturating_add(count);
            }
            if verdict == PoolVerdict::Accepted {
                e.accepted_pool_shares = e.accepted_pool_shares.saturating_add(count);
                e.accepted_pool_work = e.accepted_pool_work.saturating_add(
                    u128::from(count).saturating_mul(u128::from(share_weight(target))),
                );
            }
        }
        let days_json: Vec<Value> = by_day
            .into_iter()
            .map(|((day, aid), agg)| {
                let mut pool_shares = serde_json::Map::new();
                for (i, v) in PoolVerdict::ALL.iter().enumerate() {
                    pool_shares.insert(v.as_str().to_string(), json!(agg.counts[i]));
                }
                json!({
                    "day": day,
                    "label": sv2_upstream::day_label(day),
                    "account_id": aid,
                    "pool": agg.pool,
                    "work": agg.work.to_string(),
                    "receipts": agg.receipts,
                    "pool_shares": pool_shares,
                    "accepted_pool_work": agg.accepted_pool_work.to_string(),
                    "accepted_pool_shares": agg.accepted_pool_shares,
                })
            })
            .collect();
        Ok(json!({
            "miner": npub,
            "from_ms": from_ms,
            "to_ms": to_ms,
            "accounts": accounts.iter().map(|a| json!({
                "account_id": a.account_id,
                "pool": a.pool,
                "status": live_statuses.get(&a.account_id).copied().unwrap_or("idle"),
                "first_seen_ms": a.first_seen_ms,
                "last_seen_ms": a.last_seen_ms,
            })).collect::<Vec<_>>(),
            "days": days_json,
            "outages": outages.iter().map(|o| json!({
                "account_id": o.account_id,
                "start_ms": o.start_ms,
                "end_ms": o.end_ms,
                "reason": o.reason,
            })).collect::<Vec<_>>(),
        }))
    }

    /// `/upstream/statements` (TDR 06 §5.11): per UTC day, the pool shares
    /// the hub sent and their verdicts (rejections by the pool's code), the
    /// work the pool accepted in share-weight units (count × `share_weight` of
    /// each job's pool target, not the pool's truncated `new_shares_sum`), the
    /// outages, and from the first terms day on the FPPS accounting
    /// ([`Self::statement_fpps`]): the rate once settled, the obligation, what
    /// the pool owes for the work it accepted, its payments, and the running
    /// totals. Importing a pool's own statement is not built.
    pub fn upstream_statements_body(&self, from_ms: u64, to_ms: u64) -> Result<Value, ApiError> {
        self.no_sv2()?;
        let internal = |e: anyhow::Error| ApiError::Internal(format!("{e:#}"));
        let empty = || {
            json!({
                "pool_shares": PoolVerdict::ALL.iter().map(|v| (v.as_str(), 0)).collect::<BTreeMap<_, _>>(),
                "rejected_by_code": {},
                "dropped_by_reason": {},
                "pools": {},
            })
        };
        // Public, and over every day by default: the days that can no longer change are
        // summed once and kept ([`fpps::StatementCache`]).
        let counts = self.pool_share_counts(from_ms, to_ms).map_err(internal)?;
        let outages = self.store.outages(from_ms, to_ms).map_err(internal)?;
        let periods = self.store.pool_periods(from_ms, to_ms).map_err(internal)?;
        let mut days: BTreeMap<u64, Value> = BTreeMap::new();
        let mut work: BTreeMap<u64, u128> = BTreeMap::new();
        for c in &counts {
            let d = days.entry(c.day).or_insert_with(empty);
            let n = d["pool_shares"][c.verdict.as_str()].as_u64().unwrap_or(0) + c.count;
            d["pool_shares"][c.verdict.as_str()] = json!(n);
            // By pool (TDR 06b §4.8); rows from before backups name none.
            let pool = c.pool.as_deref().unwrap_or("unknown");
            let n = d["pools"][pool][c.verdict.as_str()].as_u64().unwrap_or(0) + c.count;
            d["pools"][pool][c.verdict.as_str()] = json!(n);
            let by = match c.verdict {
                PoolVerdict::Rejected => Some("rejected_by_code"),
                PoolVerdict::Dropped => Some("dropped_by_reason"),
                _ => None,
            };
            if let Some(by) = by {
                let code = c.code.clone().unwrap_or_default();
                let n = d[by][&code].as_u64().unwrap_or(0) + c.count;
                d[by][&code] = json!(n);
            }
            if c.verdict == PoolVerdict::Accepted {
                *work.entry(c.day).or_default() += c.count as u128 * share_weight(c.target) as u128;
            }
        }
        // The window is the caller's: its days are reckoned so that none can
        // overflow, which would panic with the engine's lock held.
        for o in &outages {
            let first = o.start_ms.max(from_ms) / DAY_MS;
            let last = o.end_ms.unwrap_or(self.now()).min(to_ms.saturating_sub(1)) / DAY_MS;
            for day in first..=last {
                days.entry(day).or_insert_with(empty);
            }
        }
        // The FPPS accounting, with running totals from the first terms day:
        // the pool's accepted work of every day up to the window's end.
        let (from_day, to_day) = (from_ms / DAY_MS, to_ms.saturating_sub(1) / DAY_MS);
        let mut all_work: BTreeMap<u64, u128> = BTreeMap::new();
        for c in self.pool_share_counts(0, to_ms).map_err(internal)? {
            if c.verdict == PoolVerdict::Accepted {
                *all_work.entry(c.day).or_default() +=
                    c.count as u128 * share_weight(c.target) as u128;
            }
        }
        let fpps = self
            .statement_fpps(from_day, to_day, &all_work)
            .map_err(internal)?;
        for day in fpps.keys() {
            days.entry(*day).or_insert_with(empty);
        }
        let u = self.cfg.upstream.as_ref().expect("checked");
        let list: Vec<Value> = days
            .into_iter()
            .map(|(day, mut d)| {
                let start = day.saturating_mul(DAY_MS);
                let end = start.saturating_add(DAY_MS);
                d["day"] = json!(sv2_upstream::day_label(day));
                d["accepted_work"] = json!(work.get(&day).copied().unwrap_or(0).to_string());
                d["outages"] = json!(outages
                    .iter()
                    .filter(|o| o.start_ms < end && o.end_ms.is_none_or(|e| e >= start))
                    .map(outage_json)
                    .collect::<Vec<_>>());
                d["periods"] = json!(periods
                    .iter()
                    .filter(|p| p.start_ms < end && p.end_ms.is_none_or(|e| e >= start))
                    .map(period_json)
                    .collect::<Vec<_>>());
                if let Some(Value::Object(f)) = fpps.get(&day) {
                    for (k, v) in f {
                        d[k] = v.clone();
                    }
                }
                d
            })
            .collect();
        let now = self.now();
        Ok(json!({
            "pool": u.pool,
            "user_identity": u.user_identity,
            "method": hubledger::fpps::METHOD,
            "terms_seq": hubledger::fpps::in_force(&self.terms, now).map(|v| v.terms.seq),
            "payout_address": hubledger::fpps::in_force(&self.terms, now).map(|v| v.terms.payout_address.clone()),
            "settled_through": self.fpps.last_settled.map(sv2_upstream::day_label),
            "from_ms": from_ms,
            "to_ms": to_ms,
            "days": list,
        }))
    }

    /// The upstream link's metrics (TDR 06 §5.2).
    fn upstream_metrics(&self) -> String {
        let m = &self.metrics;
        let phase = match &self.sv2.outage {
            None => 0,
            Some(o) if o.routed_ms.is_none() => 1,
            Some(_) => 2,
        };
        let mut out = format!(
            "# TYPE hb_upstream_link_up gauge\nhb_upstream_link_up {}\n\
             # TYPE hb_upstream_outage gauge\nhb_upstream_outage {phase}\n\
             # TYPE hb_upstream_outages_total counter\nhb_upstream_outages_total {}\n\
             # TYPE hb_upstream_failovers_total counter\nhb_upstream_failovers_total {}\n\
             # TYPE hb_upstream_failbacks_total counter\nhb_upstream_failbacks_total {}\n\
             # TYPE hb_upstream_sessions_total counter\nhb_upstream_sessions_total {}\n\
             # TYPE hb_upstream_declares_total counter\n\
             hb_upstream_declares_total{{result=\"declared\"}} {}\n\
             hb_upstream_declares_total{{result=\"active\"}} {}\n\
             hb_upstream_declares_total{{result=\"failed\"}} {}\n\
             hb_upstream_declares_total{{result=\"redeclared\"}} {}\n\
             # TYPE hb_upstream_missing_tx_rounds_total counter\nhb_upstream_missing_tx_rounds_total {}\n\
             # TYPE hb_upstream_shares_sum_total counter\nhb_upstream_shares_sum_total {}\n\
             # TYPE hb_upstream_solutions_total counter\n\
             hb_upstream_solutions_total{{result=\"pushed\"}} {}\n\
             hb_upstream_solutions_total{{result=\"not_pushed\"}} {}\n",
            self.upstream_session_up() as u8,
            m.upstream_outages,
            m.upstream_failovers,
            m.upstream_failbacks,
            m.upstream_sessions,
            m.upstream_declared,
            m.upstream_jobs_active,
            m.upstream_job_failures,
            m.upstream_redeclares,
            m.upstream_missing_tx_rounds,
            m.upstream_shares_sum,
            m.upstream_solutions_pushed,
            m.upstream_solutions_not_pushed,
        );
        // The pool the hub mines for (TDR 06b §4.8): 1 for the active one.
        out.push_str("# TYPE hb_upstream_active_pool gauge\n");
        for (i, p) in self.upstream_pools().iter().enumerate() {
            out.push_str(&format!(
                "hb_upstream_active_pool{{pool=\"{}\",index=\"{i}\"}} {}\n",
                p.name.replace(['"', '\\', '\n'], "_"),
                (i == self.sv2.active) as u8
            ));
        }
        out.push_str("# TYPE hb_upstream_pool_shares_total counter\n");
        for (v, n) in PoolVerdict::ALL.iter().zip(m.upstream_pool_shares) {
            out.push_str(&format!(
                "hb_upstream_pool_shares_total{{verdict=\"{}\"}} {n}\n",
                v.as_str()
            ));
        }
        out.push_str("# TYPE hb_upstream_rejections_total counter\n");
        for (code, n) in &m.upstream_rejections {
            out.push_str(&format!(
                "hb_upstream_rejections_total{{code=\"{}\"}} {n}\n",
                code.replace(['"', '\\', '\n'], "_")
            ));
        }
        if let Some(c) = &self.sv2.channel {
            out.push_str(&format!(
                "# TYPE hb_upstream_pool_difficulty gauge\nhb_upstream_pool_difficulty {}\n",
                sv2_link::coinbase::target_to_difficulty(&c.target)
            ));
        }
        out.push_str(&format!(
            "# TYPE hb_upstream_retargets_total counter\nhb_upstream_retargets_total {}\n",
            m.upstream_retargets
        ));
        out.push_str(&self.fpps_metrics());
        out
    }
}

fn period_json(p: &PoolPeriodRow) -> Value {
    json!({
        "pool": p.pool,
        "start_ms": p.start_ms,
        "end_ms": p.end_ms,
        "end_reason": p.end_reason,
    })
}

fn outage_json(o: &OutageRow) -> Value {
    json!({
        "start_ms": o.start_ms,
        "end_ms": o.end_ms,
        "routed_ms": o.routed_ms,
        "reason": o.reason,
    })
}

/// B7: Submit a found Bitcoin block with bounded retries on transient RPC errors.
/// - If bitcoind accepts (`Ok(None)`), returns `None`.
/// - If the tip already equals this block's own hash (first call succeeded on
///   bitcoind but the HTTP response was lost), returns `None` (found, not rejected).
/// - If the tip moved to a different block, asks bitcoind one final time before
///   giving up so `duplicate` / `inconclusive` are classified accurately.
pub(crate) fn submit_block_with_retry(
    chain: &dyn ChainBackend,
    block: &[u8],
    expected_prev: Hash32,
) -> Option<String> {
    let block_hash = (block.len() >= 80).then(|| hubledger::sha256d(&block[..80]));
    let mut last_err = String::new();
    for delay_ms in [Some(50u64), Some(100), Some(250), Some(500), None] {
        match chain.submit_block(block) {
            Ok(None) => return None,
            Ok(Some(r)) => return Some(r),
            Err(e) => {
                last_err = format!("submitblock failed: {e}");
                if let Ok((_, tip_hash)) = chain.tip() {
                    if block_hash == Some(tip_hash) {
                        return None;
                    }
                    if tip_hash != expected_prev {
                        // Tip moved to another block; ask bitcoind once more before giving up.
                        return match chain.submit_block(block) {
                            Ok(None) => None,
                            Ok(Some(r)) => Some(r),
                            Err(e2) => Some(format!(
                                "tip moved on after transient submitblock error: {e2}"
                            )),
                        };
                    }
                }
                if let Some(ms) = delay_ms {
                    std::thread::sleep(std::time::Duration::from_millis(ms));
                }
            }
        }
    }
    Some(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A public window reaching to `u64::MAX`, with an upstream outage open:
    /// a normal answer, and the engine's lock stays whole. The statement's
    /// last day overflowed with the lock held, and every later request
    /// panicked on the poisoned lock while the process stayed up.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_far_window_is_answered_and_leaves_the_lock_whole() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let mut e = split_auto::test_engine(clock, Default::default());
        e.upstream_outage_begin("test");
        let engine: crate::SharedEngine = Arc::new(std::sync::Mutex::new(e));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(crate::api::serve(engine.clone(), l));
        let far = [
            "/upstream/statements?from=18446744073700000000&to=18446744073709551615",
            "/upstream/statements?to=18446744073709551615",
            "/upstream/outages?from=18446744073700000000&to=18446744073709551615",
            "/split/auto?from=18446744073700000000&to=18446744073709551615",
        ];
        for path in far {
            let url = format!("{base}{path}");
            let status =
                tokio::task::spawn_blocking(move || match crate::http().get(&url).call() {
                    Ok(r) => r.status(),
                    Err(ureq::Error::Status(c, _)) => c,
                    Err(e) => panic!("{e}"),
                })
                .await
                .unwrap();
            assert_eq!(status, 200, "{path}");
            assert!(!engine.is_poisoned(), "{path}");
        }
        // And by itself, the body reckons such a window's days without overflow.
        let e = engine.lock().unwrap();
        let body = e.upstream_statements_body(u64::MAX - 5, u64::MAX).unwrap();
        assert!(body["days"].as_array().is_some());
    }

    /// A change of payout script takes effect `payout_change_delay_blocks`
    /// after the tip, the time a miner has to see a thief's: with no tip read
    /// yet, it is refused rather than counted from block 0. A first binding,
    /// or one keeping the script, is taken.
    #[test]
    fn a_script_change_waits_for_a_tip() {
        struct NoNode;
        impl ChainBackend for NoNode {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                anyhow::bail!("down")
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                anyhow::bail!("down")
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                anyhow::bail!("down")
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("down")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                anyhow::bail!("down")
            }
        }
        let cfg = HubConfig::from_toml(
            "[identity]\n\
             hub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"\n\
             payout_script = \"51\"\n",
        )
        .unwrap();
        let mut e = Engine::new(
            cfg,
            SigningKey::from_seed("no node"),
            Arc::new(NoNode),
            None,
            None,
        )
        .unwrap();
        let miner = SigningKey::from_seed("binding miner");
        let at = e.now() / 1000;
        let bind = |script: u8, at: u64| {
            let script = hex::encode([[0x00, 0x14].as_slice(), &[script; 20]].concat());
            Event::new_signed(
                &miner,
                kinds::PAYOUT_BINDING,
                vec![
                    vec!["d".into(), "any".into()],
                    vec!["script".into(), script],
                ],
                String::new(),
                at,
            )
        };
        e.apply_binding(&bind(1, at - 2)).unwrap();
        e.apply_binding(&bind(1, at - 1)).unwrap();
        let err = e.apply_binding(&bind(2, at)).unwrap_err();
        assert!(err.contains("tip"), "{err}");
        let b = &e.state.bindings[&miner.pubkey()];
        assert!(b.pending.is_none());

        // Mode A to mode B waits its delay too, mode A in effect meanwhile: a thief
        // with the key must not turn a mode A balance into bearer tokens at once.
        use hubledger::nostr::PayoutMode;
        let moded = |key: &SigningKey, mode: &str, at: u64| {
            Event::new_signed(
                key,
                kinds::PAYOUT_BINDING,
                vec![
                    vec!["d".into(), "any".into()],
                    vec!["script".into(), format!("0014{}", "01".repeat(20))],
                    vec!["mode".into(), mode.into()],
                ],
                String::new(),
                at,
            )
        };
        let err = e.apply_binding(&moded(&miner, "B", at)).unwrap_err();
        assert!(err.contains("tip"), "{err}");
        e.record_tip_read(Ok((100, [1; 32]))).unwrap();
        e.apply_binding(&moded(&miner, "B", at)).unwrap();
        let npub = miner.pubkey();
        assert_eq!(e.payout_mode(&npub), PayoutMode::A, "waits");
        let p = e.state.bindings[&npub].pending.clone().unwrap();
        assert_eq!(
            p.effective_block,
            100 + e.cfg.identity.payout_change_delay_blocks
        );
        // Back to mode A: at once.
        e.apply_binding(&moded(&miner, "A", at + 1)).unwrap();
        assert_eq!(e.payout_mode(&npub), PayoutMode::A);
        assert!(e.state.bindings[&npub].pending.is_none());
        // A first binding as mode B takes effect at once, and so does mode B to A.
        let other = SigningKey::from_seed("binding miner b");
        e.apply_binding(&moded(&other, "B", at)).unwrap();
        assert_eq!(e.payout_mode(&other.pubkey()), PayoutMode::B);
        e.apply_binding(&moded(&other, "A", at + 1)).unwrap();
        assert_eq!(e.payout_mode(&other.pubkey()), PayoutMode::A);

        // Mode B to mode A with a new script: mode A at once, the script pending. Back to
        // mode B, on either script, waits for that binding: the active mode B one does
        // not come back into effect.
        let third = SigningKey::from_seed("binding miner c");
        let scripted = |mode: &str, script: u8, at: u64| {
            Event::new_signed(
                &third,
                kinds::PAYOUT_BINDING,
                vec![
                    vec!["d".into(), "any".into()],
                    vec![
                        "script".into(),
                        format!("0014{}", hex::encode([script; 20])),
                    ],
                    vec!["mode".into(), mode.into()],
                ],
                String::new(),
                at,
            )
        };
        let npub = third.pubkey();
        e.apply_binding(&scripted("B", 1, at)).unwrap();
        e.apply_binding(&scripted("A", 2, at + 1)).unwrap();
        assert_eq!(e.payout_mode(&npub), PayoutMode::A);
        for (script, t) in [(1, at + 2), (2, at + 3)] {
            let err = e.apply_binding(&scripted("B", script, t)).unwrap_err();
            assert!(err.contains("mode A is pending"), "{err}");
            assert_eq!(e.payout_mode(&npub), PayoutMode::A);
        }
    }

    /// Two jobs are one header space when only what a miner rolls, or what
    /// the header does not carry, tells them apart.
    #[test]
    fn a_header_space_is_what_the_miner_cannot_roll() {
        let job = Job {
            job_id: 1,
            path: Path::Upstream,
            account: None,
            template_id: 1,
            template: Template {
                height: 10,
                prev_hash: [1; 32],
                version: 0x2000_0000,
                bits: 0x207f_ffff,
                curtime: 1_000,
                mintime: 900,
                coinbase_value: 50,
                txids: vec![],
                wtxids: vec![],
                txs: vec![],
                witness_commitment: None,
            },
            snapshot_seq: 1,
            coinb1: vec![1, 2],
            coinb2: vec![3],
            branch: vec![[4; 32]],
            fed_bits: 0x207f_ffff,
            federated: false,
            clean: true,
            node: None,
            sv2: None,
            sv1: None,
        };
        let space = header_space(&job);
        let same = |f: &dyn Fn(&mut Job)| {
            let mut j = job.clone();
            f(&mut j);
            header_space(&j) == space
        };
        assert!(same(&|j| j.job_id = 2));
        assert!(same(&|j| j.template.curtime = 2_000));
        assert!(same(&|j| j.template.version |= 0x0000_e000));
        assert!(same(&|j| j.snapshot_seq = 9));
        assert!(!same(&|j| j.template.prev_hash = [2; 32]));
        assert!(!same(&|j| j.template.bits = 0x1d00_ffff));
        assert!(!same(&|j| j.template.version = 0x2000_0004));
        assert!(!same(&|j| j.coinb1 = vec![1, 2, 3]));
        // The same bytes split another way are another coinbase around the
        // extranonces.
        assert!(!same(&|j| {
            j.coinb1 = vec![1];
            j.coinb2 = vec![2, 3];
        }));
        assert!(!same(&|j| j.branch = vec![[4; 32], [5; 32]]));
        assert_eq!(Engine::notify_for(&job).space, space);
    }

    /// A segwit transaction paying `outs`, as a wallet signs one.
    fn tx(outs: &[(&[u8], u64)]) -> Vec<u8> {
        let mut t = vec![2, 0, 0, 0, 0, 1, 1];
        t.extend([0x11; 36]);
        t.extend([0, 0xff, 0xff, 0xff, 0xff]);
        t.push(outs.len() as u8);
        for (script, sats) in outs {
            t.extend(sats.to_le_bytes());
            t.push(script.len() as u8);
            t.extend(*script);
        }
        t.extend([1, 2, 0xaa, 0xbb]);
        t.extend([0; 4]);
        t
    }

    /// `bitcoind` puts the change anywhere and orders the rest its own way: each payout's
    /// index is where its script is. Those on one script share an output, and each names it.
    #[test]
    fn a_payout_is_recorded_at_its_output() {
        let (a, b, change): (&[u8], &[u8], &[u8]) = (&[0x51, 1], &[0x51, 2], &[0x51, 3]);
        let raw = tx(&[(b, 2), (change, 9), (a, 1)]);
        use crate::chain::{match_vouts, real_vout};
        assert_eq!(match_vouts(&raw, &[(a, 1), (b, 2)]), Some(vec![2, 0]));
        assert_eq!(match_vouts(&raw, &[(a, 1), (&[0x51, 4], 1)]), None);
        assert_eq!(match_vouts(b"not a transaction", &[(a, 1)]), None);
        // Three miners share the output of 9, and one has the 2 to itself.
        let shared = [(change, 4), (b, 2), (change, 3), (change, 2)];
        let stored = match_vouts(&raw, &shared).unwrap();
        let real: Vec<u32> = stored.iter().map(|v| real_vout(*v)).collect();
        assert_eq!(real, [1, 0, 1, 1]);
        assert_eq!(stored.iter().collect::<HashSet<_>>().len(), 4);
    }

    // ---- backup pools (TDR 06b §4.4, §4.5) ----

    fn add_backups(e: &mut Engine, n: usize) {
        let u = e.cfg.upstream.as_mut().unwrap();
        for i in 1..=n {
            u.backup.push(crate::config::PoolCfg {
                name: format!("b{i}"),
                pool: format!("b{i}.example:3333"),
                jds: format!("b{i}.example:3334"),
                authority_pubkey: u.authority_pubkey.clone(),
                user_identity: "hub1".into(),
                protocol: "sv2".into(),
                agent: "auto".into(),
                password: "x".into(),
                scheme: "fpps".into(),
                pool_fee_bps: 0,
            });
        }
    }

    fn channel() -> ChannelInfo {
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

    fn pools_engine(backups: usize) -> (Engine, Clock) {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let mut e = split_auto::test_engine(clock.clone(), Default::default());
        add_backups(&mut e, backups);
        (e, clock)
    }

    /// A chain whose tip the test moves.
    struct MovingTip(std::sync::Mutex<u32>);

    impl MovingTip {
        fn mine(&self) {
            *self.0.lock().unwrap() += 1;
        }
    }

    impl ChainBackend for MovingTip {
        fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn template(&self) -> anyhow::Result<Template> {
            anyhow::bail!("no templates here")
        }
        fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
            let h = *self.0.lock().unwrap();
            Ok((h, [h as u8; 32]))
        }
        fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
            Ok(Some("no".into()))
        }
        fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
            anyhow::bail!("no wallet")
        }
        fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
            Ok(None)
        }
    }

    /// A minimal template on `chain`'s current tip for make-before-break unit tests.
    fn template_on(chain: &MovingTip) -> Template {
        let (height, prev_hash) = chain.tip().unwrap();
        Template {
            height: height + 1,
            prev_hash,
            version: 0x2000_0000,
            bits: 0x207f_ffff,
            curtime: 1_761_900_000,
            mintime: 1_761_890_000,
            coinbase_value: 312_500_000,
            txids: vec![],
            wtxids: vec![],
            txs: vec![],
            witness_commitment: Some(crate::chain::witness_commitment_script(&[])),
        }
    }

    /// An engine with one backup, on it since the primary failed, on a chain
    /// whose tip the test moves.
    fn on_backup() -> (Engine, Clock, Arc<MovingTip>) {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(MovingTip(std::sync::Mutex::new(1)));
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        add_backups(&mut e, 1);
        e.upstream_link_down("connection refused");
        clock.advance_ms(60_000);
        assert_eq!(e.upstream_next_pool(), 1);
        e.upstream_link_up(channel()).unwrap();
        e.upstream_took_job();
        (e, clock, chain)
    }

    /// Probes pass until the wait is over: the hub fails back at the next
    /// tip via make-before-break with zero outage.
    fn fail_back(e: &mut Engine, clock: &Clock, chain: &MovingTip) {
        clock.advance_ms(60_000);
        assert!(e.upstream_probe_due().is_some());
        e.upstream_probe_result(true);
        clock.advance_ms(e.upstream_failback_wait_ms() as i64);
        assert!(e.upstream_failback_due().is_none(), "waits for a tip");
        chain.mine();
        assert_eq!(e.upstream_switch_due(), None, "no break-before-make");
        assert!(e.upstream_failback_due().is_some());
        let info = channel();
        let d = e
            .upstream_standby_prepare(
                sv2_upstream::StandbyKind::Failback,
                &info,
                template_on(chain),
            )
            .unwrap();
        e.upstream_failback_cutover(info, d, 1, 1, [0xff; 32], 0)
            .unwrap();
        assert_eq!(e.upstream_active_pool().0, 0);
        assert!(e.sv2.outage.is_none());
    }

    /// TDR 06b §4.9: the routing balance leaves out outage work only up to
    /// 6 h of each UTC day, as rule 10 does; a new day has its own 6 h.
    #[test]
    fn outage_work_counts_again_past_six_hours_a_day() {
        let (mut e, clock) = pools_engine(0);
        let h = 3_600_000;
        assert!(!e.outage_left_out(e.now()));
        e.upstream_outage_begin("test");
        assert!(e.outage_left_out(e.now()));
        clock.advance_ms(6 * h - 1_000);
        assert!(e.outage_left_out(e.now()));
        clock.advance_ms(2_000);
        assert!(!e.outage_left_out(e.now()), "past the day's 6 h");
        clock.advance_ms(17 * h);
        assert!(e.outage_left_out(e.now()), "a new day");
        e.upstream_outage_end();
        assert!(!e.outage_left_out(e.now()));
    }

    /// TDR 06b §4.8: `/upstream/pools` lists the pools with their labels,
    /// the active one and the periods; `/hub` names the active pool; the
    /// statements count pool shares per pool and list the day's periods.
    #[test]
    fn upstream_pools_serves_labels_and_periods() {
        let (mut e, clock) = pools_engine(1);
        let now = e.now();
        let id = e.store.open_pool_period("pool.example", now).unwrap();
        e.store
            .put_pool_share(&PoolShareRow {
                share_hash: Key32([9; 32]),
                job_id: 1,
                pool_job_id: 1,
                channel_id: 1,
                target: 0x1e00_ffff,
                seq: Some(1),
                verdict: PoolVerdict::Accepted,
                code: None,
                ack_seq: Some(1),
                block: false,
                created_ms: now,
                updated_ms: now,
                pool: Some("pool.example".into()),
            })
            .unwrap();
        clock.advance_ms(1_000);
        let now = e.now();
        e.store
            .close_pool_period(Some(id), now, "outage: test")
            .unwrap();
        let b = e.upstream_pools_body(0, now + 1).unwrap();
        assert_eq!(b["active"], "pool.example");
        let pools = b["pools"].as_array().unwrap();
        assert_eq!(pools.len(), 2);
        assert_eq!(
            (&pools[1]["name"], &pools[1]["label"], &pools[1]["verified"]),
            (&json!("b1"), &json!("custom"), &Value::Null)
        );
        assert_eq!(pools[0]["pool"], "pool.example:33333");
        assert_eq!(b["periods"].as_array().unwrap().len(), 1);
        assert_eq!(b["periods"][0]["end_reason"], "outage: test");
        let h = e.upstream_body();
        assert_eq!(h["active_pool"], "pool.example");
        assert_eq!(h["pools"][1]["label"], "custom");
        let st = e.upstream_statements_body(0, now + 1).unwrap();
        let day = &st["days"][0];
        assert_eq!(day["pools"]["pool.example"]["accepted"], 1);
        assert_eq!(day["periods"][0]["pool"], "pool.example");
    }

    /// A hub that cycles through dead pools raises the backup alert once per
    /// outage, and a failback's gap raises no outage alert.
    #[test]
    fn backup_and_failback_alerts_are_not_repeated() {
        let (mut e, clock) = pools_engine(2);
        e.upstream_link_down("refused");
        for _ in 0..6 {
            clock.advance_ms(60_000);
            e.upstream_next_pool();
            e.upstream_link_down("refused");
        }
        assert_eq!(e.metrics.upstream_failovers, 6);
        let backup_alerts =
            |e: &Engine| e.alerts.iter().filter(|a| a.contains("on backup")).count();
        assert_eq!(backup_alerts(&e), 1);
        // A pool takes a job: the next outage may alert again.
        clock.advance_ms(60_000);
        e.upstream_next_pool();
        e.upstream_took_job();
        e.upstream_link_down("refused");
        clock.advance_ms(60_000);
        e.upstream_next_pool();
        assert_eq!(backup_alerts(&e), 2);
        let (mut e, clock, chain) = on_backup();
        let outages = |e: &Engine| {
            e.alerts
                .iter()
                .filter(|a| a.starts_with("upstream outage"))
                .count()
        };
        let before = outages(&e);
        fail_back(&mut e, &clock, &chain);
        assert_eq!(outages(&e), before, "{:?}", e.alerts);
    }

    /// The doubling counts a failback that failed once: a later failover off
    /// a primary the hub reached by wrapping around does not double it again.
    #[test]
    fn a_wrap_around_to_the_primary_is_not_a_failback() {
        let (mut e, clock, chain) = on_backup();
        fail_back(&mut e, &clock, &chain);
        e.upstream_link_down("refused");
        clock.advance_ms(60_000);
        assert_eq!(e.upstream_next_pool(), 1);
        assert_eq!(e.upstream_failback_wait_ms(), 600_000);
        // The backup fails too: around to the primary, which fails again.
        e.upstream_link_down("refused");
        clock.advance_ms(60_000);
        assert_eq!(e.upstream_next_pool(), 0);
        e.upstream_link_down("refused");
        clock.advance_ms(60_000);
        assert_eq!(e.upstream_next_pool(), 1);
        assert_eq!(e.upstream_failback_wait_ms(), 600_000);
    }

    /// A pool's name is a metrics label: quoted, it cannot break `/metrics`.
    #[test]
    fn a_pool_name_cannot_break_the_metrics() {
        let (mut e, _) = pools_engine(0);
        e.cfg.upstream.as_mut().unwrap().name = Some("we\"ird".into());
        assert!(e
            .metrics_text()
            .contains("hb_upstream_active_pool{pool=\"we_ird\",index=\"0\"} 1"));
    }

    /// A hub restarted while on a backup starts on the primary, and the period
    /// it was in is closed as "hub stopped".
    #[test]
    fn a_restart_on_a_backup_starts_on_the_primary() {
        let p = std::env::temp_dir().join(format!(
            "hb-engine-pools-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        let path = p.to_string_lossy().into_owned();
        let (e, clock) = pools_engine(1);
        let mut cfg = e.cfg.clone();
        cfg.storage.db_path = Some(path.clone());
        let chain: Arc<dyn ChainBackend> = Arc::new(MovingTip(std::sync::Mutex::new(1)));
        {
            let mut e = Engine::with_clock(
                cfg.clone(),
                SigningKey::from_seed("restart-on-backup"),
                chain.clone(),
                None,
                None,
                clock.clone(),
            )
            .unwrap();
            e.upstream_link_down("refused");
            clock.advance_ms(60_000);
            assert_eq!(e.upstream_next_pool(), 1);
            e.upstream_link_up(channel()).unwrap();
            e.upstream_took_job();
            assert!(e.store.pool_periods(0, u64::MAX).unwrap()[0]
                .end_ms
                .is_none());
        }
        clock.advance_ms(1_000);
        let e = Engine::with_clock(
            cfg,
            SigningKey::from_seed("restart-on-backup"),
            chain,
            None,
            None,
            clock.clone(),
        )
        .unwrap();
        assert_eq!(e.upstream_active_pool().0, 0);
        let periods = e.store.pool_periods(0, u64::MAX).unwrap();
        assert_eq!(
            (periods[0].pool.as_str(), periods[0].end_reason.as_deref()),
            ("b1", Some("hub stopped"))
        );
        drop(e);
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{x}"));
        }
    }

    /// No probe on the primary, nor with `failback_secs = 0`.
    #[test]
    fn no_probe_on_the_primary_or_with_failback_off() {
        let (mut e, clock) = pools_engine(1);
        clock.advance_ms(120_000);
        assert!(e.upstream_probe_due().is_none());
        let (mut e, clock, _) = on_backup();
        e.cfg.upstream.as_mut().unwrap().failback_secs = 0;
        clock.advance_ms(120_000);
        assert!(e.upstream_probe_due().is_none());
    }

    /// TDR 06b §4.5: on a backup, the primary is probed every minute; once
    /// probes have passed for `failback_secs` the hub fails back at the next
    /// tip via make-before-break with zero outage row.
    #[test]
    fn passing_probes_fail_back_at_the_next_tip() {
        let (mut e, clock, chain) = on_backup();
        let outages_before = e.store.outages(0, u64::MAX).unwrap().len();
        assert!(
            e.upstream_probe_due().is_none(),
            "the first probe is a minute out"
        );
        clock.advance_ms(60_000);
        let p = e.upstream_probe_due().unwrap();
        assert_eq!(p.name, e.upstream_pools()[0].name);
        assert!(e.upstream_probe_due().is_none(), "one a minute");
        e.upstream_probe_result(true);
        clock.advance_ms(299_000);
        assert!(e.upstream_failback_due().is_none());
        clock.advance_ms(2_000);
        assert!(e.upstream_failback_due().is_none(), "the same tip");
        chain.mine();
        assert_eq!(e.upstream_switch_due(), None);
        assert!(e.upstream_failback_due().is_some());
        assert!(
            e.upstream_probe_due().is_none(),
            "no probes while standby is in flight"
        );
        let info = channel();
        let d = e
            .upstream_standby_prepare(
                sv2_upstream::StandbyKind::Failback,
                &info,
                template_on(&chain),
            )
            .unwrap();
        let (_, notify, _, _) = e
            .upstream_failback_cutover(info, d, 1, 1, [0xff; 32], 0)
            .unwrap();
        assert!(notify.clean);
        assert_eq!(e.upstream_active_pool().0, 0);
        assert!(e.sv2.outage.is_none());
        assert_eq!(
            e.store.outages(0, u64::MAX).unwrap().len(),
            outages_before,
            "zero outage gap on failback"
        );
        let periods = e.store.pool_periods(0, u64::MAX).unwrap();
        assert_eq!(periods.len(), 2);
        assert_eq!(
            periods[0].end_reason.as_deref(),
            Some(format!("failing back to {}", e.upstream_pools()[0].name).as_str())
        );
        assert_eq!(periods[0].end_ms, Some(periods[1].start_ms));
        assert_eq!(
            (e.metrics.upstream_failbacks, e.metrics.upstream_failovers),
            (1, 1)
        );
    }

    /// A failed probe starts the wait over.
    #[test]
    fn a_failed_probe_restarts_the_wait() {
        let (mut e, clock, chain) = on_backup();
        clock.advance_ms(60_000);
        e.upstream_probe_due().unwrap();
        e.upstream_probe_result(true);
        clock.advance_ms(200_000);
        e.upstream_probe_result(false);
        e.upstream_probe_result(true);
        clock.advance_ms(200_000);
        chain.mine();
        assert!(e.upstream_failback_due().is_none());
        clock.advance_ms(101_000);
        assert!(
            e.upstream_failback_due().is_none(),
            "the tip the wait ended on"
        );
        chain.mine();
        assert!(e.upstream_failback_due().is_some());
    }

    /// A standby failback attempt that fails before JobActive keeps the backup
    /// session uninterrupted and applies exponential flap backoff to `Probe`.
    #[test]
    fn failed_standby_failback_keeps_backup_and_backs_off() {
        let (mut e, clock, chain) = on_backup();
        assert_eq!(e.upstream_failback_wait_ms(), 300_000);
        let outages_before = e.store.outages(0, u64::MAX).unwrap().len();
        let mut want = 300_000u64;
        for _ in 0..8 {
            clock.advance_ms(60_000);
            assert!(e.upstream_probe_due().is_some());
            e.upstream_probe_result(true);
            clock.advance_ms(e.upstream_failback_wait_ms() as i64);
            assert!(e.upstream_failback_due().is_none());
            chain.mine();
            assert!(e.upstream_failback_due().is_some());

            e.upstream_failback_failed("standby job failed: invalid-job");
            assert_eq!(e.upstream_active_pool().0, 1, "stays on backup");
            assert!(e.sv2.channel.is_some(), "backup session uninterrupted");
            assert!(e.sv2.outage.is_none(), "no outage opened");
            assert_eq!(e.store.outages(0, u64::MAX).unwrap().len(), outages_before);
            want = (want * 2).min(21_600_000);
            assert_eq!(e.upstream_failback_wait_ms(), want);
        }
        assert_eq!(want, 21_600_000);

        // An older in-flight probe cannot stamp `ok_since` after a failed failback.
        clock.advance_ms(60_000);
        assert!(e.upstream_probe_due().is_some());
        e.upstream_failback_failed("stale failback");
        e.upstream_probe_result(true);
        assert!(e.sv2.probe.ok_since.is_none());
    }

    /// Chain backend whose tip advances on demand, with realistic template bits
    /// and block capture for testing share staleness and block attribution.
    pub(super) struct AcceptingTip {
        height: std::sync::Mutex<u32>,
        pub(super) blocks: std::sync::Mutex<Vec<Vec<u8>>>,
    }

    impl AcceptingTip {
        pub(super) fn new(height: u32) -> Self {
            Self {
                height: std::sync::Mutex::new(height),
                blocks: std::sync::Mutex::new(Vec::new()),
            }
        }
        fn mine(&self) {
            *self.height.lock().unwrap() += 1;
        }
        pub(super) fn template(&self) -> Template {
            let (height, prev_hash) = self.tip().unwrap();
            Template {
                height: height + 1,
                prev_hash,
                version: 0x2000_0000,
                bits: 0x1f7f_ffff,
                curtime: 1_761_900_000,
                mintime: 1_761_890_000,
                coinbase_value: 312_500_000,
                txids: vec![],
                wtxids: vec![],
                txs: vec![],
                witness_commitment: Some(crate::chain::witness_commitment_script(&[])),
            }
        }
    }

    impl ChainBackend for AcceptingTip {
        fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn template(&self) -> anyhow::Result<Template> {
            Ok(AcceptingTip::template(self))
        }
        fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
            let h = *self.height.lock().unwrap();
            Ok((h, [h as u8; 32]))
        }
        fn submit_block(&self, raw: &[u8]) -> anyhow::Result<Option<String>> {
            self.blocks.lock().unwrap().push(raw.to_vec());
            Ok(None)
        }
        fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
            anyhow::bail!("no wallet")
        }
        fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
            Ok(None)
        }
    }

    pub(super) fn grind_job_share(job: &Job, want_block: bool) -> SubmitParams {
        grind_share(job, 0x5a, from_compact(0x207f_ffff), want_block)
    }

    /// A share on `job` that meets `target`, whose second extranonce is all `fill`.
    pub(super) fn grind_share(job: &Job, fill: u8, target: U256, want_block: bool) -> SubmitParams {
        let en1 = [0u8; btc::EXTRANONCE1_SIZE];
        let en2 = vec![fill; btc::EXTRANONCE2_SIZE];
        let btc_target = from_compact(job.template.bits);
        let cb = btc::assemble_coinbase(&job.coinb1, &en1, &en2, &job.coinb2);
        let root = btc::merkle_root_from_branch(&btc::txid(&cb), &job.branch);
        for nonce in 0u32.. {
            let h = Header {
                version: job.template.version,
                prev_hash: job.template.prev_hash,
                merkle_root: root,
                time: job.template.curtime,
                bits: job.template.bits,
                nonce,
            }
            .hash();
            let is_block = meets(&h, btc_target);
            if meets(&h, target) && is_block == want_block {
                return SubmitParams {
                    extranonce1: en1.to_vec(),
                    extranonce2: en2,
                    job_id: job.job_id,
                    ntime: job.template.curtime,
                    nonce,
                    version: job.template.version,
                    target,
                };
            }
        }
        unreachable!()
    }

    /// H1 regression: after make-before-break cutover onto the primary (even on
    /// the same prev_hash), a leftover backup custom job rejects regular shares
    /// as `Stale` (with 0 receipts), while a valid Bitcoin block on it is still
    /// submitted to bitcoind and attributed to `"b1"` in `pool_shares`.
    #[test]
    fn backup_job_after_make_before_break_is_stale_for_shares_and_attributes_blocks() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(AcceptingTip::new(1));
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        add_backups(&mut e, 1);
        e.upstream_link_down("connection refused");
        clock.advance_ms(60_000);
        assert_eq!(e.upstream_next_pool(), 1);
        e.upstream_link_up(channel()).unwrap();
        e.upstream_took_job();

        // Pass probes and wait, then advance to tip 2.
        clock.advance_ms(60_000);
        assert!(e.upstream_probe_due().is_some());
        e.upstream_probe_result(true);
        clock.advance_ms(e.upstream_failback_wait_ms() as i64);
        assert!(e.upstream_failback_due().is_none());
        chain.mine();
        e.read_tip().unwrap();
        assert!(e.upstream_failback_due().is_some());

        // Prepare standby failback on tip 2, and meanwhile let backup issue a
        // job on the same tip 2 (prev_hash == [2; 32]).
        let info = channel();
        let standby = e
            .upstream_standby_prepare(sv2_upstream::StandbyKind::Failback, &info, chain.template())
            .unwrap();
        let (tpl_id, _) = e.upstream_job_due().unwrap().unwrap();
        e.upstream_declared(tpl_id, Ok(11));
        assert!(e.upstream_job_active(11, 101, [0xff; 32]).is_some());
        let backup_job = e.current_job_on(Path::Upstream).unwrap().clone();
        assert_eq!(backup_job.sv2.as_ref().unwrap().pool, "b1");

        // Complete cutover onto primary on the same tip 2.
        e.upstream_failback_cutover(info, standby, 22, 202, [0xff; 32], 0)
            .unwrap();
        assert_eq!(e.upstream_active_pool().0, 0);
        assert_eq!(e.upstream_tip, Some(backup_job.template.prev_hash));

        let miner = SigningKey::from_seed("mbb-h1-miner").pubkey();
        let stale_params = grind_job_share(&backup_job, false);
        let err = e.submit(miner, "w1", &stale_params).unwrap_err();
        assert!(matches!(err, SubmitError::Stale), "got {err:?}");
        assert!(e.store.pool_shares(0, u64::MAX, 16).unwrap().is_empty());

        let block_params = grind_job_share(&backup_job, true);
        let accepted = e.submit(miner, "w1", &block_params).unwrap();
        assert!(accepted.meets_bitcoin);
        assert_eq!(chain.blocks.lock().unwrap().len(), 1);
        assert!(
            !e.sv2
                .outbox
                .iter()
                .any(|m| matches!(m, Outgoing::Solution { .. })),
            "do not PushSolution a backup block onto primary JDS"
        );
        let rows = e.store.pool_shares(0, u64::MAX, 16).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].pool.as_deref(), Some("b1"));
        assert!(rows[0].block);
    }

    /// M1 + L1 regressions: failback cutover rejects a tip that moved in
    /// `cached_tip()` and backs off without rolling `upstream_tip` backwards;
    /// `storage_error` suppresses upstream probes and failback starts.
    #[test]
    fn failback_cutover_rejects_stale_cached_tip_and_storage_error_gates_probe_failback() {
        let (mut e, clock, chain) = on_backup();
        clock.advance_ms(60_000);
        e.storage_error = Some("disk full".into());
        assert!(e.upstream_probe_due().is_none());
        e.storage_error = None;

        assert!(e.upstream_probe_due().is_some());
        e.upstream_probe_result(true);
        clock.advance_ms(e.upstream_failback_wait_ms() as i64);
        assert!(e.upstream_failback_due().is_none());
        chain.mine();
        e.read_tip().unwrap();

        e.storage_error = Some("disk full".into());
        assert!(e.upstream_failback_due().is_none());
        e.storage_error = None;
        assert!(e.upstream_failback_due().is_some());

        let info = channel();
        let d = e
            .upstream_standby_prepare(
                sv2_upstream::StandbyKind::Failback,
                &info,
                template_on(&chain),
            )
            .unwrap();
        let tip_before = e.upstream_tip;

        // Advance cached tip past the standby template while failback is in flight.
        chain.mine();
        e.read_tip().unwrap();
        let err = e
            .upstream_failback_cutover(info, d, 1, 1, [0xff; 32], 0)
            .unwrap_err();
        assert!(err.to_string().contains("tip moved"), "{err:#}");
        assert_eq!(e.upstream_active_pool().0, 1);
        assert_eq!(e.upstream_tip, tip_before);
        assert_eq!(e.upstream_failback_wait_ms(), 600_000);
        assert!(e.sv2.probe.ok_since.is_none());
    }

    /// A primary that takes connections but not jobs: each failback that
    /// ends in a failover within an hour doubles the wait, up to 6 h; a day
    /// of jobs on the primary sets it back.
    #[test]
    fn a_primary_that_fails_after_failback_doubles_the_wait() {
        let (mut e, clock, chain) = on_backup();
        assert_eq!(e.upstream_failback_wait_ms(), 300_000);
        let mut want = 300_000u64;
        for _ in 0..8 {
            fail_back(&mut e, &clock, &chain);
            e.upstream_link_down("refused");
            clock.advance_ms(60_000);
            assert_eq!(e.upstream_next_pool(), 1);
            e.upstream_link_up(channel()).unwrap();
            e.upstream_took_job();
            want = (want * 2).min(21_600_000);
            assert_eq!(e.upstream_failback_wait_ms(), want);
        }
        assert_eq!(want, 21_600_000);
        fail_back(&mut e, &clock, &chain);
        e.upstream_took_job();
        clock.advance_ms(86_400_000);
        e.upstream_took_job();
        assert_eq!(e.upstream_failback_wait_ms(), 300_000);
    }

    /// One pool: today's behaviour, nothing moves.
    #[test]
    fn one_pool_never_moves() {
        let (mut e, clock) = pools_engine(0);
        e.upstream_link_down("connection refused");
        clock.advance_ms(61_000);
        assert_eq!(e.upstream_switch_due(), None);
        assert_eq!(e.upstream_next_pool(), 0);
        assert_eq!(e.metrics.upstream_failovers, 0);
    }

    /// The active pool's trouble `failover_secs` old moves the hub to the
    /// next pool, wrapping to the primary after the last backup; one outage
    /// covers it all.
    #[test]
    fn trouble_past_failover_secs_moves_to_the_next_pool_and_wraps() {
        let (mut e, clock) = pools_engine(2);
        assert_eq!(e.upstream_next_pool(), 0);
        e.upstream_link_down("connection refused");
        clock.advance_ms(59_000);
        assert_eq!(e.upstream_next_pool(), 0);
        e.upstream_link_down("connection refused");
        clock.advance_ms(2_000);
        assert_eq!(e.upstream_next_pool(), 1);
        assert_eq!(e.upstream_active_pool().1.name, "b1");
        e.upstream_link_down("connection refused");
        clock.advance_ms(59_000);
        assert_eq!(
            e.upstream_next_pool(),
            1,
            "the new pool has its own failover_secs"
        );
        clock.advance_ms(1_000);
        assert_eq!(e.upstream_next_pool(), 2);
        e.upstream_link_down("connection refused");
        clock.advance_ms(60_000);
        assert_eq!(e.upstream_next_pool(), 0);
        assert_eq!(e.metrics.upstream_failovers, 3);
        assert_eq!(e.store.outages(0, u64::MAX).unwrap().len(), 1);
    }

    /// A pool that takes the session but refuses its job sets: the session
    /// is asked to end, and the hub moves on.
    #[test]
    fn a_failing_job_set_in_a_session_asks_to_switch() {
        let (mut e, clock) = pools_engine(1);
        e.upstream_link_up(channel()).unwrap();
        e.upstream_set_failed([1; 32], JobStage::Declare, "invalid-job");
        assert!(e.sv2.outage.is_some());
        clock.advance_ms(59_000);
        assert_eq!(e.upstream_switch_due(), None);
        clock.advance_ms(1_000);
        assert_eq!(
            e.upstream_switch_due().as_deref(),
            Some("failing over to b1")
        );
        e.upstream_link_down("failing over to b1");
        assert_eq!(e.upstream_next_pool(), 1);
        assert_eq!(e.metrics.upstream_failovers, 1);
    }

    /// Amendment 51: pre-warmed make-before-break forward failover respects
    /// `failover_secs`, cancels cleanly if the active pool recovers before
    /// cutover, cuts over atomically at `failover_due` (closing the outage,
    /// opening the backup period, incrementing `upstream_failovers`, and
    /// applying primary flap backoff), and advances `active` with a fresh
    /// `trouble_ms` on standby failure so cascading continues to `b2`.
    #[test]
    fn forward_failover_standby_prewarms_cancels_cuts_over_and_cascades() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(MovingTip(std::sync::Mutex::new(1)));
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        add_backups(&mut e, 2);
        e.upstream_link_up(channel()).unwrap();
        e.upstream_took_job();
        assert_eq!(e.upstream_active_pool().0, 0);

        // 1. Trouble opens on primary: no pre-warm before pre-warm window (45 s of 60 s).
        e.upstream_set_failed([1; 32], JobStage::Declare, "invalid-job");
        assert!(e.sv2.outage.is_some());
        clock.advance_ms(44_000);
        assert!(e.upstream_standby_due().is_none());
        clock.advance_ms(1_000);
        let plan = e.upstream_standby_due().expect("pre-warm due at 45 s");
        assert_eq!(
            plan.kind,
            sv2_upstream::StandbyKind::Failover { from: 0, target: 1 }
        );
        assert!(e.sv2.standby_in_flight);
        assert_eq!(
            e.upstream_failover_status(0, 1),
            sv2_upstream::FailoverStatus::Waiting
        );
        // Cutover is refused before `failover_secs` elapses.
        let info = channel();
        let d = e
            .upstream_standby_prepare(plan.kind, &info, template_on(&chain))
            .unwrap();
        assert!(e
            .upstream_standby_cutover(plan.kind, info.clone(), d, 1, 1, [0xff; 32], 0)
            .is_err());
        // Active pool recovers before 60 s -> status is Cancelled, zero failovers.
        e.upstream_took_job();
        assert_eq!(
            e.upstream_failover_status(0, 1),
            sv2_upstream::FailoverStatus::Cancelled
        );
        e.upstream_standby_cancel();
        assert!(!e.sv2.standby_in_flight);
        assert_eq!(e.metrics.upstream_failovers, 0);
        assert!(e.sv2.outage.is_none());

        // 2. Trouble persists past `failover_secs` -> atomic make-before-break
        //    cutover onto `b1` (closes outage, opens `b1` period, increments failovers).
        e.upstream_set_failed([1; 32], JobStage::Declare, "invalid-job");
        clock.advance_ms(45_000);
        let plan = e.upstream_standby_due().expect("pre-warm due");
        let d = e
            .upstream_standby_prepare(plan.kind, &info, template_on(&chain))
            .unwrap();
        clock.advance_ms(15_000);
        assert_eq!(
            e.upstream_failover_status(0, 1),
            sv2_upstream::FailoverStatus::Due
        );
        let (_, notify, _, _) = e
            .upstream_standby_cutover(plan.kind, info, d, 2, 2, [0xff; 32], 0)
            .unwrap();
        assert!(notify.clean);
        assert_eq!(e.upstream_active_pool().0, 1);
        assert_eq!(e.metrics.upstream_failovers, 1);
        assert!(e.sv2.outage.is_none());
        let periods = e.store.pool_periods(0, u64::MAX).unwrap();
        assert_eq!(periods.last().unwrap().pool, "b1");
        assert!(periods.last().unwrap().end_ms.is_none());

        // 3. On `b1`, trouble persists and standby to `b2` FAILS -> advances
        //    `active` to 2 (`b2`) with fresh `trouble_ms` so cascading continues.
        e.upstream_set_failed([1; 32], JobStage::Declare, "invalid-job");
        clock.advance_ms(45_000);
        let plan2 = e.upstream_standby_due().expect("pre-warm to b2");
        assert_eq!(
            plan2.kind,
            sv2_upstream::StandbyKind::Failover { from: 1, target: 2 }
        );
        // Before `failover_secs`, `upstream_failover_failed` does not advance yet.
        assert!(e
            .upstream_failover_failed(1, 2, "standby connect refused")
            .is_none());
        assert_eq!(e.upstream_active_pool().0, 1);
        clock.advance_ms(15_000);
        let switch = e
            .upstream_failover_failed(1, 2, "standby connect refused")
            .expect("advances at failover_due");
        assert!(switch.contains("b2"), "{switch}");
        assert_eq!(e.upstream_active_pool().0, 2);
        assert_eq!(e.metrics.upstream_failovers, 2);
        assert_eq!(e.sv2.trouble_ms, Some(e.now()));
    }

    /// Amendment 51: `upstream_failover_remaining_ms` counts down to the exact
    /// failover deadline when backups are configured, and is `None` with one pool
    /// or no open trouble.
    #[test]
    fn failover_remaining_ms_tracks_exact_deadline() {
        let (mut one, clock1) = pools_engine(0);
        one.upstream_link_down("refused");
        clock1.advance_ms(10_000);
        assert_eq!(one.upstream_failover_remaining_ms(), None);

        let (mut e, clock) = pools_engine(1);
        assert_eq!(e.upstream_failover_remaining_ms(), None);
        e.upstream_link_down("refused");
        let rem0 = e.upstream_failover_remaining_ms().unwrap();
        assert!(
            (59_900..=60_000).contains(&rem0),
            "expected ~60_000 ms remaining, got {rem0}"
        );
        clock.advance_ms(47_250);
        let rem1 = e.upstream_failover_remaining_ms().unwrap();
        assert!(
            (12_650..=12_750).contains(&rem1),
            "expected ~12_750 ms remaining, got {rem1}"
        );
        clock.advance_ms(20_000);
        assert_eq!(e.upstream_failover_remaining_ms(), Some(0));
    }

    /// Finding 5: `apply_distribution` must abort before writing or broadcasting if a
    /// miner's live balance dropped while the wallet was signing off-lock.
    #[test]
    fn apply_distribution_aborts_when_balance_changed_while_signing() {
        let (mut e, _clock) = pools_engine(0);
        e.cfg.wallet.distribution_min_sats = 10_000;
        let miner = Key32([0x42; 32]);
        let mut script = vec![0x00, 0x14];
        script.extend_from_slice(&[0x11; 20]);
        assert!(btc::script_to_address(&script, &e.cfg.network.chain).is_ok());
        e.state.pay_scripts.insert(miner, ScriptHex(script.clone()));
        e.state.push_entries(vec![LedgerEntry {
            npub: miner,
            path: Path::Federation,
            kind: EntryKind::Credit,
            sats: 1_000_000,
            block_hash: Some(Key32([1; 32])),
            snapshot_seq: Some(1),
            txid: None,
            created_ms: e.now(),
            period_day: None,
        }]);

        // Not before the wallet was read.
        assert!(e.plan_distribution().is_none());
        e.guard_simulated();
        let plan = e.plan_distribution().expect("plan due");
        assert_eq!(plan.outs.len(), 1);

        // Simulate an interleaved Mode B eHash mint debiting the miner off-lock.
        e.state.push_entries(vec![LedgerEntry {
            npub: miner,
            path: Path::Federation,
            kind: EntryKind::EhashMint,
            sats: -600_000,
            block_hash: None,
            snapshot_seq: None,
            txid: None,
            created_ms: e.now(),
            period_day: None,
        }]);

        let meta = CandidateMeta {
            fee_sats: Some(1_000),
            feerate_sat_vb: Some(5.0),
            created_height: Some(100),
        };
        let recorded = e.apply_distribution(plan, Key32([0xaa; 32]), &[0u8; 10], meta);
        assert!(
            !recorded,
            "expected apply_distribution to abort when live balance dropped below planned payout"
        );
        assert!(e.state.distributions.is_empty());
        assert_eq!(e.state.balance(&miner), 400_000);
    }

    /// The wallet raises the same alert every cycle for as long as its trouble lasts
    /// (`alert_once`). /health shows it for as long, and for a day after it was last
    /// raised: counted from the first time, a fault a day old and still there left
    /// /health clean.
    #[test]
    fn an_alert_raised_every_cycle_stays_in_health_until_a_day_after_the_last() {
        let (mut e, clock) = pools_engine(0);
        let ours = |a: &str| a.contains("cold sweep not sent");
        let shown = |e: &Engine| {
            e.health_body()["alerts"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|a| ours(a.as_str().unwrap()))
                .count()
        };
        for _ in 0..30 {
            e.alert_once("cold sweep not sent: no coins".into());
            clock.advance_ms(3_600_000);
        }
        assert_eq!(
            e.alerts.iter().filter(|a| ours(a)).count(),
            1,
            "one alert, however often it is raised"
        );
        assert_eq!(shown(&e), 1, "last raised an hour ago, first 30 hours ago");
        clock.advance_ms(23 * 3_600_000 + 1);
        assert_eq!(shown(&e), 0, "a day after it was last raised");
    }

    /// A failed store write stops the hub until it is restarted, and is alerted once:
    /// /health goes on saying why for as long as the hub is stopped.
    #[test]
    fn a_store_failure_is_still_in_health_days_later() {
        let (mut e, clock) = pools_engine(0);
        e.storage_failed("a test write", anyhow::anyhow!("disk full"));
        clock.advance_ms(3 * 86_400_000);
        let h = e.health_body();
        assert!(
            h["alerts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a.as_str().unwrap().contains("disk full")),
            "{h}"
        );
    }

    /// B7: A transient RPC failure on the first submitblock retries until bitcoind
    /// accepts the block instead of dropping it.
    #[test]
    fn b7_submit_block_retries_after_first_rpc_failure() {
        struct FlakySubmit(std::sync::atomic::AtomicUsize);
        impl ChainBackend for FlakySubmit {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                anyhow::bail!("unused")
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                Ok((10, [0xaa; 32]))
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 0 {
                    anyhow::bail!("transient connection reset")
                }
                Ok(None)
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("unused")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                Ok(None)
            }
        }
        let chain = FlakySubmit(std::sync::atomic::AtomicUsize::new(0));
        let res = submit_block_with_retry(&chain, &[0u8; 80], [0xaa; 32]);
        assert_eq!(res, None, "second attempt should succeed");
        assert_eq!(chain.0.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// Helper for R5/B11 tests exercising `insert_job`, `upstream_event`, and `pool_share_final`.
    pub(super) fn engine_with_upstream_job() -> (Engine, Job) {
        upstream_job_at(Clock::starting_at(20_400 * DAY_MS + 3_600_000))
    }

    pub(super) fn upstream_job_at(clock: Clock) -> (Engine, Job) {
        let chain = Arc::new(AcceptingTip::new(1));
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        add_backups(&mut e, 1);
        e.upstream_link_down("connection refused");
        clock.advance_ms(60_000);
        assert_eq!(e.upstream_next_pool(), 1);
        e.upstream_link_up(channel()).unwrap();
        e.upstream_took_job();
        clock.advance_ms(60_000);
        assert!(e.upstream_probe_due().is_some());
        e.upstream_probe_result(true);
        clock.advance_ms(e.upstream_failback_wait_ms() as i64);
        chain.mine();
        e.read_tip().unwrap();
        let info = channel();
        let _standby = e
            .upstream_standby_prepare(sv2_upstream::StandbyKind::Failback, &info, chain.template())
            .unwrap();
        let (tpl_id, _) = e.upstream_job_due().unwrap().unwrap();
        e.upstream_declared(tpl_id, Ok(11));
        assert!(e.upstream_job_active(11, 101, [0xff; 32]).is_some());
        let job = e.current_job_on(Path::Upstream).unwrap().clone();
        (e, job)
    }

    /// B9: the ledger is frozen while a job set is with the pool. The pool takes it, and it is not
    /// issued: its snapshot is one the hub may have signed before. Nor is a standby pool's.
    #[test]
    fn b9_a_job_set_taken_after_the_freeze_is_not_issued() {
        let (mut e, job) = engine_with_upstream_job();
        e.sv2.redeclare = true;
        let (tpl, _) = e.upstream_job_due().unwrap().unwrap();
        e.upstream_declared(tpl, Ok(12));
        assert!(e.jobs.contains_key(&job.job_id));
        e.freeze_payments("a test".into(), true);
        assert!(e.upstream_job_active(12, 102, [0xff; 32]).is_none());
        assert!(e.jobs.is_empty());
        assert!(e.upstream_job_due().is_err(), "nor is another declared");

        // Payments alone frozen, the ledger goes on.
        let (mut e, _) = engine_with_upstream_job();
        e.sv2.redeclare = true;
        let (tpl, _) = e.upstream_job_due().unwrap().unwrap();
        e.upstream_declared(tpl, Ok(12));
        e.freeze_payments("a test".into(), false);
        assert!(e.upstream_job_active(12, 102, [0xff; 32]).is_some());

        for frozen in [true, false] {
            let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
            let chain = Arc::new(MovingTip(std::sync::Mutex::new(1)));
            let mut e =
                split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
            add_backups(&mut e, 1);
            e.upstream_link_up(channel()).unwrap();
            e.upstream_took_job();
            e.upstream_set_failed([1; 32], JobStage::Declare, "invalid-job");
            clock.advance_ms(45_000);
            let plan = e.upstream_standby_due().unwrap();
            let info = channel();
            let d = e
                .upstream_standby_prepare(plan.kind, &info, template_on(&chain))
                .unwrap();
            clock.advance_ms(15_000);
            if frozen {
                e.freeze_payments("a test".into(), true);
            }
            let cut = e.upstream_standby_cutover(plan.kind, info, d, 2, 2, [0xff; 32], 0);
            assert_eq!(cut.is_err(), frozen);
            assert_eq!(e.jobs.is_empty(), frozen);
        }
    }

    /// R5 through `insert_job`: non-node lanes keep `<= 600 / template_refresh_secs` jobs
    /// (clamped to 2..=8), while node lanes keep JOBS_KEPT (8).
    #[test]
    fn r5_insert_job_bounds_kept_jobs_by_refresh_rate_and_preserves_node_lane() {
        let (mut e, base) = engine_with_upstream_job();
        let mut next_id = 1_000_000u64;
        for (refresh, want) in [
            (30u64, 8usize),
            (75, 8),
            (100, 6),
            (120, 5),
            (150, 4),
            (200, 3),
            (300, 2),
        ] {
            e.cfg.bitcoind.template_refresh_secs = refresh;
            for _ in 0..16 {
                let mut j = base.clone();
                j.job_id = next_id;
                next_id += 1;
                e.insert_job(j);
            }
            let kept = e
                .jobs
                .values()
                .filter(|j| j.path == base.path && j.account == base.account)
                .count();
            assert_eq!(kept, want, "template_refresh_secs = {refresh}");
        }
    }

    /// B11 through `upstream_event` and `pool_share_final`: saturating `shares_sum`
    /// and bounded rejection codes (<= 128 chars, <= 64 distinct keys + overflow bucket).
    #[test]
    fn b11_upstream_sums_saturate_and_rejections_are_bounded_through_engine() {
        let (mut e, _job) = engine_with_upstream_job();
        let session = e.sv2.session;
        for _ in 0..2 {
            e.upstream_event(
                session,
                Sv2Event::SharesAccepted {
                    shares: vec![],
                    last_seq: 0,
                    accepted_count: 0,
                    shares_sum: u64::MAX,
                },
                channel(),
            );
        }
        assert_eq!(e.metrics.upstream_shares_sum, u64::MAX);

        for i in 0..200u64 {
            e.sv2.pending.insert(
                i,
                PoolShareRow {
                    share_hash: Key32([i as u8; 32]),
                    job_id: 1,
                    pool_job_id: 1,
                    channel_id: 1,
                    target: 0x207f_ffff,
                    seq: None,
                    verdict: PoolVerdict::Pending,
                    code: None,
                    ack_seq: None,
                    block: false,
                    created_ms: 0,
                    updated_ms: 0,
                    pool: Some("p".into()),
                },
            );
            e.pool_share_final(
                i,
                PoolVerdict::Rejected,
                Some(format!("{i:03}-{}", "x".repeat(500))),
                None,
            );
        }
        assert!(e.metrics.upstream_rejections.len() <= 65);
        assert!(e
            .metrics
            .upstream_rejections
            .keys()
            .all(|k| k.chars().count() <= 128));
    }

    /// A change of payout waits `payout_change_delay_blocks` from the chain's tip. Counted from a
    /// tip read long ago, or before the node stopped answering, the wait would be over sooner, or
    /// at once: the change is refused until the hub has read the tip again.
    #[test]
    fn a_payout_change_is_counted_from_a_fresh_tip_only() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let mut e = split_auto::test_engine_on(clock.clone(), Default::default(), None);
        let miner = SigningKey::from_seed("fresh tip miner");
        let binding = |e: &Engine, script: u8, mode: &str| {
            Event::new_signed(
                &miner,
                kinds::PAYOUT_BINDING,
                vec![
                    vec!["d".into(), "any".into()],
                    vec![
                        "script".into(),
                        format!("0014{}", hex::encode([script; 20])),
                    ],
                    vec!["mode".into(), mode.into()],
                ],
                String::new(),
                e.now() / 1000,
            )
        };
        let tip = (100, [1; 32]);
        e.record_tip_read(Ok(tip)).unwrap();
        // A first binding has nothing to wait for, whatever the hub knows of the tip.
        clock.advance_ms(DAY_MS as i64);
        let first = binding(&e, 1, "A");
        e.apply_binding(&first).unwrap();
        let refused = |e: &mut Engine, why: &str| {
            for (script, mode) in [(2, "A"), (1, "B")] {
                let ev = binding(e, script, mode);
                let err = e.apply_binding(&ev).expect_err(why);
                assert!(err.contains("tip"), "{why}: {err}");
                assert!(e.state.bindings[&miner.pubkey()].pending.is_none());
            }
        };
        clock.advance_ms(2_000);
        refused(&mut e, "read a day ago");
        let _ = e.record_tip_read(Err(anyhow::anyhow!("connection refused")));
        refused(&mut e, "the last read failed");
        e.record_tip_read(Ok((244, [2; 32]))).unwrap();
        let ev = binding(&e, 2, "A");
        e.apply_binding(&ev).unwrap();
        let p = e.state.bindings[&miner.pubkey()].pending.clone().unwrap();
        assert_eq!(
            p.effective_block,
            244 + e.cfg.identity.payout_change_delay_blocks
        );
    }

    /// A snapshot a payout splits by that the database cannot give is not a snapshot that says
    /// nobody is owed: nothing is recorded, the hub stops, and the block is paid once it reads.
    #[test]
    fn a_payout_whose_snapshot_does_not_read_is_not_recorded() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let mut e = split_auto::test_engine_on(clock, Default::default(), None);
        let miner = Key32([0x11; 32]);
        e.state.federation.ledger.credit(miner, 1);
        let seq = e.take_snapshot(Path::Federation, 1).unwrap().snapshot_seq;
        let b = StandaloneBlock {
            block_hash: Key32([5; 32]),
            height: 10,
            value: 1_000_000,
            snapshot_seq: seq,
            paid: false,
            path: Path::Federation,
        };
        e.store.put_standalone_block(&b).unwrap();
        e.state.standalone_blocks.push(b.clone());
        let leaves: Vec<u8> = e
            .store
            .conn()
            .query_row(
                "SELECT leaves FROM snapshots WHERE path = 'federation' AND snapshot_seq = ?1",
                [seq],
                |r| r.get(0),
            )
            .unwrap();
        let set = |e: &Engine, leaves: &[u8]| {
            let n = e.store.conn().execute(
                "UPDATE snapshots SET leaves = ?1 WHERE path = 'federation' AND snapshot_seq = ?2",
                rusqlite::params![leaves, seq],
            );
            assert_eq!(n.unwrap(), 1);
        };
        set(&e, &[1]);
        e.state.federation.snapshots.clear();
        let recorded = |e: &Engine| -> i64 {
            let sql = "SELECT (SELECT COUNT(*) FROM window_payouts)
                         + (SELECT COUNT(*) FROM standalone_blocks WHERE paid)";
            e.store.conn().query_row(sql, [], |r| r.get(0)).unwrap()
        };
        e.apply_standalone_maturity(vec![(b.clone(), true)]);
        assert!(e.storage_error.is_some());
        assert_eq!(recorded(&e), 0);
        assert!(e.state.window_payouts.is_empty() && !e.state.standalone_blocks[0].paid);

        // As after a restart, with the row whole again.
        set(&e, &leaves);
        e.storage_error = None;
        e.apply_standalone_maturity(vec![(b, true)]);
        assert_eq!(recorded(&e), 2);
        assert!(e.state.path_balance(&miner, Path::Federation) > 0);
    }

    /// X2 / B7: First submitblock reaches bitcoind (tip becomes our block) and only the
    /// response is lost -> submit_block_with_retry treats it as found (`None`) and a
    /// standalone hub records the block for payout.
    #[test]
    fn b7_lost_answer_after_bitcoind_took_block_is_found_and_recorded() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct TookIt {
            inner: AcceptingTip,
            calls: AtomicUsize,
            took: std::sync::Mutex<Option<Hash32>>,
        }
        impl ChainBackend for TookIt {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                Ok(AcceptingTip::template(&self.inner))
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                match *self.took.lock().unwrap() {
                    Some(h) => Ok((2, h)),
                    None => ChainBackend::tip(&self.inner),
                }
            }
            fn submit_block(&self, raw: &[u8]) -> anyhow::Result<Option<String>> {
                let first = self.calls.fetch_add(1, Ordering::SeqCst) == 0;
                *self.took.lock().unwrap() = Some(hubledger::sha256d(&raw[..80]));
                if first {
                    anyhow::bail!("submitblock: timed out reading the response")
                }
                Ok(None)
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("no wallet")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                Ok(None)
            }
        }
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(TookIt {
            inner: AcceptingTip::new(1),
            calls: AtomicUsize::new(0),
            took: std::sync::Mutex::new(None),
        });
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        e.refresh().unwrap();
        let job = e.current_job_on(Path::Federation).unwrap().clone();
        let miner = SigningKey::from_seed("b7-lost-answer-miner").pubkey();
        let params = grind_job_share(&job, true);
        let accepted = e.submit(miner, "w1", &params).unwrap();
        assert!(accepted.meets_bitcoin);
        assert_eq!(accepted.block_result, Some(None));
        assert_eq!(e.metrics.blocks_found, 1);
        assert_eq!(e.state.standalone_blocks.len(), 1);
    }

    /// Y3 / R5: Node-lane jobs keep JOBS_KEPT (8) regardless of `template_refresh_secs`.
    #[test]
    fn r5_node_lane_keeps_eight_jobs_regardless_of_template_refresh_secs() {
        let (mut e, base) = engine_with_upstream_job();
        let mut next_id = 2_000_000u64;
        for refresh in [30u64, 300] {
            e.cfg.bitcoind.template_refresh_secs = refresh;
            for _ in 0..16 {
                let mut j = base.clone();
                j.job_id = next_id;
                next_id += 1;
                j.path = Path::Federation;
                j.sv2 = None;
                j.node = Some(NodeJob {
                    job_id: format!("n{next_id}"),
                    extranonce1: vec![0; 4],
                });
                e.insert_job(j);
            }
            let kept = e
                .jobs
                .values()
                .filter(|j| j.path == Path::Federation && j.account.is_none() && j.node.is_some())
                .count();
            assert_eq!(kept, 8, "template_refresh_secs = {refresh}");
        }
    }

    /// Y3 / B7: When the first submitblock answer is lost and the tip has moved past both
    /// `prev_hash` and our block, `submit_block_with_retry` asks bitcoind once more so
    /// "duplicate" (`Ok(None)`) is recognized as accepted while a rival's win returns
    /// bitcoind's rejection (`"inconclusive"`).
    #[test]
    fn b7_lost_answer_and_tip_moved_on_asks_bitcoind_once_more() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Past {
            calls: AtomicUsize,
            second: Option<String>,
        }
        impl ChainBackend for Past {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                anyhow::bail!("unused")
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                Ok((12, [0xcc; 32]))
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    anyhow::bail!("submitblock: timed out reading the response")
                }
                Ok(self.second.clone())
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("unused")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                Ok(None)
            }
        }
        let prev = [0xaa; 32];
        let has = Past {
            calls: AtomicUsize::new(0),
            second: None,
        };
        let res = submit_block_with_retry(&has, &[0x42u8; 80], prev);
        assert_eq!(res, None);
        assert_eq!(has.calls.load(Ordering::SeqCst), 2);

        let lost = Past {
            calls: AtomicUsize::new(0),
            second: Some("\"inconclusive\"".into()),
        };
        let res = submit_block_with_retry(&lost, &[0x42u8; 80], prev);
        assert_eq!(res.as_deref(), Some("\"inconclusive\""));
        assert_eq!(lost.calls.load(Ordering::SeqCst), 2);
    }

    /// Z3 / B7: Tip check alone confirms a block whose first submitblock response was
    /// lost without issuing a second `submit_block` RPC, and counts the block once.
    #[test]
    fn b7_tip_check_alone_confirms_block_without_second_submit() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct TipHasIt {
            inner: AcceptingTip,
            calls: AtomicUsize,
            took: std::sync::Mutex<Option<Hash32>>,
        }
        impl ChainBackend for TipHasIt {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                Ok(AcceptingTip::template(&self.inner))
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                match *self.took.lock().unwrap() {
                    Some(h) => Ok((2, h)),
                    None => ChainBackend::tip(&self.inner),
                }
            }
            fn submit_block(&self, raw: &[u8]) -> anyhow::Result<Option<String>> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                *self.took.lock().unwrap() = Some(hubledger::sha256d(&raw[..80]));
                if n == 0 {
                    anyhow::bail!("submitblock: response lost after bitcoind accepted")
                }
                panic!("second submit_block must not be called when tip already matches block")
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("unused")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                Ok(None)
            }
        }
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(TipHasIt {
            inner: AcceptingTip::new(1),
            calls: AtomicUsize::new(0),
            took: std::sync::Mutex::new(None),
        });
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        e.enable_async_block_submit();
        e.refresh().unwrap();
        let job = e.current_job_on(Path::Federation).unwrap().clone();
        let miner = SigningKey::from_seed("b7-tip-only-miner").pubkey();
        let params = grind_job_share(&job, true);
        let accepted = e.submit(miner, "w1", &params).unwrap();
        assert!(accepted.meets_bitcoin);
        let mut pending = e.take_pending_blocks();
        assert_eq!(pending.len(), 1);
        let shared: crate::SharedEngine = Arc::new(std::sync::Mutex::new(e));
        submit_pending_block_persistent(
            chain.as_ref(),
            &shared,
            pending.remove(0),
            std::time::Duration::from_millis(1),
            std::time::Duration::from_millis(5),
        );
        assert_eq!(chain.calls.load(Ordering::SeqCst), 1);
        let g = shared.lock().unwrap();
        assert_eq!(g.metrics.blocks_found, 1);
        assert_eq!(g.state.standalone_blocks.len(), 1);
    }

    /// Z3 / B7: Once the chain tip has moved past `prev_hash` to a rival block,
    /// `submit_pending_block_persistent` asks `bitcoind` at most once more and stops
    /// (even if that second call also fails with an RPC error).
    #[test]
    fn b7_tip_moved_on_stops_after_one_extra_ask() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct RivalMoved {
            inner: AcceptingTip,
            calls: AtomicUsize,
        }
        impl ChainBackend for RivalMoved {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                Ok(AcceptingTip::template(&self.inner))
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                Ok((2, [0xee; 32]))
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                anyhow::bail!("submitblock: rpc error")
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("unused")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                Ok(None)
            }
        }
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(RivalMoved {
            inner: AcceptingTip::new(1),
            calls: AtomicUsize::new(0),
        });
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        e.enable_async_block_submit();
        e.refresh().unwrap();
        let job = e.current_job_on(Path::Federation).unwrap().clone();
        let miner = SigningKey::from_seed("b7-rival-moved-miner").pubkey();
        let params = grind_job_share(&job, true);
        let accepted = e.submit(miner, "w1", &params).unwrap();
        assert!(accepted.meets_bitcoin);
        let mut pending = e.take_pending_blocks();
        assert_eq!(pending.len(), 1);
        let shared: crate::SharedEngine = Arc::new(std::sync::Mutex::new(e));
        submit_pending_block_persistent(
            chain.as_ref(),
            &shared,
            pending.remove(0),
            std::time::Duration::from_millis(1),
            std::time::Duration::from_millis(5),
        );
        assert_eq!(
            chain.calls.load(Ordering::SeqCst),
            2,
            "must stop after exactly one extra ask once tip moved on"
        );
        let g = shared.lock().unwrap();
        assert_eq!(g.metrics.blocks_found, 0);
        assert_eq!(g.state.standalone_blocks.len(), 0);
    }

    /// B7: A node down for 2 s (and across 30+ retry cycles while tip stays on parent)
    /// does not block `Engine::submit` or drop the block; once bitcoind returns while
    /// the tip is still the block's parent, the block is accepted and counted once.
    #[test]
    fn b7_persistent_off_lock_retry_survives_node_down_and_counts_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct DownUntil {
            inner: AcceptingTip,
            calls: AtomicUsize,
            down_for: std::time::Duration,
            min_calls: usize,
            first: std::sync::Mutex<Option<std::time::Instant>>,
        }
        impl DownUntil {
            fn is_down(&self) -> bool {
                let first = *self.first.lock().unwrap();
                let elapsed_down = first.is_some_and(|t| t.elapsed() < self.down_for);
                elapsed_down || self.calls.load(Ordering::SeqCst) < self.min_calls
            }
        }
        impl ChainBackend for DownUntil {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                Ok(AcceptingTip::template(&self.inner))
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                if self.is_down() {
                    anyhow::bail!("getblockcount: connection refused")
                }
                ChainBackend::tip(&self.inner)
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                {
                    let mut first = self.first.lock().unwrap();
                    if first.is_none() {
                        *first = Some(std::time::Instant::now());
                    }
                }
                if self.is_down() {
                    anyhow::bail!("submitblock: connection refused")
                }
                Ok(None)
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("unused")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                Ok(None)
            }
        }

        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(DownUntil {
            inner: AcceptingTip::new(1),
            calls: AtomicUsize::new(0),
            down_for: std::time::Duration::from_secs(2),
            min_calls: 30,
            first: std::sync::Mutex::new(None),
        });
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        e.enable_async_block_submit();
        e.refresh().unwrap();
        let job = e.current_job_on(Path::Federation).unwrap().clone();
        let miner = SigningKey::from_seed("b7-down-2s-miner").pubkey();
        let params = grind_job_share(&job, true);

        let t0 = std::time::Instant::now();
        let accepted = e.submit(miner, "w1", &params).unwrap();
        let lock_ms = t0.elapsed().as_millis();
        assert!(accepted.meets_bitcoin);
        assert!(
            lock_ms < 200,
            "Engine::submit must not block on submitblock; took {lock_ms} ms"
        );
        let mut pending = e.take_pending_blocks();
        assert_eq!(pending.len(), 1);
        let pb = pending.remove(0);
        let shared: crate::SharedEngine = Arc::new(std::sync::Mutex::new(e));

        // Run persistent off-lock submitter on another thread while checking lock is free.
        let shared_bg = shared.clone();
        let chain_bg = chain.clone();
        let handle = std::thread::spawn(move || {
            submit_pending_block_persistent(
                chain_bg.as_ref(),
                &shared_bg,
                pb,
                std::time::Duration::from_millis(20),
                std::time::Duration::from_millis(50),
            );
        });

        // While bitcoind is down, Engine lock remains immediately acquirable (e.g. /health).
        std::thread::sleep(std::time::Duration::from_millis(200));
        let health_t0 = std::time::Instant::now();
        let _h = shared.lock().unwrap().health_body();
        assert!(
            health_t0.elapsed().as_millis() < 100,
            "/health must not block behind off-lock block retry"
        );

        handle.join().unwrap();
        assert!(
            chain.calls.load(Ordering::SeqCst) >= 30,
            "expected persistent retries while node was down"
        );
        let g = shared.lock().unwrap();
        assert_eq!(g.metrics.blocks_found, 1);
        assert_eq!(g.state.standalone_blocks.len(), 1);
    }

    /// Q3: If live HashBridge node work arrives while an off-lock `template()` RPC is in
    /// flight, `refresh_with_template` must return `Ok(None)` without overwriting the node
    /// job or declaring a standalone fallback.
    #[test]
    fn q3_refresh_with_template_skips_when_node_work_arrived() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(AcceptingTip::new(1));
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        e.cfg.sidecar.node_url = Some("http://127.0.0.1:1".into());
        let tpl = AcceptingTip::template(&chain);
        // Simulate node becoming live with work while `template()` was in flight.
        e.node_live = true;
        e.node_has_work = true;
        let res = e.refresh_with_template(tpl).unwrap();
        assert!(
            res.is_none(),
            "stale template fetch must not overwrite live node work"
        );
        assert!(
            e.store().fallbacks().unwrap().is_empty(),
            "stale template fetch must not declare a standalone fallback"
        );
    }

    /// Q3: If an upstream SV2/SV1 session recovered (`sv2.outage.is_none()`) while an
    /// off-lock `template()` RPC was in flight, `refresh_upstream_with_template` must return
    /// `Ok(None)` without overwriting the live upstream job with a solo job.
    #[test]
    fn q3_refresh_upstream_with_template_skips_when_sv2_session_live() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(AcceptingTip::new(1));
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        let up: crate::config::UpstreamCfg = toml::from_str(
            r#"
            name = "test"
            pool = "127.0.0.1:34254"
            jds = "127.0.0.1:34264"
            authority_pubkey = "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72"
            user_identity = "u"
            "#,
        )
        .unwrap();
        e.cfg.upstream = Some(up);
        // Outage cleared while `template()` was in flight.
        e.sv2.outage = None;
        let tpl = AcceptingTip::template(&chain);
        let res = e.refresh_upstream_with_template(tpl).unwrap();
        assert!(
            res.is_none(),
            "stale solo template fetch must not overwrite live upstream session"
        );
        assert!(e.current_job_on(Path::Upstream).is_none());
    }

    /// Q4: 600 found blocks while `bitcoind` is down: none is dropped, no more than
    /// `MAX_PENDING_BLOCKS` are held in memory, retries are one per `prev_hash`, and concurrent
    /// blocking tasks are capped so Tokio's blocking pool is never starved.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn q4_600_pending_blocks_while_node_down_never_starves_blocking_pool() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        struct AlwaysDown {
            down: AtomicBool,
            in_flight: AtomicUsize,
            max_in_flight: AtomicUsize,
        }
        impl ChainBackend for AlwaysDown {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                anyhow::bail!("down")
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                if !self.down.load(Ordering::SeqCst) {
                    return Ok((999, [0xff; 32]));
                }
                anyhow::bail!("down")
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(20));
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                if !self.down.load(Ordering::SeqCst) {
                    return Ok(Some("stale".into()));
                }
                anyhow::bail!("submitblock: connection refused")
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("down")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                Ok(None)
            }
        }

        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(AlwaysDown {
            down: AtomicBool::new(true),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
        });
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        // Before the submitter starts, all 600 are queued, and the bytes of 32 are in memory.
        for i in 0..600u32 {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&i.to_le_bytes());
            let b = PendingBlockSubmit {
                block_hash: Key32(h),
                prev_hash: [0x11; 32],
                height: 10,
                value: 5_000_000_000,
                snapshot_seq: 1,
                path: Path::Federation,
                federated: false,
                raw_block: vec![0u8; 80],
                job_id: 0,
                pool_job: false,
                submit_only: false,
                saved: false,
                created_ms: 0,
                deferred_sv2_solution: None,
                deferred_sv2_pool_share: None,
                deferred_account_sv2: None,
                deferred_sidecar: None,
            };
            e.store.put_pending_blocks(&[b.row()]).unwrap();
            e.enqueue_saved(b);
        }
        assert_eq!(e.pending_blocks.len(), 600);
        let held = |e: &Engine| {
            e.pending_blocks
                .iter()
                .filter(|p| !p.raw_block.is_empty())
                .count()
        };
        assert_eq!(held(&e), Engine::MAX_PENDING_BLOCKS);
        assert_eq!(e.store.queued_block_count().unwrap(), 600);

        let shared: crate::SharedEngine = Arc::new(std::sync::Mutex::new(e));
        let submitter = tokio::spawn(crate::stratum::run_block_submitter(
            shared.clone(),
            chain.clone(),
        ));
        // R3/R6: Ensure retry tasks stop even if an assertion panics, so a failing test
        // never hangs on Tokio runtime drop.
        struct CleanupGuard(Arc<AlwaysDown>, crate::SharedEngine);
        impl Drop for CleanupGuard {
            fn drop(&mut self) {
                self.0.down.store(false, Ordering::SeqCst);
                self.1.lock().unwrap().stop_block_submitter();
            }
        }
        let _cleanup = CleanupGuard(chain.clone(), shared.clone());

        // Now push 600 more blocks across 60 distinct parents while submitter is running.
        for i in 0..600u32 {
            let mut bh = [0u8; 32];
            bh[..4].copy_from_slice(&(1000 + i).to_le_bytes());
            let mut ph = [0u8; 32];
            ph[..4].copy_from_slice(&(i % 60).to_le_bytes());
            shared
                .lock()
                .unwrap()
                .enqueue_pending_block(PendingBlockSubmit {
                    block_hash: Key32(bh),
                    prev_hash: ph,
                    height: 10,
                    value: 5_000_000_000,
                    snapshot_seq: 1,
                    path: Path::Federation,
                    federated: false,
                    raw_block: vec![0u8; 80],
                    job_id: 0,
                    pool_job: false,
                    submit_only: false,
                    saved: false,
                    created_ms: 0,
                    deferred_sv2_solution: None,
                    deferred_sv2_pool_share: None,
                    deferred_account_sv2: None,
                    deferred_sidecar: None,
                });
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        // Blocking pool must remain immediately responsive (< 200ms).
        let t0 = std::time::Instant::now();
        let probe = tokio::task::spawn_blocking(|| 42u32).await.unwrap();
        assert_eq!(probe, 42);
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(200),
            "blocking pool starved: probe took {:?}",
            t0.elapsed()
        );
        let max_conc = chain.max_in_flight.load(Ordering::SeqCst);
        assert!(
            max_conc <= 4,
            "concurrent submit_block calls must be capped at 4, saw {max_conc}"
        );
        // Bring node back so the 4 bounded retry tasks exit cleanly on runtime shutdown.
        chain.down.store(false, Ordering::SeqCst);
        submitter.abort();
    }

    /// Q7: On an off-lock (`async_block_submit`) hub, a block-level share submitted against
    /// a stale upstream job must NOT earn a receipt or credit before bitcoind answers, while
    /// still enqueuing the block for off-lock submission so no valid Bitcoin block is lost.
    #[test]
    fn q7_stale_async_upstream_block_enqueues_block_and_returns_stale() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(AcceptingTip::new(1));
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        e.cfg.upstream = None;
        e.enable_async_block_submit();
        e.refresh_upstream().unwrap();
        let stale_job = e.current_job_on(Path::Upstream).unwrap().clone();
        // Advance upstream tip so `stale_job` is now stale on the upstream path.
        e.upstream_tip = Some([0xee; 32]);

        let miner = SigningKey::from_seed("q7-stale-miner").pubkey();
        let params = grind_job_share(&stale_job, true);
        let err = e.submit(miner, "w1", &params).unwrap_err();
        assert!(
            matches!(err, SubmitError::Stale),
            "stale async upstream block must return Stale, got {err:?}"
        );
        assert_eq!(e.metrics.upstream_stale_shares, 1);
        assert_eq!(
            e.take_pending_blocks().len(),
            1,
            "block must still be enqueued for off-lock submission so no valid block is lost"
        );
    }

    /// R3 / S2: Dropping a Tokio runtime (or signalling `stop_block_submitter` on hub shutdown)
    /// while a found block is retrying against a permanently down `bitcoind` must end the
    /// retry promptly (< 2 s) instead of hanging shutdown. Runs `drop(rt)` on a helper thread
    /// with `recv_timeout` so if the stop check is broken, the test FAILS after 2 s (and
    /// unblocks the helper thread on cleanup) instead of hanging.
    #[test]
    fn r3_runtime_drop_stops_pending_block_retry_promptly() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        struct SwitchableDown {
            down: AtomicBool,
            calls: AtomicUsize,
        }
        impl ChainBackend for SwitchableDown {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                anyhow::bail!("down")
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                if !self.down.load(Ordering::SeqCst) {
                    return Ok((999, [0xff; 32]));
                }
                anyhow::bail!("down")
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if !self.down.load(Ordering::SeqCst) {
                    return Ok(Some("stale".into()));
                }
                anyhow::bail!("submitblock: connection refused")
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("down")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                Ok(None)
            }
        }

        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(SwitchableDown {
            down: AtomicBool::new(true),
            calls: AtomicUsize::new(0),
        });
        struct ReleaseOnDrop(Arc<SwitchableDown>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                self.0.down.store(false, Ordering::SeqCst);
            }
        }
        let _release = ReleaseOnDrop(chain.clone());

        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        e.enqueue_pending_block(PendingBlockSubmit {
            block_hash: Key32([0x99; 32]),
            prev_hash: [0x11; 32],
            height: 10,
            value: 5_000_000_000,
            snapshot_seq: 1,
            path: Path::Federation,
            federated: false,
            raw_block: vec![0u8; 80],
            job_id: 0,
            pool_job: false,
            submit_only: false,
            saved: false,
            created_ms: 0,
            deferred_sv2_solution: None,
            deferred_sv2_pool_share: None,
            deferred_account_sv2: None,
            deferred_sidecar: None,
        });
        let shared: crate::SharedEngine = Arc::new(std::sync::Mutex::new(e));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.spawn(crate::stratum::run_block_submitter(
            shared.clone(),
            chain.clone(),
        ));
        let wait_t0 = std::time::Instant::now();
        while chain.calls.load(Ordering::SeqCst) == 0 {
            assert!(wait_t0.elapsed() < std::time::Duration::from_secs(3));
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let stop_t0 = std::time::Instant::now();
        std::thread::spawn(move || {
            drop(rt);
            let _ = done_tx.send(());
        });
        let res = done_rx.recv_timeout(std::time::Duration::from_secs(2));
        assert!(
            res.is_ok(),
            "runtime drop stalled > 2 s behind pending block retry ({:?})",
            stop_t0.elapsed()
        );
    }

    /// R4: Two found blocks on the same `prev_hash` while the first is still retrying must
    /// BOTH get Attempt 1 to `bitcoind` and BOTH send their deferred `HubShareFound` to the
    /// sidecar (never silently dropping the second block or its hub-share).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r4_two_blocks_on_same_parent_both_attempt_submitblock_and_send_hub_shares() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct SlowDownChain(AtomicUsize);
        impl ChainBackend for SlowDownChain {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                anyhow::bail!("down")
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                anyhow::bail!("down")
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(40));
                anyhow::bail!("submitblock: temporary error")
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("down")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                Ok(None)
            }
        }
        struct CountingSidecar(AtomicUsize);
        impl SidecarLink for CountingSidecar {
            fn request(&self, msg: Msg) -> anyhow::Result<Msg> {
                if matches!(msg, Msg::HubShareFound { .. }) {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
                Ok(Msg::HubShareAck {
                    share_hash: Key32([0; 32]),
                    snapshot_seq: 1,
                    accepted: true,
                    reason: None,
                })
            }
            fn poll(&self) -> Vec<Msg> {
                Vec::new()
            }
        }

        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(SlowDownChain(AtomicUsize::new(0)));
        let sc = Arc::new(CountingSidecar(AtomicUsize::new(0)));
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        for i in 1u8..=2 {
            let sh = Key32([i; 32]);
            let row = HubShareRow {
                share_hash: sh,
                snapshot_seq: 1,
                height: 10,
                sent_ms: e.now(),
                block: true,
                accepted: None,
                reason: None,
            };
            let msg = Msg::HubShareFound {
                template_id: 1,
                job_id: 1,
                header: [0u8; 80],
                coinbase_tx: vec![],
                merkle_branch: vec![],
                extranonce1: vec![0; 4],
                extranonce2: vec![0; 4],
                miner_npub: Key32([0xaa; 32]),
            };
            e.enqueue_pending_block(PendingBlockSubmit {
                block_hash: sh,
                prev_hash: [0x22; 32],
                height: 10,
                value: 5_000_000_000,
                snapshot_seq: 1,
                path: Path::Federation,
                federated: true,
                raw_block: vec![i; 80],
                job_id: 0,
                pool_job: false,
                submit_only: false,
                saved: false,
                created_ms: 0,
                deferred_sv2_solution: None,
                deferred_sv2_pool_share: None,
                deferred_account_sv2: None,
                deferred_sidecar: Some((sc.clone(), msg, row)),
            });
        }
        let shared: crate::SharedEngine = Arc::new(std::sync::Mutex::new(e));
        let submitter = tokio::spawn(crate::stratum::run_block_submitter(
            shared.clone(),
            chain.clone(),
        ));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while sc.0.load(Ordering::SeqCst) < 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "expected 2 HubShareFound dispatches, got {} (submit_block calls={})",
                sc.0.load(Ordering::SeqCst),
                chain.0.load(Ordering::SeqCst)
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            chain.0.load(Ordering::SeqCst) >= 2,
            "both blocks on the same parent must get at least Attempt 1 to bitcoind"
        );
        shared.lock().unwrap().stop_block_submitter();
        submitter.abort();
    }

    /// R6 (Q1): If a newer tip was already declared while Attempt 1 ran,
    /// `release_deferred_sv2_dispatches` must drop the deferred pool share as `stale-tip`
    /// instead of pushing it to `sv2.outbox`.
    #[test]
    fn r6_stale_tip_drops_deferred_sv2_pool_share() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(AcceptingTip::new(1));
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        e.sv2.session = 7;
        e.sv2.channel = Some(sv2_link::client::ChannelInfo {
            channel_id: 1,
            extranonce_prefix: vec![0; 4],
            extranonce_size: 16,
            target: [0xff; 32],
            group_channel_id: 1,
            pool_outputs: vec![],
            pool_flags: 0,
            jds_flags: 0,
        });
        let old_prev = [0x11; 32];
        let new_prev = [0x22; 32];
        e.sv2.declared_tip = Some(new_prev);

        let tag = 42u64;
        let row = crate::state::PoolShareRow {
            share_hash: Key32([0x33; 32]),
            job_id: 1,
            pool_job_id: 1,
            channel_id: 1,
            target: 0x207f_ffff,
            seq: None,
            verdict: crate::state::PoolVerdict::Pending,
            code: None,
            ack_seq: None,
            block: true,
            created_ms: e.now(),
            updated_ms: e.now(),
            pool: Some("test".into()),
        };
        e.store.put_pool_share(&row).unwrap();
        e.sv2.pending.insert(tag, row);

        let dummy_share = sv2_link::client::Share {
            extranonce: vec![0; 16],
            ntime: 1_700_000_000,
            nonce: 1,
            version: 0x2000_0000,
        };
        e.release_deferred_sv2_dispatches(
            old_prev,
            None,
            Some((
                7,
                Outgoing::Share {
                    sv2_job: 1,
                    tag,
                    share: dummy_share,
                    is_block: true,
                },
            )),
        );
        assert!(
            e.sv2.outbox.is_empty(),
            "stale-tip deferred pool share must not be pushed to sv2.outbox"
        );
        let rows = e.store.pool_shares(0, u64::MAX, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].verdict, crate::state::PoolVerdict::Dropped);
        assert_eq!(rows[0].code.as_deref(), Some("stale-tip"));
    }

    /// R6 (Q7): On an Arrangement-2 account SV2 job with `async_block_submit = true`, a
    /// block-level share must defer `AccountOutgoing::Solution` / `Share` until Attempt 1
    /// to `bitcoind` returns ("bitcoind first").
    #[test]
    fn r6_account_block_share_defers_sv2_until_attempt1() {
        account_block_share(false);
    }

    /// The same, the account's link lost before `submitblock` answers.
    #[test]
    fn an_account_share_held_back_when_its_link_goes_is_dropped() {
        account_block_share(true);
    }

    /// A hub with a job of a miner's own SV2 account, and that account's `pool_user`.
    fn engine_with_account_job() -> (Engine, Arc<AcceptingTip>, Arc<Job>, String) {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(AcceptingTip::new(1));
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        e.enable_async_block_submit();

        let pu = "alice.acct".to_string();
        let account_id = hubledger::account::pool_account_id("test", &pu);
        e.accounts.by_id.insert(account_id, pu.clone());
        let (feed_tx, _) = tokio::sync::watch::channel(None);
        let (status_tx, _) = tokio::sync::watch::channel(crate::accounts::AccountSignal::Active);
        let (cancel_tx, _) = tokio::sync::watch::channel(false);
        let tpl = AcceptingTip::template(&chain);
        let entry = crate::accounts::AccountEntry {
            epoch: 1,
            pool_user: pu.clone(),
            account_id,
            pool_name: "test".into(),
            state: crate::accounts::AccountStatus::Active,
            sessions: 1,
            idle_since_ms: None,
            feed_tx,
            status_tx,
            cancel_tx,
            task_running: true,
            session_seq: 1,
            channel: Some(sv2_link::client::ChannelInfo {
                channel_id: 1,
                extranonce_prefix: vec![0; 4],
                extranonce_size: 16,
                target: [0xff; 32],
                group_channel_id: 1,
                pool_outputs: vec![],
                pool_flags: 0,
                jds_flags: 0,
            }),
            sv1: None,
            declaring: None,
            declared_tip: Some(tpl.prev_hash),
            upstream_tip: Some(tpl.prev_hash),
            min_ntime: Some((tpl.prev_hash, tpl.curtime)),
            next_ms: 0,
            redeclare: false,
            stale_retries: 0,
            outbox: Vec::new(),
            pending: HashMap::new(),
            deferred: Default::default(),
            sv1_blocks: Default::default(),
            next_tag: 1,
            outage: None,
            day_outages: Vec::new(),
            recent_work: std::collections::VecDeque::new(),
            skim_counter: 0,
            initiated_by: None,
            owner_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        };
        e.accounts.links.insert(pu.clone(), entry);

        let cb = sv2_link::coinbase::Sv2Coinbase::new(
            tpl.height,
            None,
            20,
            vec![sv2_link::coinbase::TxOut {
                value: tpl.coinbase_value,
                script: e.payout_script().to_vec(),
            }],
        )
        .unwrap();
        let (coinb1, coinb2) = cb.sv1_parts(&[0u8; 4], &[0u8; 8]).unwrap();
        let job = Arc::new(Job {
            job_id: 99,
            path: Path::Upstream,
            account: Some(account_id),
            template_id: 1,
            template: tpl.clone(),
            snapshot_seq: 0,
            coinb1,
            coinb2,
            branch: vec![],
            fed_bits: tpl.bits,
            federated: false,
            clean: true,
            node: None,
            sv2: Some(Sv2Job {
                session: 1,
                pool: "test".into(),
                sv2_job: 1,
                pool_job_id: 1,
                channel_id: 1,
                pool_target: from_compact(tpl.bits),
                pool_bits: tpl.bits,
                fixed: vec![0u8; 8],
                min_ntime: tpl.curtime,
            }),
            sv1: None,
        });
        e.jobs.insert(job.job_id, job.clone());
        (e, chain, job, pu)
    }

    fn account_block_share(link_lost: bool) {
        let (mut e, chain, job, pu) = engine_with_account_job();
        let tpl = job.template.clone();
        let miner = SigningKey::from_seed("r6-acct-defer-miner").pubkey();
        let params = grind_job_share(&job, true);
        let acc = e.submit(miner, "w1", &params).unwrap();
        assert!(acc.meets_bitcoin);
        // Before Attempt 1 to bitcoind runs, the account outbox MUST be empty!
        assert!(
            e.accounts.links[&pu].outbox.is_empty(),
            "Q7: account SV2 Solution/Share must be deferred until Attempt 1 to bitcoind finishes"
        );
        let mut pending = e.take_pending_blocks();
        assert_eq!(pending.len(), 1);
        let pb = pending.remove(0);
        let verdict = |e: &Engine| {
            let rows = e.store.account_pool_shares(&miner, 0, u64::MAX).unwrap();
            assert_eq!(rows.len(), 1);
            (rows[0].verdict, rows[0].code.clone())
        };
        assert_eq!(e.accounts.links[&pu].deferred.len(), 1);
        if link_lost {
            // The link goes while `submitblock` runs. The pool never was sent the share: it is
            // dropped, where one sent and not answered for would be unconfirmed.
            assert!(e.account_down(&pu, 1, "link lost", 1_000));
            let dropped = (PoolVerdict::Dropped, Some("link-down".to_string()));
            assert_eq!(verdict(&e), dropped);
            assert!(e.accounts.links[&pu].deferred.is_empty());
            e.release_deferred_account_sv2(tpl.prev_hash, pb.deferred_account_sv2);
            assert!(e.accounts.links[&pu].outbox.is_empty());
            assert_eq!(verdict(&e), dropped);
            return;
        }
        let shared: crate::SharedEngine = Arc::new(std::sync::Mutex::new(e));

        submit_pending_block_with_policy(
            chain.as_ref(),
            &shared,
            pb,
            std::time::Duration::from_millis(10),
            std::time::Duration::from_millis(50),
            true,
        );
        // After Attempt 1 returns, Solution + Share are released to the account outbox!
        let g = shared.lock().unwrap();
        assert!(
            !g.accounts.links[&pu].outbox.is_empty(),
            "account SV2 dispatches must be released after Attempt 1"
        );
        assert!(g.accounts.links[&pu].deferred.is_empty());
    }

    /// The database fails as a block on a custom job is written, and another is found after that:
    /// both go to `bitcoind`, and then to the JDS and the pool, the operator's or the miner's
    /// own. Nobody is credited, and no row waits for the pool's answer to the second.
    #[test]
    fn a_custom_jobs_block_the_database_could_not_take_reaches_the_pool() {
        for account in [false, true] {
            let (e, chain, job, pu) = if account {
                engine_with_account_job()
            } else {
                let (mut e, job) = engine_with_upstream_job();
                e.enable_async_block_submit();
                let chain = Arc::new(AcceptingTip::new(1));
                (e, chain, Arc::new(job), String::new())
            };
            let out = |e: &mut Engine| -> Vec<&'static str> {
                if account {
                    let entry = e.accounts.links.get_mut(&pu).unwrap();
                    std::mem::take(&mut entry.outbox)
                        .iter()
                        .map(|o| match o {
                            crate::accounts::AccountOutgoing::Solution { .. } => "solution",
                            crate::accounts::AccountOutgoing::Share { is_block: true, .. } => {
                                "block share"
                            }
                            _ => "share",
                        })
                        .collect()
                } else {
                    e.take_upstream_out()
                        .iter()
                        .map(|o| match o {
                            Outgoing::Solution { .. } => "solution",
                            Outgoing::Share { is_block: true, .. } => "block share",
                            _ => "share",
                        })
                        .collect()
                }
            };
            e.store
                .conn()
                .execute_batch("PRAGMA query_only = 1")
                .unwrap();
            let miner = SigningKey::from_seed("unsaved-custom-miner").pubkey();
            let target = from_compact(0x207f_ffff);
            let shared: crate::SharedEngine = Arc::new(std::sync::Mutex::new(e));
            for fill in [0x5a, 0x5b] {
                let mut g = shared.lock().unwrap();
                let tracked = g.sv2.pending.len();
                assert_eq!(g.storage_error.is_some(), fill == 0x5b);
                let p = grind_share(&job, fill, target, true);
                assert!(g.submit(miner, "w1", &p).is_err());
                assert!(g.storage_error.is_some());
                if fill == 0x5b {
                    assert_eq!(g.sv2.pending.len(), tracked, "untracked");
                }
                assert!(out(&mut g).is_empty(), "bitcoind first");
                // Sent in again, it is one block still.
                assert!(g.submit(miner, "w1", &p).is_err());
                let mut blocks = g.take_pending_blocks();
                assert_eq!(blocks.len(), 1);
                drop(g);
                submit_pending_block_with_policy(
                    chain.as_ref(),
                    &shared,
                    blocks.remove(0),
                    std::time::Duration::from_millis(10),
                    std::time::Duration::from_millis(50),
                    true,
                );
                let sent = out(&mut shared.lock().unwrap());
                assert_eq!(sent, ["solution", "block share"], "account: {account}");
            }
            assert_eq!(chain.blocks.lock().unwrap().len(), 2);
            assert_eq!(shared.lock().unwrap().metrics.receipts_issued, 0);
        }
    }

    /// A share held back for its block's `submitblock` when the hub moves to another pool, or
    /// loses its session, was never sent: it ends dropped, and one that was sent unconfirmed.
    #[test]
    fn a_share_held_back_at_a_cutover_or_a_lost_link_is_dropped() {
        for cutover in [true, false] {
            let (mut e, job) = engine_with_upstream_job();
            e.enable_async_block_submit();
            let miner = SigningKey::from_seed("held-back-miner").pubkey();
            e.submit(miner, "w1", &grind_job_share(&job, true)).unwrap();
            let mut pending = e.take_pending_blocks();
            let mut pb = pending.remove(0);
            let held = pb.deferred_sv2_pool_share.take().expect("held back");
            assert_eq!((e.sv2.pending.len(), e.sv2.deferred.len()), (1, 1));
            // Another, sent and not answered for.
            let mut sent = e.sv2.pending.values().next().unwrap().clone();
            sent.share_hash = Key32([0x5e; 32]);
            sent.seq = Some(1);
            e.store.put_pool_share(&sent).unwrap();
            e.sv2.pending.insert(9_999, sent);
            if cutover {
                let now = e.now();
                e.upstream_cutover_transition(sv2_upstream::StandbyKind::Failback, now);
            } else {
                // Its session's number does not say it was sent.
                for r in e.sv2.pending.values_mut() {
                    r.seq = Some(1);
                }
                e.upstream_link_down("connection reset");
            }
            let check = |e: &Engine| {
                let rows = e.store.pool_shares(0, u64::MAX, 16).unwrap();
                assert_eq!(rows.len(), 2);
                for r in rows {
                    let want = if r.share_hash == Key32([0x5e; 32]) {
                        PoolVerdict::Unconfirmed
                    } else {
                        PoolVerdict::Dropped
                    };
                    assert_eq!(r.verdict, want, "cutover: {cutover}");
                }
            };
            check(&e);
            assert!(e.sv2.deferred.is_empty());
            e.sv2.session += 1;
            e.release_deferred_sv2_dispatches(pb.prev_hash, None, Some(held));
            check(&e);
        }
    }

    /// S3: Per-parent retry dedup (`run_block_submitter`): when two blocks on the same
    /// `prev_hash` fail Attempt 1 while `bitcoind` is down, ONLY ONE enters the persistent
    /// retry loop (the second makes exactly 1 `submit_block` call and stops).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn s3_per_parent_retry_dedup_only_one_block_retries() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        struct PerBlockCounter {
            down: AtomicBool,
            b1_calls: AtomicUsize,
            b2_calls: AtomicUsize,
        }
        impl ChainBackend for PerBlockCounter {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                anyhow::bail!("down")
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                if !self.down.load(Ordering::SeqCst) {
                    return Ok((999, [0xff; 32]));
                }
                anyhow::bail!("down")
            }
            fn submit_block(&self, raw: &[u8]) -> anyhow::Result<Option<String>> {
                if raw.first() == Some(&1) {
                    self.b1_calls.fetch_add(1, Ordering::SeqCst);
                } else if raw.first() == Some(&2) {
                    self.b2_calls.fetch_add(1, Ordering::SeqCst);
                }
                if !self.down.load(Ordering::SeqCst) {
                    return Ok(Some("stale".into()));
                }
                anyhow::bail!("submitblock: connection refused")
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("down")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                Ok(None)
            }
        }

        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(PerBlockCounter {
            down: AtomicBool::new(true),
            b1_calls: AtomicUsize::new(0),
            b2_calls: AtomicUsize::new(0),
        });
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
        for i in 1u8..=2 {
            e.enqueue_pending_block(PendingBlockSubmit {
                block_hash: Key32([i; 32]),
                prev_hash: [0x55; 32],
                height: 10,
                value: 5_000_000_000,
                snapshot_seq: 1,
                path: Path::Federation,
                federated: false,
                raw_block: vec![i; 80],
                job_id: 0,
                pool_job: false,
                submit_only: false,
                saved: false,
                created_ms: 0,
                deferred_sv2_solution: None,
                deferred_sv2_pool_share: None,
                deferred_account_sv2: None,
                deferred_sidecar: None,
            });
        }
        let shared: crate::SharedEngine = Arc::new(std::sync::Mutex::new(e));
        struct Cleanup(Arc<PerBlockCounter>, crate::SharedEngine);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                self.0.down.store(false, Ordering::SeqCst);
                self.1.lock().unwrap().stop_block_submitter();
            }
        }
        let _cleanup = Cleanup(chain.clone(), shared.clone());
        let submitter = tokio::spawn(crate::stratum::run_block_submitter(
            shared.clone(),
            chain.clone(),
        ));

        // Wait until the retrying block, whichever came first, has retried at least 3 times.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let calls = || {
            let (a, b) = (&chain.b1_calls, &chain.b2_calls);
            let (a, b) = (a.load(Ordering::SeqCst), b.load(Ordering::SeqCst));
            (a.max(b), a.min(b))
        };
        while calls().0 < 3 || calls().1 < 1 {
            assert!(std::time::Instant::now() < deadline);
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let (c1, c2) = calls();
        assert!(c1 >= 3, "first block must retry while down (saw {c1})");
        assert_eq!(
            c2, 1,
            "second block on same parent must do Attempt 1 only and NOT spawn a duplicate retry loop (saw {c2})"
        );
        submitter.abort();
    }

    /// S3: `release_deferred_account_sv2` must finalize an unsent deferred share as
    /// `PoolVerdict::Dropped` with code `"link-down"` when the account session is down.
    #[test]
    fn s3_release_deferred_account_sv2_marks_unsent_share_dropped() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(AcceptingTip::new(1));
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));

        let pu = "bob.acct".to_string();
        let account_id = hubledger::account::pool_account_id("test", &pu);
        e.accounts.by_id.insert(account_id, pu.clone());
        let (feed_tx, _) = tokio::sync::watch::channel(None);
        let (status_tx, _) = tokio::sync::watch::channel(crate::accounts::AccountSignal::Down);
        let (cancel_tx, _) = tokio::sync::watch::channel(false);

        let tag = 7u64;
        let row = crate::state::AccountPoolShareRow {
            share_hash: Key32([0x77; 32]),
            account_id,
            npub: Key32([0x88; 32]),
            job_id: 1,
            pool_job_id: 1,
            channel_id: 1,
            target: 0x207f_ffff,
            seq: None,
            verdict: crate::state::PoolVerdict::Pending,
            code: None,
            ack_seq: None,
            block: true,
            created_ms: e.now(),
            updated_ms: e.now(),
            pool: "test".into(),
        };
        Store::write_account_pool_share(e.store.conn(), &row).unwrap();

        let mut pending = HashMap::new();
        pending.insert(tag, row);
        let entry = crate::accounts::AccountEntry {
            epoch: 1,
            pool_user: pu.clone(),
            account_id,
            pool_name: "test".into(),
            state: crate::accounts::AccountStatus::Down { retry_at_ms: 0 },
            sessions: 1,
            idle_since_ms: None,
            feed_tx,
            status_tx,
            cancel_tx,
            task_running: false,
            session_seq: 1,
            channel: None, // link is down!
            sv1: None,
            declaring: None,
            declared_tip: None,
            upstream_tip: None,
            min_ntime: None,
            next_ms: 0,
            redeclare: false,
            stale_retries: 0,
            outbox: Vec::new(),
            pending,
            deferred: Default::default(),
            sv1_blocks: Default::default(),
            next_tag: 2,
            outage: None,
            day_outages: Vec::new(),
            recent_work: std::collections::VecDeque::new(),
            skim_counter: 0,
            initiated_by: None,
            owner_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        };
        e.accounts.links.insert(pu.clone(), entry);

        let dummy_share = sv2_link::client::Share {
            extranonce: vec![0; 16],
            ntime: 1_700_000_000,
            nonce: 1,
            version: 0x2000_0000,
        };
        e.release_deferred_account_sv2(
            [0x11; 32],
            Some((
                account_id,
                1,
                vec![crate::accounts::AccountOutgoing::Share {
                    sv2_job: 1,
                    tag,
                    share: dummy_share,
                    is_block: true,
                }],
            )),
        );

        assert!(e.accounts.links[&pu].pending.is_empty());
        let rows = e
            .store
            .account_pool_shares(&Key32([0x88; 32]), 0, u64::MAX)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].verdict, crate::state::PoolVerdict::Dropped);
        assert_eq!(rows[0].code.as_deref(), Some("link-down"));
    }

    /// S3: The default `ChainBackend::check_replacement` implementation must fail closed
    /// (`Pending`), never returning `NotPaid` on a backend that has not implemented it.
    #[test]
    fn s3_default_check_replacement_is_pending() {
        struct MinimalBackend;
        impl ChainBackend for MinimalBackend {
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn template(&self) -> anyhow::Result<Template> {
                anyhow::bail!("unused")
            }
            fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
                anyhow::bail!("unused")
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                anyhow::bail!("unused")
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
                anyhow::bail!("unused")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
                Ok(None)
            }
        }
        let b = MinimalBackend;
        let res = b
            .check_replacement(
                &[0x11; 32],
                &[TxOut {
                    value: 100_000,
                    script: vec![0x51],
                }],
            )
            .unwrap();
        assert_eq!(res, crate::chain::ReplacementCheck::Pending);
    }

    /// P-H10: When `admit_upstream` refuses a share that meets the Bitcoin
    /// target on an SV2 custom job, the block must still dispatch `PushSolution`
    /// and the pool share (sync outbox or async deferred on `PendingBlockSubmit`)
    /// so the upstream pool credits the hub for the found block.
    #[test]
    fn p_h10_refused_sv2_block_still_dispatches_push_solution_and_pool_share() {
        for async_submit in [false, true] {
            let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
            let chain = Arc::new(AcceptingTip::new(1));
            let mut cfg = HubConfig::from_toml(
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
protocol = "sv2"
pool = "127.0.0.1:3334"
jds = "127.0.0.1:3335"
authority_pubkey = "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72"
user_identity = "hub.arr1"
allow_operator_fpps = true
"#,
            )
            .unwrap();
            cfg.storage.simulated_load = true;
            let key = SigningKey::from_seed("p-h10-hub");
            let mut e = Engine::with_clock(cfg, key, chain.clone(), None, None, clock).unwrap();
            e.sync_terms().unwrap();
            if async_submit {
                e.enable_async_block_submit();
            }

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
            let sess = e.upstream_link_up(info).unwrap();
            let mut tmpl = AcceptingTip::template(&chain);
            tmpl.bits = 0x207f_ffff;
            tmpl.witness_commitment = Some(crate::chain::witness_commitment_script(&[]));
            let tip = tmpl.prev_hash;
            let (tid, _) = e.upstream_job_build(tmpl, Some(tip)).unwrap().unwrap();
            e.upstream_declared_with_tip(tid, Ok(77), Some(tip));
            e.upstream_job_active_with_tip(77, 10, [0xff; 32], Some(tip))
                .expect("job active");
            let job = e.current_job_on(Path::Upstream).unwrap().clone();

            // Disable operator FPPS after the job is active so `admit_upstream` refuses.
            let miner = Key32([0x44; 32]);
            let en1 = vec![0, 0, 0, 1];
            let en2 = vec![0, 0, 0, 2];
            e.cfg.upstream.as_mut().unwrap().allow_operator_fpps = Some(false);

            // Grind a nonce meeting `job.template.bits` (regtest easy target).
            let coinbase = btc::assemble_coinbase(&job.coinb1, &en1, &en2, &job.coinb2);
            let merkle_root = btc::merkle_root_from_branch(&btc::txid(&coinbase), &job.branch);
            let mut nonce = 0u32;
            loop {
                let h = Header {
                    version: job.template.version,
                    prev_hash: job.template.prev_hash,
                    merkle_root,
                    time: job.template.curtime,
                    bits: job.template.bits,
                    nonce,
                }
                .hash();
                if meets(&h, from_compact(job.template.bits)) {
                    break;
                }
                nonce += 1;
            }
            let params = SubmitParams {
                job_id: job.job_id,
                extranonce1: en1,
                extranonce2: en2,
                ntime: job.template.curtime,
                nonce,
                version: job.template.version,
                target: from_compact(0x207f_ffff),
            };
            let res = e.submit(miner, "rig", &params);
            assert!(res.is_err(), "admit_upstream must refuse receipt signing");

            if async_submit {
                let pb = e
                    .take_pending_blocks()
                    .into_iter()
                    .next()
                    .expect("refused SV2 block queued to pending_blocks");
                assert!(
                    matches!(
                        pb.deferred_sv2_solution,
                        Some((s, Outgoing::Solution { sv2_job: 77, .. })) if s == sess
                    ),
                    "deferred PushSolution must be attached to PendingBlockSubmit"
                );
                assert!(
                    matches!(
                        pb.deferred_sv2_pool_share,
                        Some((s, Outgoing::Share { sv2_job: 77, .. })) if s == sess
                    ),
                    "deferred pool share must be attached to PendingBlockSubmit"
                );
            } else {
                let out = e.take_upstream_out();
                assert!(
                    out.iter()
                        .any(|o| matches!(o, Outgoing::Solution { sv2_job: 77, .. })),
                    "sync refused SV2 block must emit PushSolution: {out:?}"
                );
                assert!(
                    out.iter()
                        .any(|o| matches!(o, Outgoing::Share { sv2_job: 77, .. })),
                    "sync refused SV2 block must emit pool Share: {out:?}"
                );
            }
        }
    }

    /// A job set the session has no room for never reaches the pool: shares on the job before it
    /// are still sent, it is no outage, and another is built a second later or on a new tip.
    #[test]
    fn a_job_set_the_session_has_no_room_for_leaves_the_one_before() {
        let (mut e, job) = engine_with_upstream_job();
        let old = (e.sv2.declared_tip, e.sv2.min_ntime);
        let tip = job.template.prev_hash;
        assert_eq!(old.0, Some(tip));
        let mut next = job.template.clone();
        next.prev_hash = [0x77; 32];
        next.height += 1;
        let (tpl, _) = (e.upstream_job_build(next.clone(), Some(next.prev_hash)))
            .unwrap()
            .unwrap();
        assert_eq!(e.sv2.declared_tip, Some(next.prev_hash));
        e.upstream_declare_refused(tpl + 1);
        assert!(e.sv2.declaring.is_some(), "another's");
        e.upstream_declare_refused(tpl);
        assert!(e.sv2.declaring.is_none() && e.sv2.outage.is_none());
        assert_eq!((e.sv2.declared_tip, e.sv2.min_ntime), old);
        assert!(!e.upstream_job_needed(next.prev_hash).unwrap());
        assert!(e.upstream_job_needed([0x78; 32]).unwrap());

        // A share on the old job goes to the pool still.
        let miner = SigningKey::from_seed("no-room-miner").pubkey();
        e.submit(miner, "w1", &grind_job_share(&job, true)).unwrap();
        let out = e.take_upstream_out();
        assert!(matches!(
            out[..],
            [Outgoing::Solution { .. }, Outgoing::Share { .. }]
        ));

        // What was held back goes before what came since, and only on its own session.
        let session = e.sv2.session;
        e.sv2.outbox.push(out[1].clone());
        e.upstream_out_again(session, vec![out[0].clone()]);
        e.upstream_out_again(session + 1, out.clone());
        let again = e.take_upstream_out();
        assert!(matches!(
            again[..],
            [Outgoing::Solution { .. }, Outgoing::Share { .. }]
        ));

        // Refused for another reason before it was sent: the same, and a failure as before.
        e.sv2.next_ms = 0;
        let (tpl, _) = (e.upstream_job_build(next.clone(), Some(next.prev_hash)))
            .unwrap()
            .unwrap();
        e.upstream_declared(tpl, Err("bad template".into()));
        assert_eq!((e.sv2.declared_tip, e.sv2.min_ntime), old);
    }

    /// A block's `PushSolution` takes the last place in the session's queue, and its share has to
    /// wait. Tried again it has no solution beside it, and is the block's still: it is not dropped
    /// for want of room, and both go out once, in their order.
    #[tokio::test]
    async fn a_blocks_share_left_behind_its_solution_goes_out_later() {
        use sv2_upstream::{test_session::TestSession, Flushed};
        let (mut e, job) = engine_with_upstream_job();
        let session = e.sv2.session;
        let mut s = TestSession::start(&job.template).await;
        let miner = SigningKey::from_seed("one-place-miner").pubkey();
        e.submit(miner, "w1", &grind_job_share(&job, true)).unwrap();
        let tag = *e.sv2.pending.keys().next().unwrap();
        s.fill(1);
        for _ in 0..3 {
            assert_eq!(e.upstream_flush(&s.h, session), Flushed::Held);
            assert!(matches!(
                e.sv2.outbox[..],
                [Outgoing::Share { is_block: true, .. }]
            ));
        }
        let h = s.h.clone();
        let said = s.drain(|| e.upstream_flush(&h, session)).await;
        // The mock session has no such job, and says so of each.
        assert!(
            matches!(said[..], [
                Sv2Event::SolutionNotPushed { job: 11, .. },
                Sv2Event::ShareDropped { job: 11, tag: t, .. },
            ] if t == tag),
            "{said:?}"
        );
        assert!(e.sv2.outbox.is_empty() && e.sv2.pending.contains_key(&tag));
        assert_eq!(e.metrics.upstream_pool_shares[5], 0, "none dropped");
    }

    /// A block is released while a job set on the next tip is refused for want of room. Whichever
    /// is first, the tip in force is the one the pool was told of, and the block is kept: a job
    /// set waits for one that is still to go.
    #[tokio::test]
    async fn a_block_released_while_a_job_set_is_refused_is_kept() {
        use sv2_upstream::{test_session, Flushed};
        let (mut e, job) = engine_with_upstream_job();
        let session = e.sv2.session;
        let old = (e.sv2.declared_tip, e.sv2.min_ntime);
        let s = test_session::TestSession::start(&job.template).await;
        s.fill(0);
        let mut next = job.template.clone();
        next.prev_hash = [0x77; 32];
        next.height += 1;
        let live = Some(next.prev_hash);

        // Nothing waits, so the set is built, and refused.
        let seq = e.state.next_template_id;
        let r = e.upstream_declare(&s.h, session, next.clone(), live);
        assert_eq!(r, Flushed::Sent);
        assert_eq!(e.state.next_template_id, seq + 1);
        assert!(e.sv2.declaring.is_none());
        assert_eq!((e.sv2.declared_tip, e.sv2.min_ntime), old);

        let e = std::sync::Mutex::new(e);
        for n in 0..50u32 {
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let (sv2_job, share) = (11, test_session::share(n));
                    let solution = Outgoing::Solution {
                        sv2_job,
                        share: share.clone(),
                    };
                    let share = Outgoing::Share {
                        sv2_job,
                        tag: 1_000 + u64::from(n),
                        share,
                        is_block: true,
                    };
                    start.wait();
                    e.lock().unwrap().release_deferred_sv2_dispatches(
                        job.template.prev_hash,
                        Some((session, solution)),
                        Some((session, share)),
                    );
                });
                start.wait();
                let r = (e.lock().unwrap()).upstream_declare(&s.h, session, next.clone(), live);
                assert_ne!(r, Flushed::Ended);
            });
            let mut e = e.lock().unwrap();
            assert!(matches!(
                e.sv2.outbox[..],
                [
                    Outgoing::Solution { .. },
                    Outgoing::Share { is_block: true, .. }
                ]
            ));
            // With the block there, none is built.
            let seq = e.state.next_template_id;
            let r = e.upstream_declare(&s.h, session, next.clone(), live);
            assert_eq!((r, e.state.next_template_id), (Flushed::Held, seq));
            assert!(e.sv2.declaring.is_none());
            assert_eq!((e.sv2.declared_tip, e.sv2.min_ntime), old);
            assert_eq!(e.take_upstream_out().len(), 2);
        }
        let e = e.into_inner().unwrap();
        assert_eq!(e.metrics.upstream_solutions_not_pushed, 0);
    }

    /// P-M8 + M1: `upstream_job_build` must not advance `declared_tip` when
    /// `build_job_set` fails (so active shares on the prior tip are not dropped
    /// as `stale-tip`), while still honoring `retry_secs` backoff on the failed
    /// tip and retrying immediately once `retry_secs` elapses or the tip moves.
    #[test]
    fn p_m8_upstream_job_build_failure_does_not_advance_declared_tip() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let chain = Arc::new(AcceptingTip::new(1));
        let mut e =
            split_auto::test_engine_on(clock.clone(), Default::default(), Some(chain.clone()));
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
        e.upstream_link_up(info).unwrap();

        let tip1 = [0x11; 32];
        let tip2 = [0x22; 32];
        let tip3 = [0x33; 32];
        e.sv2.declared_tip = Some(tip1);
        e.sv2.redeclare = false;

        let mut bad_tmpl = AcceptingTip::template(&chain);
        bad_tmpl.prev_hash = tip2;
        bad_tmpl.witness_commitment = None; // forces build_job_set to fail

        assert!(e.upstream_job_build(bad_tmpl.clone(), Some(tip2)).is_err());
        assert_eq!(
            e.sv2.declared_tip,
            Some(tip1),
            "failed build must leave declared_tip on previous tip"
        );
        assert!(
            !e.upstream_job_needed(tip2).unwrap(),
            "failed tip2 must honor retry_secs backoff immediately after build failure"
        );
        assert!(
            e.upstream_job_needed(tip3).unwrap(),
            "moving to a third tip3 must be due immediately even during tip2 backoff"
        );

        // Advance past default retry_secs (5s): tip2 becomes due again.
        clock.advance_ms(5_000);
        assert!(
            e.upstream_job_needed(tip2).unwrap(),
            "tip2 must be retried once retry_secs backoff elapses"
        );
        assert_eq!(e.sv2.declared_tip, Some(tip1));
    }
}
