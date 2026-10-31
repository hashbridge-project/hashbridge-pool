//! The hub share engine (spec §4, §5 "What the sidecar does per hub-share", §6).
//!
//! Ordering guarantees the spec requires:
//! - a snapshot is frozen and its root is in the coinbase *before* the job is issued;
//! - a share that clears Bitcoin's target goes to bitcoind first, then the sidecar;
//! - a share that clears the federation target goes to the sidecar *before* local
//!   accounting runs;
//! - payouts split each `V_s` by the snapshot that hub-share committed.
//!
//! Every accepted share and its receipt are committed to the SQLite store before
//! `submit` returns; if a write fails the hub stops accepting shares and issuing
//! jobs (fail-stop) rather than hand out receipts it did not persist.

use crate::api::ApiError;
use crate::chain::{ChainBackend, Template};
use crate::config::HubConfig;
use crate::sidecar::SidecarLink;
use crate::state::*;
use crate::store::{Meta, ShareWrite, Store};
use fed_sidecar::ipc::{Msg, PaidShare};
use fed_sidecar::payee;
use hubledger::btc::{self, Header, TxOut};
use hubledger::due::{miner_due, weighted_donation_bps};
use hubledger::keys::{address_miner_id, npub_encode, parse_pubkey};
use hubledger::merkle;
use hubledger::nostr::{kinds, Event};
use hubledger::scoring::{mul_q64, ScoreLedger};
use hubledger::target::{
    difficulty_from_target, from_compact, meets, normalize, share_weight, to_compact, U256,
};
use hubledger::types::{LedgerLeaf, Path, Receipt, Rescale, SnapshotHeader};
use hubledger::util::{now_ms, Key32};
use hubledger::{Hash32, SigningKey};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

pub const VERSION_ROLLING_MASK: u32 = 0x1fff_e000;
const JOBS_KEPT: usize = 8;
const RECEIPTS_IN_MINER_VIEW: usize = 100;
/// Rows deleted per retention step; one step runs per `tick`.
const PRUNE_BATCH: usize = 10_000;
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 86_400_000;

#[derive(Debug, Clone)]
pub struct Job {
    pub job_id: u64,
    pub template_id: u64,
    pub template: Template,
    pub snapshot_seq: u32,
    pub coinb1: Vec<u8>,
    pub coinb2: Vec<u8>,
    pub branch: Vec<Hash32>,
    pub fed_bits: u32,
    pub federated: bool,
    pub clean: bool,
    /// Set when the job came from the hub's P2Poolv2 node (ADR-005).
    pub upstream: Option<UpstreamJob>,
}

/// Where an upstream job came from: the node's job id and the extranonce1 it gave
/// the hub's session. The hub's miners fill the node's 8-byte extranonce2 with the
/// hub's extranonce1 (4) and their own extranonce2 (4).
#[derive(Debug, Clone)]
pub struct UpstreamJob {
    pub job_id: String,
    pub extranonce1: Vec<u8>,
    /// The node's coinbase carries this job's snapshot root (`"HBR1" || root` in
    /// the scriptSig). False for an unpatched node, or before it applied the root.
    pub root_committed: bool,
}

/// Tag before the hub ledger root in the scriptSig pool signature (ADR-005).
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

/// `mining.notify` parameters received from the upstream node.
#[derive(Debug, Clone, PartialEq)]
pub struct UpstreamNotify {
    pub job_id: String,
    pub prevhash: String,
    pub coinb1: String,
    pub coinb2: String,
    pub branch: Vec<String>,
    pub version: String,
    pub nbits: String,
    pub ntime: String,
    pub clean: bool,
}

/// A hub-share to forward to the upstream node as `mining.submit`.
#[derive(Debug, Clone, PartialEq)]
pub struct UpstreamSubmit {
    pub share_hash: Key32,
    pub job_id: String,
    /// The node's extranonce2: hub extranonce1 then miner extranonce2.
    pub extranonce2: Vec<u8>,
    pub ntime: u32,
    pub nonce: u32,
    pub version: u32,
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
    /// Targets the session will credit at, most preferred first (current, previous).
    pub targets: Vec<U256>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitError {
    JobNotFound,
    Duplicate,
    LowDifficulty,
    Invalid(String),
}

impl SubmitError {
    /// Stratum error code and message.
    pub fn stratum(&self) -> (i64, String) {
        match self {
            SubmitError::JobNotFound => (21, "Job not found".into()),
            SubmitError::Duplicate => (22, "Duplicate share".into()),
            SubmitError::LowDifficulty => (23, "Low difficulty share".into()),
            SubmitError::Invalid(m) => (20, m.clone()),
        }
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

/// Dedupe sets for one live job. A share for an evicted job is `JobNotFound`, so
/// these go when the job does; the store's UNIQUE keys back them up.
#[derive(Debug, Default)]
struct JobSeen {
    keys: HashSet<String>,
    hashes: HashSet<Key32>,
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
}

#[derive(Debug, Clone, Default)]
pub struct Metrics {
    pub shares_accepted: u64,
    pub shares_rejected: u64,
    pub receipts_issued: u64,
    pub hub_shares_sent: u64,
    pub hub_shares_rejected: u64,
    pub blocks_found: u64,
    pub stale_blocks: u64,
    pub snapshots_taken: u64,
    pub proof_requests: u64,
    pub sidecar_failures: u64,
    pub upstream_jobs: u64,
    /// Upstream jobs served without their snapshot root in the coinbase.
    pub upstream_uncommitted_jobs: u64,
    /// Upstream notifies held because their coinbase carried no hub root yet.
    pub upstream_held_jobs: u64,
    /// Federated blocks paid out from the node's window (ADR-005 step 3).
    pub upstream_window_payouts: u64,
    /// Sats paid to the hub for window shares it has no accepted hub-share for.
    pub upstream_unattributed_sats: u64,
    pub shares_pruned: u64,
    pub receipts_pruned: u64,
    pub snapshots_pruned: u64,
}

pub struct Engine {
    pub cfg: HubConfig,
    key: SigningKey,
    hub: Key32,
    payout_script: Vec<u8>,
    pub state: HubState,
    store: Store,
    /// Set when a store write failed; the hub then refuses shares and refreshes.
    pub storage_error: Option<String>,
    seen: BTreeMap<u64, JobSeen>,
    retention: Retention,
    chain: Arc<dyn ChainBackend>,
    sidecar: Option<Arc<dyn SidecarLink>>,
    jobs: BTreeMap<u64, Job>,
    next_job_id: u64,
    missed_refreshes: u32,
    pub standalone_fallback: bool,
    pub alerts: Vec<String>,
    /// Snapshots a payout named but the hub no longer has, alerted once each:
    /// a P2Poolv2 window pays the same shares block after block.
    missing_snapshots: HashSet<u32>,
    last_tip: Option<Hash32>,
    last_refresh_ms: u64,
    pub last_snapshot_ms: u64,
    pub last_hub_share_ms: u64,
    force_refresh: bool,
    share_counter: u64,
    pub metrics: Metrics,
    project_script: Option<Vec<u8>>,
    federation_id: Option<String>,
    started_ms: u64,
    /// Session target the upstream node set (`mining.set_difficulty`).
    upstream_target: Option<U256>,
    /// True while the upstream session is delivering jobs.
    pub upstream_live: bool,
    upstream_outbox: Vec<UpstreamSubmit>,
    /// Hub-shares sent upstream, awaiting the node's answer.
    upstream_pending: BTreeMap<Key32, HubShareRow>,
    /// Roots sent to the node, newest last: `(root, template_id, snapshot_seq)`.
    upstream_roots: std::collections::VecDeque<(Key32, u64, u32)>,
    upstream_root_ms: u64,
    upstream_root_tip: Option<Hash32>,
    /// Whether the node took `mining.set_pool_signature`; None until it answers.
    pub upstream_roots_supported: Option<bool>,
}

/// Ledger account of the project donation. All zeros is not a valid x-only key,
/// so it cannot collide with a miner.
pub const PROJECT_ACCOUNT: Key32 = Key32([0; 32]);

/// The miner the `phantom_miner` cheat credits; no one mines as it.
const PHANTOM_MINER: Key32 = Key32([0x50; 32]);

fn u32_hex(v: u32) -> String {
    format!("{v:08x}")
}

impl Engine {
    pub fn new(
        cfg: HubConfig,
        key: SigningKey,
        chain: Arc<dyn ChainBackend>,
        sidecar: Option<Arc<dyn SidecarLink>>,
        federation_params: Option<Msg>,
    ) -> anyhow::Result<Self> {
        cfg.validate()?;
        let payout_script = cfg.payout_script()?;
        let mut store = Store::open(
            cfg.storage.db_path.as_deref(),
            &cfg.storage.synchronous,
            key.pubkey(),
        )?;
        let (state, meta) = store.load(ScoreLedger::new(
            cfg.alpha_fp()?,
            cfg.ledger.rescale_log2_threshold,
        ))?;
        if let Some(db) = &cfg.storage.db_path {
            tracing::info!(
                db = %db,
                miners = state.miners.len(),
                next_snapshot_seq = state.next_snapshot_seq,
                next_receipt_seq = state.next_receipt_seq,
                "opened hub database"
            );
        }
        if state.ledger.alpha_fp != cfg.alpha_fp()? {
            tracing::warn!(
                stored = %state.ledger.alpha_fp,
                "ledger.alpha_fp differs from the database; keeping the stored value"
            );
        }
        let configured_project = cfg
            .identity
            .project_address
            .as_deref()
            .map(|a| btc::address_to_script(a, Some(&cfg.network.chain)))
            .transpose()?;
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
            _ => (configured_project, None),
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
        Ok(Self {
            hub: key.pubkey(),
            key,
            payout_script,
            state,
            store,
            storage_error: None,
            seen: BTreeMap::new(),
            retention: Retention::default(),
            chain,
            sidecar,
            jobs: BTreeMap::new(),
            next_job_id: meta.next_job_id,
            missed_refreshes: 0,
            standalone_fallback: false,
            alerts: Vec::new(),
            missing_snapshots: HashSet::new(),
            last_tip: None,
            last_refresh_ms: 0,
            last_snapshot_ms: 0,
            last_hub_share_ms: 0,
            force_refresh: false,
            share_counter: 0,
            metrics: Metrics::default(),
            project_script,
            federation_id,
            started_ms: now_ms(),
            upstream_target: None,
            upstream_live: false,
            upstream_outbox: Vec::new(),
            upstream_pending: BTreeMap::new(),
            upstream_roots: std::collections::VecDeque::new(),
            upstream_root_ms: 0,
            upstream_root_tip: None,
            upstream_roots_supported: None,
            cfg,
        })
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

    pub fn current_job(&self) -> Option<&Job> {
        self.jobs.values().next_back()
    }

    pub fn job(&self, id: u64) -> Option<&Job> {
        self.jobs.get(&id)
    }

    pub fn alert(&mut self, msg: String) {
        tracing::warn!("{msg}");
        self.alerts.push(msg);
        if self.alerts.len() > 100 {
            self.alerts.remove(0);
        }
    }

    /// Record a failed store write and stop the hub (see the module docs).
    fn storage_failed(&mut self, what: &str, e: anyhow::Error) {
        let msg = format!("storage write failed ({what}): {e:#}; hub stopped accepting shares");
        tracing::error!("{msg}");
        if self.storage_error.is_none() {
            self.storage_error = Some(msg.clone());
            self.alert(msg);
        }
    }

    fn check_store(&mut self, what: &str, r: anyhow::Result<()>) {
        if let Err(e) = r {
            self.storage_failed(what, e);
        }
    }

    fn meta(&self) -> Meta {
        Meta {
            next_template_id: self.state.next_template_id,
            next_receipt_seq: self.state.next_receipt_seq,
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
        }
    }

    /// The payee list a share committing snapshot `seq` carries (TDR 05 §4,
    /// audit check F1): each bound miner's part net of its donation and the hub
    /// fee, the project's donations as one payee, the largest `max_payees`
    /// kept. A leaf without a standard payout script stays with the hub's
    /// fallback output, and the hub pays it from its ledger.
    pub fn payee_list(&self, seq: u32) -> anyhow::Result<Vec<payee::Payee>> {
        let snap = self
            .state
            .snapshots
            .get(&seq)
            .ok_or_else(|| anyhow::anyhow!("snapshot {seq} is not held"))?;
        let chain = &self.cfg.network.chain;
        let leaves: Vec<payee::Leaf> = snap
            .leaves
            .iter()
            .filter(|l| {
                !l.payout_script.is_empty()
                    && l.payout_script.len() <= payee::MAX_SCRIPT_LEN
                    && btc::script_to_address(&l.payout_script, chain).is_ok()
            })
            .map(|l| payee::Leaf {
                script: l.payout_script.clone(),
                score: l.stored_score,
                donation_bps: self.miner_bps(&l.miner_npub),
            })
            .collect();
        let limits = payee::Limits::for_chain(chain);
        let mut list = payee::derive_list(
            &leaves,
            snap.header.total_stored,
            self.cfg.identity.fee_bps,
            self.project_script.as_deref(),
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

    fn miner_bps(&self, npub: &Key32) -> u16 {
        self.state
            .bindings
            .get(npub)
            .and_then(|b| b.active.as_ref())
            .and_then(|b| b.donation_bps)
            .unwrap_or(self.cfg.identity.donation_bps)
    }

    fn take_snapshot(&mut self, template_id: u64) -> anyhow::Result<SnapshotHeader> {
        let seq = self.state.next_snapshot_seq;
        self.state.next_snapshot_seq += 1;
        let mut leaves = Vec::new();
        let mut bps = Vec::new();
        for (npub, s) in &self.state.ledger.scores {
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
            leaves.push(LedgerLeaf {
                miner_npub: *npub,
                payout_script: script,
                stored_score: s.0,
            });
            bps.push((s.0, self.miner_bps(npub)));
        }
        let (_, root) = merkle::build(&mut leaves);
        let header = SnapshotHeader {
            hub_npub: self.hub,
            path: Path::Federation,
            snapshot_seq: seq,
            scale_gen: self.state.ledger.scale_gen,
            d_at_snapshot: self.state.ledger.d_fp,
            total_stored: self.state.ledger.total_stored,
            leaf_count: leaves.len() as u32,
            tree_root: Key32(root),
            donation_bps_committed: weighted_donation_bps(bps),
            taken_at_ms: now_ms(),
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
        if let Err(e) = self.store.put_snapshot(
            &stored,
            &self.state.ledger,
            self.state.next_snapshot_seq,
            meta,
        ) {
            self.storage_failed("snapshot", e);
            anyhow::bail!("snapshot {seq} not persisted");
        }
        self.state.snapshots.insert(seq, stored);
        self.metrics.snapshots_taken += 1;
        self.last_snapshot_ms = header.taken_at_ms;
        Ok(header)
    }

    /// Drop snapshots of evicted job sets from the memory cache. They stay in the
    /// store until the retention job prunes the unreferenced ones.
    fn evict_snapshots(&mut self) {
        let live: HashSet<u64> = self.jobs.values().map(|j| j.template_id).collect();
        let newest = self.state.next_snapshot_seq.saturating_sub(1);
        self.state
            .snapshots
            .retain(|seq, s| live.contains(&s.template_id) || *seq == newest);
    }

    /// Build a new job set: template, snapshot, coinbase spec. Returns `None` when the
    /// sidecar missed this refresh and the previous job keeps being served.
    pub fn refresh(&mut self) -> anyhow::Result<Option<JobNotify>> {
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        let template = self.chain.template()?;
        let clean = self.last_tip != Some(template.prev_hash);
        let template_id = self.state.next_template_id;
        self.state.next_template_id += 1;
        let header = self.take_snapshot(template_id)?;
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
                        && !self.jobs.is_empty()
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

        let mut all_outputs = outputs;
        all_outputs.push(TxOut {
            value: 0,
            script: btc::commitment_script(&commitment.0),
        });
        if let Some(wc) = &template.witness_commitment {
            all_outputs.push(TxOut {
                value: 0,
                script: wc.clone(),
            });
        }
        let (coinb1, coinb2) = btc::coinbase_parts(template.height, &all_outputs);
        let branch = btc::merkle_branch(&template.txids);
        let job_id = self.next_job_id;
        self.next_job_id += 1;
        let job = Job {
            job_id,
            template_id,
            snapshot_seq: header.snapshot_seq,
            template,
            coinb1,
            coinb2,
            branch,
            fed_bits,
            federated,
            clean,
            upstream: None,
        };
        self.last_tip = Some(job.template.prev_hash);
        let notify = Self::notify_for(&job);
        self.jobs.insert(job_id, job);
        while self.jobs.len() > JOBS_KEPT {
            let oldest = *self.jobs.keys().next().unwrap();
            self.jobs.remove(&oldest);
        }
        let first_live = self.jobs.keys().next().copied().unwrap_or(0);
        self.seen.retain(|id, _| *id >= first_live);
        self.evict_snapshots();
        self.last_refresh_ms = now_ms();
        self.force_refresh = false;
        self.persist();
        Ok(Some(notify))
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
        if self.upstream_live {
            return Ok(None);
        }
        let (_, tip) = self.chain.tip()?;
        let due = now_ms().saturating_sub(self.last_refresh_ms)
            >= self.cfg.bitcoind.template_refresh_secs * 1000;
        if self.jobs.is_empty() || Some(tip) != self.last_tip || due || self.force_refresh {
            return self.refresh();
        }
        Ok(None)
    }

    /// Whether the hub serves its node's work: a P2Poolv2 Stratum session
    /// (ADR-005) or a HashBridge node link (ADR-006).
    pub fn upstream_configured(&self) -> bool {
        self.cfg.sidecar.stratum_url.is_some() || self.cfg.sidecar.node_url.is_some()
    }

    pub fn upstream_set_target(&mut self, target: U256) {
        self.upstream_target = Some(target);
    }

    /// When a fresh root is due (first job, a new block, or the refresh interval),
    /// freeze a snapshot and return its sequence and the pool signature
    /// `"HBR1" || root` for the upstream link to send (`mining.set_pool_signature`,
    /// or `SetRoot` to a HashBridge node). The node's next work then carries it,
    /// and [`Self::upstream_job`] binds that job to the snapshot, so its root is
    /// in the coinbase before the job is issued.
    pub fn upstream_root_due(&mut self) -> anyhow::Result<Option<(u32, Vec<u8>)>> {
        if !self.upstream_live || self.upstream_roots_supported == Some(false) {
            return Ok(None);
        }
        let now = now_ms();
        let due = self.upstream_root_ms == 0
            || self.upstream_root_tip != self.last_tip
            || now.saturating_sub(self.upstream_root_ms)
                >= self.cfg.bitcoind.template_refresh_secs * 1000;
        if !due {
            return Ok(None);
        }
        let template_id = self.state.next_template_id;
        self.state.next_template_id += 1;
        let header = self.take_snapshot(template_id)?;
        let root = Key32(header.hub_ledger_root());
        self.upstream_roots
            .push_back((root, template_id, header.snapshot_seq));
        while self.upstream_roots.len() > 32 {
            self.upstream_roots.pop_front();
        }
        self.upstream_root_ms = now;
        self.upstream_root_tip = self.last_tip;
        self.persist();
        Ok(Some((
            header.snapshot_seq,
            [ROOT_TAG.as_slice(), &root.0].concat(),
        )))
    }

    /// The node's answer to `mining.set_pool_signature`.
    pub fn upstream_root_answer(&mut self, accepted: bool, reason: Option<String>) {
        if accepted {
            self.upstream_roots_supported = Some(true);
        } else if self.upstream_roots_supported != Some(false) {
            self.upstream_roots_supported = Some(false);
            self.alert(format!(
                "the node refused mining.set_pool_signature ({}): an unpatched P2Poolv2? \
                 Ledger roots are not committed and audit rule 3 will fail",
                reason.unwrap_or_default()
            ));
        }
    }

    /// Turn an upstream `mining.notify` into a job for the hub's miners. The job
    /// pays the snapshot whose root the node put in its coinbase.
    ///
    /// A notify without a known root (the node's configured signature, at the
    /// start of a session) is held, `Ok(None)`: a share on it would pay a
    /// snapshot it never committed, which audit rule 3 rightly fails. Miners keep
    /// their previous job until the node's coinbase carries a hub root. Only a
    /// node that refused `mining.set_pool_signature` gets such jobs issued; they
    /// pay the newest snapshot and are counted as uncommitted.
    pub fn upstream_job(
        &mut self,
        n: &UpstreamNotify,
        extranonce1: &[u8],
    ) -> anyhow::Result<Option<JobNotify>> {
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        let target = self
            .upstream_target
            .ok_or_else(|| anyhow::anyhow!("upstream sent work before a difficulty"))?;
        let hexu32 = |s: &str, what: &str| {
            u32::from_str_radix(s, 16).map_err(|_| anyhow::anyhow!("upstream {what} is not hex"))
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
            mintime: curtime.saturating_sub(3600),
            coinbase_value: 0,
            txids: vec![],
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
        let committed = root_in(&coinb2).and_then(|r| {
            self.upstream_roots
                .iter()
                .find(|(root, _, _)| *root == r)
                .map(|(_, t, s)| (*t, *s))
        });
        let root_committed = committed.is_some();
        if !root_committed && self.upstream_roots_supported != Some(false) {
            // Live, so the next driver tick sends the node a root.
            if !self.upstream_live {
                tracing::info!("upstream session live: waiting for the node to commit a hub root");
            }
            self.upstream_live = true;
            self.metrics.upstream_held_jobs += 1;
            tracing::debug!(
                root = ?root_in(&coinb2).map(|r| r.short()),
                known = self.upstream_roots.len(),
                "upstream job held"
            );
            return Ok(None);
        }
        let (template_id, snapshot_seq) =
            match committed.or_else(|| self.upstream_roots.back().map(|(_, t, s)| (*t, *s))) {
                Some(ids) => ids,
                None => {
                    let template_id = self.state.next_template_id;
                    self.state.next_template_id += 1;
                    (template_id, self.take_snapshot(template_id)?.snapshot_seq)
                }
            };
        if !root_committed {
            self.metrics.upstream_uncommitted_jobs += 1;
        }
        let clean = n.clean || self.last_tip != Some(template.prev_hash);
        let job_id = self.next_job_id;
        self.next_job_id += 1;
        let job = Job {
            job_id,
            template_id,
            snapshot_seq,
            template,
            coinb1,
            coinb2,
            branch,
            fed_bits: to_compact(target),
            federated: true,
            clean,
            upstream: Some(UpstreamJob {
                job_id: n.job_id.clone(),
                extranonce1: extranonce1.to_vec(),
                root_committed,
            }),
        };
        if !self.upstream_live {
            tracing::info!("upstream session live: serving the node's jobs");
        }
        self.upstream_live = true;
        self.standalone_fallback = false;
        self.metrics.upstream_jobs += 1;
        self.last_tip = Some(job.template.prev_hash);
        let notify = Self::notify_for(&job);
        self.jobs.insert(job_id, job);
        while self.jobs.len() > JOBS_KEPT {
            let oldest = *self.jobs.keys().next().unwrap();
            self.jobs.remove(&oldest);
        }
        let first_live = self.jobs.keys().next().copied().unwrap_or(0);
        self.seen.retain(|id, _| *id >= first_live);
        self.evict_snapshots();
        self.last_refresh_ms = now_ms();
        self.persist();
        Ok(Some(notify))
    }

    /// A HashBridge node accepted the link (ADR-006 step 3). It sends no work
    /// before it has a root, so the link is live now and the next driver tick
    /// freezes a snapshot and sends its root.
    pub fn upstream_link_up(&mut self) {
        self.upstream_live = true;
        self.upstream_roots_supported = Some(true);
        tracing::info!("node link up: sending the first ledger root");
    }

    /// The upstream session dropped: serve standalone jobs until it is back.
    pub fn upstream_down(&mut self, why: &str) {
        if self.upstream_live {
            self.alert(format!(
                "upstream node lost ({why}); falling back to standalone"
            ));
        }
        self.upstream_live = false;
        self.standalone_fallback = true;
        self.force_refresh = true;
        // A new session starts with the node's configured signature again.
        self.upstream_root_ms = 0;
        self.upstream_roots_supported = None;
        for (_, mut row) in std::mem::take(&mut self.upstream_pending) {
            row.accepted = Some(false);
            row.reason = Some(format!("upstream lost: {why}"));
            self.record_hub_share(row);
        }
    }

    /// Hub-shares queued for the upstream node, oldest first.
    pub fn take_upstream_submits(&mut self) -> Vec<UpstreamSubmit> {
        std::mem::take(&mut self.upstream_outbox)
    }

    /// The node's answer to a forwarded hub-share.
    pub fn upstream_ack(&mut self, share_hash: &Key32, accepted: bool, reason: Option<String>) {
        let Some(mut row) = self.upstream_pending.remove(share_hash) else {
            return;
        };
        row.accepted = Some(accepted);
        if accepted {
            // The node took the hub-share, so its snapshot is now referenced by
            // the sharechain (the sidecar's `SnapshotReferenced`): retention must
            // keep it, or the hub could not serve the root its coinbase committed.
            self.mark_referenced(row.snapshot_seq, share_hash);
        } else {
            self.metrics.hub_shares_rejected += 1;
            tracing::warn!(share = %share_hash.short(), ?reason, "upstream rejected hub-share");
        }
        row.reason = reason;
        self.record_hub_share(row);
    }

    fn mark_referenced(&mut self, snapshot_seq: u32, share_hash: &Key32) {
        if let Some(s) = self.state.snapshots.get_mut(&snapshot_seq) {
            s.referenced_by = Some(*share_hash);
        }
        let r = self.store.set_snapshot_referenced(snapshot_seq, share_hash);
        self.check_store("snapshot reference", r);
    }

    fn record_hub_share(&mut self, row: HubShareRow) {
        let r = self.store.put_hub_share(&row);
        self.check_store("hub-share", r);
        self.state.hub_shares.push(row);
    }

    /// Resolve a stratum username: `npub.worker` or `hex.worker`, then
    /// `address.worker` (ADR-006 §6), then `alias.worker`. An address must be
    /// on the hub's chain and pay a standard script a payee list can carry. No
    /// alias parses as an address ([`Engine::apply_binding`] refuses them).
    pub fn resolve_username(&self, user: &str) -> Result<Username, String> {
        let (id, worker) = match user.split_once('.') {
            Some((a, b)) => (a, b.to_string()),
            None => (user, "default".to_string()),
        };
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

    /// `mining.authorize`: resolve the username and, the first time an address
    /// mines, give it its implicit binding. Returns the miner id and worker.
    pub fn authorize(&mut self, user: &str) -> Result<(Key32, String), String> {
        let u = self.resolve_username(user)?;
        if let Some(script) = u.address_script {
            self.bind_address(u.miner, script)?;
        }
        Ok((u.miner, u.worker))
    }

    /// The implicit binding of an address miner (ADR-006 §6): active at once,
    /// the hub's default donation, public, and persisted like an event binding
    /// but without an event. Its id is the script's hash, so it never changes.
    fn bind_address(&mut self, miner: Key32, script: Vec<u8>) -> Result<(), String> {
        let st = self.state.bindings.get(&miner);
        if st.and_then(|b| b.active.as_ref()).is_some() {
            return Ok(());
        }
        if self.storage_error.is_some() {
            return Err("hub storage unavailable".into());
        }
        let now = now_ms();
        let b = Binding {
            event_id: miner.hex(),
            payout_script: script,
            donation_bps: None,
            alias: None,
            public: true,
            created_at: now / 1000,
            effective_block: self.chain.tip().map(|t| t.0).unwrap_or(0),
            raw_event: None,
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

    fn worker_key(npub: &Key32, worker: &str) -> String {
        format!("{}.{}", npub.hex(), worker)
    }

    pub fn note_rejected(&mut self, npub: &Key32, worker: &str, stale: bool) {
        self.metrics.shares_rejected += 1;
        let wkey = Self::worker_key(npub, worker);
        self.store.note_worker(&wkey);
        let w = self.state.workers.entry(wkey).or_default();
        if stale {
            w.stale += 1;
        } else {
            w.rejected += 1;
        }
    }

    pub fn submit(
        &mut self,
        npub: Key32,
        worker: &str,
        p: &SubmitParams,
    ) -> Result<Accepted, SubmitError> {
        let r = self.submit_inner(npub, worker, p);
        if let Err(e) = &r {
            self.note_rejected(&npub, worker, *e == SubmitError::JobNotFound);
        }
        r
    }

    fn submit_inner(
        &mut self,
        npub: Key32,
        worker: &str,
        p: &SubmitParams,
    ) -> Result<Accepted, SubmitError> {
        if self.storage_error.is_some() {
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
        let now_s = (now_ms() / 1000) as u32;
        if p.ntime < job.template.mintime || p.ntime > now_s + 7200 {
            return Err(SubmitError::Invalid("ntime out of range".into()));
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
        if self
            .seen
            .get(&p.job_id)
            .is_some_and(|s| s.keys.contains(&dedupe))
        {
            return Err(SubmitError::Duplicate);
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
        let credited = p
            .targets
            .iter()
            .map(|t| normalize(*t))
            .find(|t| meets(&hash, *t))
            .ok_or(SubmitError::LowDifficulty)?;
        if self.seen.values().any(|s| s.hashes.contains(&share_hash)) {
            return Err(SubmitError::Duplicate);
        }
        let credited_compact = to_compact(credited);
        let meets_bitcoin = meets(&hash, from_compact(job.template.bits));
        let meets_federation = meets(&hash, from_compact(job.fed_bits));

        // 1. A block goes to bitcoind first. Upstream jobs carry no transactions:
        // the node submits the block when the hub-share reaches it.
        let mut block_result = None;
        if meets_bitcoin && job.upstream.is_some() {
            tracing::info!(hash = %btc::display_hex(&hash), height = job.template.height, "block-level share forwarded to the node");
        } else if meets_bitcoin {
            let segwit = job.template.witness_commitment.is_some();
            let block = btc::block_bytes(&header, &coinbase, segwit, &job.template.txs);
            let res = match self.chain.submit_block(&block) {
                Ok(r) => r,
                Err(e) => Some(format!("submitblock failed: {e}")),
            };
            match &res {
                None => {
                    self.metrics.blocks_found += 1;
                    tracing::info!(hash = %btc::display_hex(&hash), height = job.template.height, "BLOCK FOUND");
                }
                // A valid block that lost a race to another on the same parent: stale, not an error.
                Some(r) if r.contains("inconclusive") || r.contains("duplicate") => {
                    self.metrics.stale_blocks += 1;
                    tracing::info!(hash = %btc::display_hex(&hash), "stale block ({r})");
                }
                Some(r) => self.alert(format!("block {} rejected: {r}", btc::display_hex(&hash))),
            }
            block_result = Some(res);
        }

        // 2. A hub-share goes to the federation before local accounting.
        if meets_federation {
            self.last_hub_share_ms = now_ms();
            let mut row = HubShareRow {
                share_hash,
                snapshot_seq: job.snapshot_seq,
                height: job.template.height,
                sent_ms: now_ms(),
                accepted: None,
                reason: None,
                block: meets_bitcoin && matches!(block_result, Some(None)),
            };
            if let Some(up) = &job.upstream {
                self.metrics.hub_shares_sent += 1;
                row.block = meets_bitcoin;
                let mut extranonce2 = p.extranonce1.clone();
                extranonce2.extend_from_slice(&p.extranonce2);
                self.upstream_outbox.push(UpstreamSubmit {
                    share_hash,
                    job_id: up.job_id.clone(),
                    extranonce2,
                    ntime: p.ntime,
                    nonce: p.nonce,
                    version: p.version,
                });
                self.upstream_pending.insert(share_hash, row.clone());
                // The node's API shows the share's header but not its coinbase:
                // keep both so auditors can read the committed root (/hubshare).
                let r = self.store.put_hub_share_proof(
                    &share_hash,
                    &header.to_bytes(),
                    &coinbase,
                    &job.branch,
                );
                self.check_store("hub-share proof", r);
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
            } else if row.block {
                // Standalone: the block is the hub-share; it pays this snapshot at maturity.
                row.accepted = Some(true);
                if let Some(s) = self.state.snapshots.get_mut(&job.snapshot_seq) {
                    s.referenced_by = Some(share_hash);
                }
                let r = self
                    .store
                    .set_snapshot_referenced(job.snapshot_seq, &share_hash);
                self.check_store("snapshot reference", r);
                let b = StandaloneBlock {
                    block_hash: share_hash,
                    height: job.template.height,
                    value: job.template.coinbase_value,
                    snapshot_seq: job.snapshot_seq,
                    paid: false,
                };
                let r = self.store.put_standalone_block(&b);
                self.check_store("standalone block", r);
                self.state.standalone_blocks.push(b);
            }
            if job.upstream.is_none() && (job.federated || row.block) {
                self.record_hub_share(row);
            }
        }

        // 3. Local accounting and the receipt.
        self.account(
            npub,
            worker,
            &job,
            p,
            share_hash,
            credited_compact,
            meets_federation,
            meets_bitcoin,
            dedupe,
        )?;
        let w = self
            .state
            .workers
            .entry(Self::worker_key(&npub, worker))
            .or_default();
        let diff = difficulty_from_target(hubledger::target::hash_value(&hash));
        if diff > w.best_share_diff {
            w.best_share_diff = diff;
        }
        Ok(Accepted {
            share_hash,
            credited_compact,
            meets_federation,
            meets_bitcoin,
            block_result,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn account(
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
        self.share_counter += 1;
        let now = now_ms();
        let mut weight = share_weight(compact);
        if self.cfg.cheats.undercount {
            weight = (weight / 2).max(1);
        }
        let drop = self.cfg.cheats.drop_share && self.share_counter % 4 == 0;
        // Before the real credit, so the miner's receipt is unchanged. At most
        // one of the two credits rescales: a rescale resets D.
        let phantom_rescale = if self.cfg.cheats.phantom_miner && !drop {
            self.state
                .ledger
                .credit(PHANTOM_MINER, weight.saturating_mul(3))
                .rescale
        } else {
            None
        };
        let outcome = if drop {
            self.state.ledger.preview(npub, weight)
        } else {
            self.state.ledger.credit(npub, weight)
        };
        let mut rescale = None;
        if let (Some(r), false) = (phantom_rescale.or(outcome.rescale), drop) {
            let mut ev = Rescale {
                hub_npub: self.hub,
                path: Path::Federation,
                scale_gen_old: r.scale_gen_old,
                scale_gen_new: r.scale_gen_new,
                factor_fp: r.factor_fp,
                at_snapshot_seq: self.state.next_snapshot_seq,
                sig: [0; 64],
            };
            ev.sign(&self.key);
            tracing::info!(scale_gen = r.scale_gen_new, "ledger rescaled");
            self.state.rescales.push(ev.clone());
            rescale = Some(ev);
        }
        let mut receipt = Receipt {
            hub_npub: self.hub,
            path: Path::Federation,
            miner_npub: npub,
            share_hash,
            local_target: compact,
            snapshot_seq: self.state.next_snapshot_seq.saturating_sub(1),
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
        let new_miner = if self.state.miners.contains_key(&npub) {
            None
        } else {
            Some(MinerRow {
                alias: None,
                first_seen_ms: now,
                last_seen_ms: now,
            })
        };
        let wkey = Self::worker_key(&npub, worker);
        let mut extranonce = p.extranonce1.clone();
        extranonce.extend_from_slice(&p.extranonce2);
        let write = ShareWrite {
            worker_key: &wkey,
            npub,
            worker,
            job_id: job.job_id,
            template_id: job.template_id,
            version: p.version,
            ntime: p.ntime,
            nonce: p.nonce,
            extranonce: &extranonce,
            share_hash,
            local_target: compact,
            weight,
            snapshot_seq: self.state.next_snapshot_seq.saturating_sub(1),
            meets_federation,
            meets_bitcoin,
            accepted_ms: now,
        };
        if let Err(e) = self.store.record_share(
            &write,
            &self.state.ledger,
            self.state.next_snapshot_seq,
            rescale.as_ref(),
            stored_receipt.as_ref(),
            new_miner.as_ref(),
        ) {
            self.storage_failed("share", e);
            return Err(SubmitError::Invalid("hub storage unavailable".into()));
        }
        if stored_receipt.is_some() {
            self.metrics.receipts_issued += 1;
        }
        self.metrics.shares_accepted += 1;
        let seen = self.seen.entry(job.job_id).or_default();
        seen.keys.insert(dedupe);
        seen.hashes.insert(share_hash);
        let m = self.state.miners.entry(npub).or_insert(MinerRow {
            alias: None,
            first_seen_ms: now,
            last_seen_ms: now,
        });
        m.last_seen_ms = now;
        let w = self.state.workers.entry(wkey).or_default();
        w.accepted += 1;
        w.last_share_ms = now;
        w.recent.push_back((now, share_weight(compact)));
        while w.recent.front().is_some_and(|(t, _)| now - t > 86_400_000) {
            w.recent.pop_front();
        }
        Ok(())
    }

    /// Process sidecar events, standalone maturity, binding activation and distribution.
    pub fn tick(&mut self) {
        if let Some(sc) = self.sidecar.clone() {
            for m in sc.poll() {
                match m {
                    Msg::SnapshotReferenced {
                        snapshot_seq,
                        share_hash,
                    } => self.mark_referenced(snapshot_seq, &share_hash),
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
        let tip_height = self.chain.tip().map(|t| t.0).unwrap_or(0);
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
        let maturity = self.cfg.wallet.coinbase_maturity;
        let ready: Vec<StandaloneBlock> = self
            .state
            .standalone_blocks
            .iter()
            .filter(|b| !b.paid && tip_height >= b.height + maturity)
            .cloned()
            .collect();
        for b in ready {
            let paid = [PaidShare {
                share_hash: b.block_hash,
                snapshot_seq: b.snapshot_seq,
                sats: b.value,
                paid_on_chain: vec![],
            }];
            self.apply_window_payout(b.block_hash, b.height, &paid, 0, b.value);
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
        self.distribute();
        self.run_retention(now_ms());
    }

    /// One step of the retention jobs (Reference schemas, "Retention jobs"). Hourly:
    /// shares past `retention_shares` that no hub-share references, and unreferenced
    /// snapshots of stale job sets. Daily: receipts `receipts_days_after_maturity`
    /// past the maturity of the block that paid them. Deletes are batched, one batch
    /// per tick, so the engine lock is never held for a long delete. `ledger_entries`,
    /// `distributions`, `window_payouts`, `rescales` and referenced snapshots are
    /// never deleted.
    pub fn run_retention(&mut self, now: u64) {
        if self.storage_error.is_some() {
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
            if ret.windows > 0 {
                // One decay window is 1/(1-alpha) shares; keep `windows` of them.
                let one = 1u128 << 64;
                let window = one / (one - self.state.ledger.alpha_fp).max(1);
                let depth = (window * ret.windows as u128).min(u64::MAX as u128) as u64;
                match self.store.share_time_at_depth(depth) {
                    Ok(Some(t)) => cutoff = cutoff.min(t),
                    Ok(None) => cutoff = 0,
                    Err(e) => tracing::warn!("retention: {e:#}"),
                }
            }
            if cutoff > 0 {
                self.retention.shares_before = Some(cutoff);
            }
            let min_live = self.jobs.values().map(|j| j.template_id).min();
            let newest = self.state.next_snapshot_seq.saturating_sub(1);
            if let Some(min_live) = min_live {
                match self.store.prune_snapshots(min_live, newest) {
                    Ok(n) => self.metrics.snapshots_pruned += n as u64,
                    Err(e) => tracing::warn!("retention (snapshots): {e:#}"),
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
        }
        if let Some(before) = self.retention.shares_before {
            match self.store.prune_shares(before, PRUNE_BATCH) {
                Ok(n) => {
                    self.metrics.shares_pruned += n as u64;
                    if n < PRUNE_BATCH {
                        self.retention.shares_before = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention (shares): {e:#}");
                    self.retention.shares_before = None;
                }
            }
        }
        if let Some((below, before)) = self.retention.receipts_below {
            match self.store.prune_receipts(below, before, PRUNE_BATCH) {
                Ok(n) => {
                    self.metrics.receipts_pruned += n as u64;
                    if n < PRUNE_BATCH {
                        self.retention.receipts_below = None;
                    }
                }
                Err(e) => {
                    tracing::warn!("retention (receipts): {e:#}");
                    self.retention.receipts_below = None;
                }
            }
        }
    }

    fn apply_window_payout(
        &mut self,
        block_hash: Key32,
        height: u32,
        paid: &[PaidShare],
        donation_sats: u64,
        total_sats: u64,
    ) {
        if self
            .state
            .window_payouts
            .iter()
            .any(|w| w.block_hash == block_hash)
        {
            return;
        }
        let now = now_ms();
        let fee_bps = self.cfg.identity.fee_bps;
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
        let mut entries = Vec::new();
        let mut scripts = Vec::new();
        for ((snapshot_seq, on_chain), sats) in by_snapshot {
            let p = PaidShare {
                share_hash: Key32::default(),
                snapshot_seq,
                sats,
                paid_on_chain: vec![],
            };
            // TDR 05 §4: what the coinbase paid from the share's list is not
            // credited again; folded and unlisted leaves are.
            let project_paid = self
                .project_script
                .as_ref()
                .is_some_and(|s| on_chain.contains(s));
            let Some(snap) = self.load_snapshot(p.snapshot_seq) else {
                if self.missing_snapshots.insert(p.snapshot_seq) {
                    self.alert(format!(
                        "WindowPayout references snapshot {} which is not retained; its part stays unpaid",
                        p.snapshot_seq
                    ));
                }
                continue;
            };
            for leaf in &snap.leaves {
                // ADR-004: the coinbase took no donation, so the miner's proportional
                // share is `base`; its own donation rate and then the hub fee come
                // off it here, and the donation is credited to the project account.
                let total = snap.header.total_stored;
                let base = miner_due(p.sats, leaf.stored_score, total, 0, 0, 0).gross;
                let due = miner_due(
                    p.sats,
                    leaf.stored_score,
                    total,
                    self.miner_bps(&leaf.miner_npub),
                    0,
                    fee_bps,
                );
                if base == 0 {
                    continue;
                }
                let donation = base - due.gross;
                let entry = |npub, kind, sats: i64| LedgerEntry {
                    npub,
                    kind,
                    sats,
                    block_hash: Some(block_hash),
                    snapshot_seq: Some(p.snapshot_seq),
                    txid: None,
                    created_ms: now,
                };
                if donation > 0 && !project_paid {
                    entries.push(entry(PROJECT_ACCOUNT, EntryKind::Donation, donation as i64));
                }
                if on_chain.contains(&leaf.payout_script) {
                    scripts.push((leaf.miner_npub, leaf.payout_script.clone()));
                    continue;
                }
                entries.push(entry(leaf.miner_npub, EntryKind::Credit, base as i64));
                if donation > 0 {
                    entries.push(entry(
                        leaf.miner_npub,
                        EntryKind::Donation,
                        -(donation as i64),
                    ));
                }
                if due.fee > 0 {
                    entries.push(LedgerEntry {
                        npub: leaf.miner_npub,
                        kind: EntryKind::HubFee,
                        sats: -(due.fee as i64),
                        block_hash: Some(block_hash),
                        snapshot_seq: Some(p.snapshot_seq),
                        txid: None,
                        created_ms: now,
                    });
                }
                scripts.push((leaf.miner_npub, leaf.payout_script.clone()));
            }
        }
        tracing::info!(block = %block_hash.short(), sats = paid.iter().map(|p| p.sats).sum::<u64>(), "window payout received");
        let row = WindowPayoutRow {
            block_hash,
            height,
            total_sats,
            donation_sats,
            received_ms: now,
            shares: rows,
        };
        let r = self.store.put_window_payout(&row, &entries, &scripts);
        self.check_store("window payout", r);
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
    pub fn apply_upstream_payout(
        &mut self,
        block_hash: Key32,
        height: u32,
        att: &fed_sidecar::p2pool::Attribution,
    ) {
        if self.window_paid(&block_hash) {
            return;
        }
        let ours: HashMap<Key32, u32> = self
            .state
            .hub_shares
            .iter()
            .filter(|r| r.accepted == Some(true))
            .map(|r| (r.share_hash, r.snapshot_seq))
            .collect();
        let mut paid = Vec::new();
        let mut unattributed = 0u64;
        for (share_hash, sats) in &att.parts {
            match ours.get(share_hash) {
                Some(seq) => paid.push(PaidShare {
                    share_hash: *share_hash,
                    snapshot_seq: *seq,
                    sats: *sats,
                    paid_on_chain: att.listed_paid.get(share_hash).cloned().unwrap_or_default(),
                }),
                None => unattributed += sats,
            }
        }
        if unattributed > 0 {
            self.metrics.upstream_unattributed_sats += unattributed;
            self.alert(format!(
                "block {} paid {unattributed} of {} sats for shares with no accepted hub-share",
                block_hash.short(),
                att.hub_sats
            ));
        }
        self.metrics.upstream_window_payouts += 1;
        self.apply_window_payout(block_hash, height, &paid, 0, att.hub_sats);
    }

    /// Whether a payout for `block_hash` is already recorded.
    pub fn window_paid(&self, block_hash: &Key32) -> bool {
        self.state
            .window_payouts
            .iter()
            .any(|w| &w.block_hash == block_hash)
    }

    /// The chain backend, for readers that run outside the engine lock.
    pub fn chain(&self) -> Arc<dyn ChainBackend> {
        self.chain.clone()
    }

    /// Mode A: pay every miner whose balance crossed the published minimum, or every
    /// balance above dust when the distribution interval has elapsed.
    pub fn distribute(&mut self) {
        let now = now_ms();
        let interval_ms = (self.cfg.wallet.distribution_interval_days * 86_400_000.0) as u64;
        let interval_due = now.saturating_sub(self.state.last_distribution_ms) >= interval_ms;
        let mut outs = Vec::new();
        for (npub, script) in &self.state.pay_scripts {
            if script.0.is_empty() {
                continue; // unbound: credited, not paid
            }
            let bal = self.state.balance(npub);
            let bal_u = bal.max(0) as u64;
            if bal_u > 0
                && bal_u >= self.cfg.wallet.dust_sats
                && (bal_u >= self.cfg.wallet.distribution_min_sats || interval_due)
            {
                outs.push((*npub, script.0.clone(), bal_u));
            }
        }
        if outs.is_empty() {
            return;
        }
        let txouts: Vec<TxOut> = outs
            .iter()
            .map(|(_, s, v)| TxOut {
                value: if self.cfg.cheats.underpay {
                    v * 9 / 10
                } else {
                    *v
                },
                script: s.clone(),
            })
            .collect();
        match self.chain.send_payments(&self.payout_script, &txouts) {
            Ok(txid) => {
                let txid = Key32(txid);
                let mut d_outs = Vec::new();
                let mut entries = Vec::new();
                for (i, ((npub, script, bal), o)) in outs.iter().zip(&txouts).enumerate() {
                    entries.push(LedgerEntry {
                        npub: *npub,
                        kind: EntryKind::Payout,
                        sats: -(*bal as i64),
                        block_hash: None,
                        snapshot_seq: None,
                        txid: Some(txid),
                        created_ms: now,
                    });
                    d_outs.push(DistributionOutput {
                        vout: i as u32,
                        npub: *npub,
                        script: script.clone(),
                        sats: o.value,
                    });
                }
                tracing::info!(txid = %txid.short(), outputs = d_outs.len(), "distribution sent");
                let d = Distribution {
                    txid,
                    created_ms: now,
                    outputs: d_outs,
                };
                self.state.last_distribution_ms = now;
                let meta = self.meta();
                let r = self.store.put_distribution(&d, &entries, meta);
                self.check_store("distribution", r);
                self.state.distributions.push(d);
                self.state.push_entries(entries);
            }
            Err(e) => self.alert(format!("distribution failed: {e}")),
        }
    }

    /// Validate and apply a 38380 payout-binding event (from a relay or POST /binding).
    pub fn apply_binding(&mut self, ev: &Event) -> Result<(), String> {
        if ev.kind != kinds::PAYOUT_BINDING {
            return Err(format!("expected kind {}", kinds::PAYOUT_BINDING));
        }
        if !ev.verify() {
            return Err("bad event id or signature".into());
        }
        let npub = parse_pubkey(&ev.pubkey).map_err(|e| e.to_string())?;
        match ev.tag("d") {
            Some("any") => {}
            Some(d) if parse_pubkey(d).ok() == Some(self.hub) => {}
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
        let tip = self.chain.tip().map(|t| t.0).unwrap_or(0);
        let script_changes = existing
            .active
            .as_ref()
            .is_some_and(|a| a.payout_script != script);
        let effective_block = if script_changes {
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
        };
        if let Some(a) = &alias {
            self.state.aliases.retain(|k, v| !(*v == npub && k != a));
            self.state.aliases.insert(a.clone(), npub);
        }
        let now = now_ms();
        let m = self.state.miners.entry(npub).or_insert(MinerRow {
            alias: None,
            first_seen_ms: now,
            last_seen_ms: now,
        });
        m.alias = alias;
        let miner = m.clone();
        let st = self.state.bindings.entry(npub).or_default();
        if script_changes {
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
        Ok(())
    }

    // ---- API bodies (spec §9, Reference schemas "API schemas") ----

    pub fn hub_body(&self) -> Value {
        let stratum_fed = self
            .cfg
            .stratum
            .iter()
            .find(|s| s.path == "federation")
            .map(|s| s.listen.clone());
        json!({
            "npub": npub_encode(&self.hub),
            "pubkey": self.hub.hex(),
            "chain": self.cfg.network.chain,
            "mode": if self.sidecar.is_some() && !self.standalone_fallback { "federated" } else { "standalone" },
            "federation_id": self.federation_id,
            "params_hash": self.federation_id,
            "api_version": hubledger::canon::API_VERSION,
            "software_version": env!("CARGO_PKG_VERSION"),
            "fee_bps": self.cfg.identity.fee_bps,
            "donation_bps": self.cfg.identity.donation_bps,
            "project_script": self.project_script.as_ref().map(hex::encode),
            "project_address": self.project_script.as_ref().and_then(|s| btc::script_to_address(s, &self.cfg.network.chain).ok()),
            "donation_owed_sats": self.state.balance(&PROJECT_ACCOUNT).max(0),
            "payout_mode": "A",
            "payout_script": hex::encode(&self.payout_script),
            "distribution": {
                "interval_days": self.cfg.wallet.distribution_interval_days,
                "min_sats": self.cfg.wallet.distribution_min_sats,
                "dust_sats": self.cfg.wallet.dust_sats,
            },
            "coinbase_maturity": self.cfg.wallet.coinbase_maturity,
            "payout_change_delay_blocks": self.cfg.identity.payout_change_delay_blocks,
            "template_source": "gbt",
            "template_policy": { "node": "core", "options": {} },
            "stratum": { "federation": stratum_fed, "upstream": null },
            "upstream_pool": null,
            "relays": self.cfg.identity.relays,
            "seeds": [],
            "mint_url": null,
            "receipts_retention_days": self.cfg.storage.receipts_days_after_maturity,
            "alpha_fp": self.state.ledger.alpha_fp.to_string(),
            "rescale_log2_threshold": self.state.ledger.rescale_log2_threshold,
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

    pub fn receipts_body(&self, npub: &Key32, since: u64, limit: usize) -> Value {
        let limit = limit.clamp(1, 1000);
        let mut page = self
            .store
            .receipts_after(npub, since, limit + 1)
            .unwrap_or_else(|e| {
                tracing::error!("reading receipts: {e:#}");
                vec![]
            });
        let more = page.len() > limit;
        page.truncate(limit);
        json!({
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

    pub fn ledger_body(&self, seq: u32) -> Result<Value, ApiError> {
        let s = self.snapshot(seq)?;
        let h = self.served_header(&s);
        Ok(json!({
            "header": h,
            "header_hex": hex::encode(h.to_bytes()),
            "hub_ledger_root": hex::encode(h.hub_ledger_root()),
            "referenced_by": s.referenced_by,
            "donation_bps_committed": h.donation_bps_committed,
        }))
    }

    /// A snapshot from the memory cache or the store.
    fn load_snapshot(&self, seq: u32) -> Option<StoredSnapshot> {
        if let Some(s) = self.state.snapshots.get(&seq) {
            return Some(s.clone());
        }
        self.store.snapshot(seq).unwrap_or_else(|e| {
            tracing::error!("reading snapshot {seq}: {e:#}");
            None
        })
    }

    fn snapshot(&self, seq: u32) -> Result<StoredSnapshot, ApiError> {
        match self.load_snapshot(seq) {
            Some(s) => Ok(s),
            None if seq > 0 && seq < self.state.next_snapshot_seq => {
                Err(ApiError::Gone(format!("snapshot {seq} was pruned")))
            }
            None => Err(ApiError::NotFound(format!(
                "no snapshot {seq} on path federation"
            ))),
        }
    }

    pub fn proof_body(&mut self, seq: u32, npub: &Key32) -> Result<Value, ApiError> {
        self.metrics.proof_requests += 1;
        let s = self.snapshot(seq)?;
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
            "snapshot_seq": seq,
            "leaf": leaf,
            "leaf_hex": hex::encode(leaf.to_bytes()),
            "path": path,
            "tree_root": h.tree_root,
            "header_hex": hex::encode(h.to_bytes()),
        }))
    }

    pub fn rescales_body(&self) -> Value {
        json!({
            "rescales": self.state.rescales.iter().map(|r| json!({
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
            return Ok(json!({
                "block_hash": w.block_hash,
                "height": w.height,
                "total_sats": w.total_sats,
                "donation_sats": w.donation_sats,
                "matured": true,
                "shares": w.shares.iter().map(|s| json!({"share_hash": s.share_hash, "snapshot_seq": s.snapshot_seq, "sats": s.sats})).collect::<Vec<_>>(),
            }));
        }
        // A standalone block before maturity: the block is the hub-share and names
        // the snapshot its coinbase committed, so auditors can check it right away.
        let b = self
            .state
            .standalone_blocks
            .iter()
            .find(|b| &b.block_hash == block)
            .ok_or_else(|| ApiError::NotFound("no payout for that block".into()))?;
        Ok(json!({
            "block_hash": b.block_hash,
            "height": b.height,
            "total_sats": b.value,
            "donation_sats": 0,
            "matured": false,
            "shares": [{"share_hash": b.block_hash, "snapshot_seq": b.snapshot_seq, "sats": b.value}],
        }))
    }

    /// A hub-share sent to the P2Poolv2 node: the snapshot it committed, and the
    /// header, coinbase and merkle branch that prove the commitment.
    pub fn hubshare_body(&self, share: &Key32) -> Result<Value, ApiError> {
        let row = self
            .state
            .hub_shares
            .iter()
            .find(|r| &r.share_hash == share)
            .or_else(|| self.upstream_pending.get(share))
            .ok_or_else(|| ApiError::NotFound("no hub-share with that hash".into()))?;
        let (header, coinbase, branch) = self
            .store
            .hub_share_proof(share)
            .map_err(|e| ApiError::Internal(format!("{e:#}")))?
            .ok_or_else(|| ApiError::NotFound("no proof kept for that hub-share".into()))?;
        Ok(json!({
            "share_hash": row.share_hash,
            "snapshot_seq": row.snapshot_seq,
            "accepted": row.accepted,
            "header_hex": hex::encode(header),
            "coinbase_hex": hex::encode(coinbase),
            "branch": branch.iter().map(hex::encode).collect::<Vec<_>>(),
        }))
    }

    pub fn is_public_miner(&self, npub: &Key32) -> bool {
        self.state
            .bindings
            .get(npub)
            .and_then(|b| b.active.as_ref())
            .is_some_and(|b| b.public)
    }

    pub fn miner_body(&self, npub: &Key32) -> Value {
        let now = now_ms();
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
        let stored = self.state.ledger.stored(npub);
        let total = self.state.ledger.total_stored;
        let workers: Vec<Value> = self
            .state
            .workers
            .iter()
            .filter(|(k, _)| k.starts_with(&npub.hex()))
            .map(|(k, w)| {
                let name = k.split_once('.').map(|x| x.1).unwrap_or("");
                let rate = |secs: u64| {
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
                json!({
                    "name": name,
                    "path": "federation",
                    "online": now.saturating_sub(w.last_share_ms) <= expected.max(60_000),
                    "last_share_ms": w.last_share_ms,
                    "hashrate_5m": rate(300),
                    "hashrate_1h": rate(3600),
                    "hashrate_24h": rate(86_400),
                    "hashrate_is_estimate": true,
                    "accepted": w.accepted,
                    "stale": w.stale,
                    "rejected": w.rejected,
                    "best_share_diff": w.best_share_diff,
                })
            })
            .collect();
        let mut by_block: BTreeMap<String, i64> = BTreeMap::new();
        for e in self.state.ledger_entries.iter().filter(|e| &e.npub == npub) {
            if let Some(b) = e.block_hash {
                *by_block.entry(b.hex()).or_default() += e.sats;
            }
        }
        let payouts: Vec<Value> = self
            .state
            .distributions
            .iter()
            .flat_map(|d| d.outputs.iter().filter(|o| &o.npub == npub).map(move |o| json!({"txid": d.txid, "vout": o.vout, "sats": o.sats, "confirmed_height": null})))
            .collect();
        let recent: Vec<Value> = self
            .store
            .receipts_recent(npub, RECEIPTS_IN_MINER_VIEW)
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
                "federation": {
                    "stored_score": stored.to_string(),
                    "real_score": mul_q64(stored, self.state.ledger.d_fp).to_string(),
                    "share_of_hub_ppm": if total == 0 { 0 } else { (U256::from(stored) * U256::from(1_000_000u64) / U256::from(total)).low_u64() },
                    "snapshot_seq": self.state.next_snapshot_seq.saturating_sub(1),
                    "scale_gen": self.state.ledger.scale_gen,
                },
                "upstream": null,
            },
            "workers": workers,
            "balance": {
                "pending_sats": self.state.balance(npub),
                "by_block": by_block.into_iter().map(|(b, s)| json!({"block_hash": b, "path": "federation", "sats": s, "matured": true})).collect::<Vec<_>>(),
            },
            "payouts": payouts,
            "receipts_recent": recent,
            "audit": { "last_run_ms": null, "rules": {} },
        })
    }

    pub fn health_body(&self) -> Value {
        let tip = self.chain.tip().ok();
        json!({
            "ok": tip.is_some() && !self.jobs.is_empty() && self.storage_error.is_none(),
            "bitcoind": { "reachable": tip.is_some(), "height": tip.map(|t| t.0) },
            "sidecar": { "configured": self.sidecar.is_some(), "standalone_fallback": self.standalone_fallback, "missed_refreshes": self.missed_refreshes },
            "last_snapshot_ms": self.last_snapshot_ms,
            "last_hub_share_ms": self.last_hub_share_ms,
            "uptime_ms": now_ms() - self.started_ms,
            "alerts": self.alerts.iter().rev().take(10).collect::<Vec<_>>(),
        })
    }

    pub fn metrics_text(&self) -> String {
        let m = &self.metrics;
        let lag = now_ms().saturating_sub(self.last_snapshot_ms) as f64 / 1000.0;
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
             # TYPE hb_upstream_jobs_total counter\nhb_upstream_jobs_total {}\n\
             # TYPE hb_upstream_live gauge\nhb_upstream_live {}\n\
             # TYPE hb_upstream_uncommitted_jobs_total counter\nhb_upstream_uncommitted_jobs_total {}\n\
             # TYPE hb_upstream_held_jobs_total counter\nhb_upstream_held_jobs_total {}\n\
             # TYPE hb_upstream_window_payouts_total counter\nhb_upstream_window_payouts_total {}\n\
             # TYPE hb_upstream_unattributed_sats_total counter\nhb_upstream_unattributed_sats_total {}\n\
             # TYPE hb_stale_blocks_total counter\nhb_stale_blocks_total {}\n\
             # TYPE hb_snapshot_age_seconds gauge\nhb_snapshot_age_seconds {lag}\n\
             # TYPE hb_standalone_fallback gauge\nhb_standalone_fallback {}\n\
             # TYPE hb_miners gauge\nhb_miners {}\n",
            m.shares_accepted,
            m.shares_rejected,
            m.receipts_issued,
            m.hub_shares_sent,
            m.hub_shares_rejected,
            m.blocks_found,
            m.snapshots_taken,
            m.proof_requests,
            m.sidecar_failures,
            m.upstream_jobs,
            self.upstream_live as u8,
            m.upstream_uncommitted_jobs,
            m.upstream_held_jobs,
            m.upstream_window_payouts,
            m.upstream_unattributed_sats,
            m.stale_blocks,
            self.standalone_fallback as u8,
            self.state.miners.len(),
        )
    }
}
