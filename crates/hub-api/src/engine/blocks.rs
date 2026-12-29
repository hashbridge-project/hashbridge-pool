//! Found blocks on their way to `bitcoind` (ADR-0010, amendment 62).
//!
//! A block a miner finds on a job the hub assembled is written to `pending_blocks` in the
//! transaction that credits its share, then submitted off the engine's lock
//! ([`crate::stratum::run_block_submitter`]) until `bitcoind` answers for it or the chain
//! has moved past its parent; a restart goes on from the table. What goes downstream for it
//! (`HubShareFound`, `PushSolution`, the pool's share) waits for the first submission to
//! return, and no longer than [`ATTEMPT1_RELEASE_TIMEOUT_MS`] from the call.

use super::*;
use crate::store::PendingBlockState;
use std::time::Duration;

/// The longest a block's downstream dispatches wait for `bitcoind`'s first answer once
/// `submitblock` is called for it. They never go before that call.
pub const ATTEMPT1_RELEASE_TIMEOUT_MS: u64 = 500;

/// Blocks still to be answered for past this many bytes hold new jobs back: `bitcoind` has
/// been away for hundreds of blocks, and each one more fills the disk the ledger is on.
const PENDING_BLOCKS_WATERMARK: u64 = 512 << 20;

/// A found Bitcoin block waiting for the off-lock submitter.
pub struct PendingBlockSubmit {
    pub block_hash: Key32,
    pub prev_hash: Hash32,
    pub height: u32,
    pub value: u64,
    pub job_id: u64,
    pub snapshot_seq: u32,
    pub path: Path,
    pub federated: bool,
    /// Its coinbase pays the upstream pool: a custom job's.
    pub pool_job: bool,
    /// The share was stale: the block is submitted and nobody is credited.
    pub submit_only: bool,
    /// Its row is in `pending_blocks`. One that is not is in memory only: the database had
    /// failed.
    pub saved: bool,
    pub created_ms: u64,
    /// Empty when only the row has it.
    pub raw_block: Vec<u8>,
    /// Released once the first submission returned, or the cap passed.
    pub deferred_sv2_solution: Option<(u64, Outgoing)>,
    pub deferred_sv2_pool_share: Option<(u64, Outgoing)>,
    pub deferred_account_sv2: Option<(Key32, u64, Vec<crate::accounts::AccountOutgoing>)>,
    pub deferred_sidecar: Option<(Arc<dyn SidecarLink>, Msg, HubShareRow)>,
}

/// What a row keeps of a block beside its columns. A dispatch itself is not replayed: it names
/// a session's channel or a sidecar's job, and neither outlives the hub's process.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct RowExtra {
    value: u64,
    federated: bool,
    pool_job: bool,
    dispatches: Vec<String>,
}

impl PendingBlockSubmit {
    /// Its row in `pending_blocks`.
    pub fn row(&self) -> PendingBlockRow {
        let mut dispatches = Vec::new();
        if let Some((session, _)) = &self.deferred_sv2_solution {
            dispatches.push(format!("push_solution session {session}"));
        }
        if let Some((session, _)) = &self.deferred_sv2_pool_share {
            dispatches.push(format!("pool_share session {session}"));
        }
        if let Some((account, session, items)) = &self.deferred_account_sv2 {
            dispatches.push(format!(
                "account {} session {session} items {}",
                account.hex(),
                items.len()
            ));
        }
        if self.deferred_sidecar.is_some() {
            dispatches.push(HUB_SHARE.into());
        }
        let extra = RowExtra {
            value: self.value,
            federated: self.federated,
            pool_job: self.pool_job,
            dispatches,
        };
        PendingBlockRow {
            block_hash: self.block_hash,
            prev_hash: Key32(self.prev_hash),
            height: self.height,
            path: self.path,
            job_id: self.job_id,
            snapshot_seq: self.snapshot_seq,
            raw_block: self.raw_block.clone(),
            dispatches: serde_json::to_string(&extra).unwrap_or_default(),
            submit_only: self.submit_only,
            released: false,
            created_ms: self.created_ms,
        }
    }

    fn deferred(&self) -> bool {
        self.deferred_sv2_solution.is_some()
            || self.deferred_sv2_pool_share.is_some()
            || self.deferred_account_sv2.is_some()
            || self.deferred_sidecar.is_some()
    }
}

/// The dispatch to the federation, in a row.
const HUB_SHARE: &str = "hub_share_found";

impl Engine {
    /// The most queued blocks whose bytes are held in memory; the database has the rest.
    pub const MAX_PENDING_BLOCKS: usize = 32;

    /// Submit blocks off the lock from now on (`stratum::run_driver`), beginning with those the
    /// hub was still submitting when it stopped.
    pub fn enable_async_block_submit(&mut self) {
        if std::mem::replace(&mut self.async_block_submit, true) {
            return;
        }
        let rows = match self.store.queued_blocks() {
            Ok(r) => r,
            Err(e) => return self.storage_failed("pending blocks", e),
        };
        if rows.is_empty() {
            return;
        }
        self.alert(format!(
            "{} blocks were still to be answered for when the hub stopped: submitting them again",
            rows.len()
        ));
        for r in rows {
            let extra: RowExtra = serde_json::from_str(&r.dispatches).unwrap_or_default();
            if !r.released {
                let done = self.store.pending_block_released(&r.block_hash, self.now());
                self.check_store("pending block", done);
                if extra.dispatches.iter().any(|d| d == HUB_SHARE) {
                    self.record_hub_share(HubShareRow {
                        share_hash: r.block_hash,
                        snapshot_seq: r.snapshot_seq,
                        height: r.height,
                        sent_ms: r.created_ms,
                        accepted: Some(false),
                        reason: Some("the hub stopped before it was sent".into()),
                        block: true,
                    });
                }
            }
            self.enqueue_pending_block(PendingBlockSubmit {
                block_hash: r.block_hash,
                prev_hash: r.prev_hash.0,
                height: r.height,
                value: extra.value,
                job_id: r.job_id,
                snapshot_seq: r.snapshot_seq,
                path: r.path,
                federated: extra.federated,
                pool_job: extra.pool_job,
                submit_only: r.submit_only,
                saved: true,
                created_ms: r.created_ms,
                raw_block: Vec::new(),
                deferred_sv2_solution: None,
                deferred_sv2_pool_share: None,
                deferred_account_sv2: None,
                deferred_sidecar: None,
            });
        }
    }

    pub fn block_submit_wake(&self) -> std::sync::Arc<tokio::sync::Notify> {
        self.block_submit_wake.clone()
    }

    pub fn block_submit_stop(&self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        self.block_submit_stop.clone()
    }

    /// Signal all off-lock block retry tasks to stop cleanly during hub shutdown (R3).
    pub fn stop_block_submitter(&self) {
        self.block_submit_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.block_submit_wake.notify_waiters();
    }

    /// The rows of the stale blocks a batch found; one already on record is left out.
    pub(super) fn stale_rows(&self, stale: &[PendingBlockSubmit]) -> Vec<PendingBlockRow> {
        stale
            .iter()
            .map(|b| PendingBlockRow {
                submit_only: true,
                ..b.row()
            })
            .collect()
    }

    /// Record stale blocks found in a batch with no share to credit, and submit them.
    pub(super) fn commit_stale_blocks(&mut self, stale: Vec<PendingBlockSubmit>) {
        if stale.is_empty() {
            return;
        }
        let rows = self.stale_rows(&stale);
        if self.storage_error.is_none() {
            match self.store.put_pending_blocks(&rows) {
                Ok(()) => {
                    for mut b in stale {
                        b.submit_only = true;
                        self.enqueue_saved(b);
                    }
                    return;
                }
                Err(e) => self.storage_failed("pending block", e),
            }
        }
        self.enqueue_unsaved(stale);
    }

    /// Queue a block whose row is written. One found again on the same stale work is not
    /// submitted a second time.
    pub(super) fn enqueue_saved(&mut self, mut b: PendingBlockSubmit) {
        let queued = match self.store.pending_block_state(&b.block_hash) {
            Ok(Some((state, _))) => state == "queued",
            _ => true,
        };
        if queued {
            b.saved = true;
            self.enqueue_pending_block(b);
        }
    }

    /// The database could not take these blocks, and nothing else is accounted: they are
    /// submitted all the same, from memory, and what waits for that goes out after it: a custom
    /// job's block is the pool's to pay for, whatever the hub can write down.
    pub(super) fn enqueue_unsaved(&mut self, blocks: impl IntoIterator<Item = PendingBlockSubmit>) {
        for mut b in blocks {
            b.saved = false;
            tracing::error!(
                block = %btc::display_hex(&b.block_hash.0),
                height = b.height,
                "submitting a block the database could not record"
            );
            self.enqueue_pending_block(b);
        }
    }

    /// The hub has stopped accounting, and a share still comes in: if it is a block it is
    /// submitted, by whoever has its transactions: `bitcoind` where the hub assembled the job, and
    /// after it the JDS and the pool of a custom job; the node or the SV1 pool where they did.
    pub(super) fn emergency_block(&mut self, p: &SubmitParams) {
        let Some(job) = self.jobs.get(&p.job_id).cloned() else {
            return;
        };
        let (lo, hi) = self.ntime_range(&job);
        let elsewhere = job.node.is_some() || job.sv1.is_some();
        if !(self.async_block_submit || elsewhere)
            || p.extranonce1.len() != btc::EXTRANONCE1_SIZE
            || p.extranonce2.len() != btc::EXTRANONCE2_SIZE
            || p.ntime < lo
            || p.ntime > hi
        {
            return;
        }
        let coinbase =
            btc::assemble_coinbase(&job.coinb1, &p.extranonce1, &p.extranonce2, &job.coinb2);
        let header = Header {
            version: p.version,
            prev_hash: job.template.prev_hash,
            merkle_root: btc::merkle_root_from_branch(&btc::txid(&coinbase), &job.branch),
            time: p.ntime,
            bits: job.template.bits,
            nonce: p.nonce,
        };
        let hash = header.hash();
        if !meets(&hash, from_compact(job.template.bits))
            || self.recorded_blocks.contains(&Key32(hash))
        {
            return;
        }
        if let Some(node) = &job.node {
            tracing::error!(block = %btc::display_hex(&hash), "sending the node a block the database could not record");
            let row = HubShareRow {
                share_hash: Key32(hash),
                snapshot_seq: job.snapshot_seq,
                height: job.template.height,
                sent_ms: self.now(),
                accepted: None,
                reason: Some("no answer from the node yet".into()),
                block: true,
            };
            self.queue_node_submit(node, row, p);
            return;
        }
        if let Some(s) = &job.sv1 {
            let in_mask = (p.version ^ s.job_version) & !s.version_mask == 0;
            let queued = |r: &PoolShareRow| r.share_hash.0 == hash;
            match job.account {
                _ if !in_mask => {}
                // To that miner's own session at the pool, never the operator's.
                Some(account) => {
                    self.emergency_account_sv1_block(account, &job, s, Key32(hash), s.share(p))
                }
                None if self.sv2.pending.values().any(queued) => {}
                None => self.forward_sv1_share(&job, s, Key32(hash), p, true),
            }
            return;
        }
        let share_hash = Key32(hash);
        if self
            .pending_blocks
            .iter()
            .any(|b| b.block_hash == share_hash)
        {
            return;
        }
        let (mut solution, mut pool_share, mut account_sv2) = (None, None, None);
        if let Some(s) = &job.sv2 {
            let share = sv2_upstream::share(
                &s.fixed,
                &p.extranonce1,
                &p.extranonce2,
                p.ntime,
                p.nonce,
                p.version,
            );
            if let Some(account) = job.account {
                account_sv2 = self.emergency_account_sv2_block(account, &job, s, share_hash, share);
            } else if s.session == self.sv2.session && self.sv2.channel.is_some() {
                // Its tag has no row: the pool's verdict on it is written nowhere.
                let (sv2_job, tag) = (s.sv2_job, self.sv2.next_tag);
                self.sv2.next_tag += 1;
                let sol = Outgoing::Solution {
                    sv2_job,
                    share: share.clone(),
                };
                solution = Some((s.session, sol));
                let share = Outgoing::Share {
                    sv2_job,
                    tag,
                    share,
                    is_block: true,
                };
                pool_share = Some((s.session, share));
            }
        }
        let segwit = job.template.witness_commitment.is_some();
        let block = PendingBlockSubmit {
            block_hash: share_hash,
            prev_hash: job.template.prev_hash,
            height: job.template.height,
            value: job.template.coinbase_value,
            job_id: job.job_id,
            snapshot_seq: job.snapshot_seq,
            path: job.path,
            federated: job.federated,
            pool_job: job.sv2.is_some(),
            submit_only: true,
            saved: false,
            created_ms: self.now(),
            raw_block: btc::block_bytes(&header, &coinbase, segwit, &job.template.txs),
            deferred_sv2_solution: solution,
            deferred_sv2_pool_share: pool_share,
            deferred_account_sv2: account_sv2,
            deferred_sidecar: None,
        };
        self.enqueue_unsaved([block]);
    }

    /// Hand a block to the submitter. None is ever dropped for want of room: past
    /// [`Self::MAX_PENDING_BLOCKS`] its bytes are left to its row.
    pub(crate) fn enqueue_pending_block(&mut self, mut pb: PendingBlockSubmit) {
        if self
            .pending_blocks
            .iter()
            .any(|p| p.block_hash == pb.block_hash)
        {
            return;
        }
        if pb.saved && self.blocks_held >= Self::MAX_PENDING_BLOCKS {
            pb.raw_block = Vec::new();
        }
        if !pb.raw_block.is_empty() {
            self.blocks_held += 1;
        }
        self.pending_blocks.push_back(pb);
        self.block_submit_wake.notify_one();
    }

    pub fn take_pending_blocks(&mut self) -> Vec<PendingBlockSubmit> {
        self.pending_blocks.drain(..).collect()
    }

    /// A block whose bytes the queue held has left it to be submitted.
    pub(crate) fn block_taken(&mut self) {
        self.blocks_held = self.blocks_held.saturating_sub(1);
    }

    /// The bytes of a block still to be answered for, from its row; `None` once `bitcoind` has
    /// answered for it. An error is no answer: the block is still to be submitted.
    pub(crate) fn block_bytes(&self, hash: &Key32) -> anyhow::Result<Option<Vec<u8>>> {
        if let Some(raw) = self.store.pending_block_raw(hash)? {
            return Ok(Some(raw));
        }
        match self.store.pending_block_state(hash)? {
            Some(_) => Ok(None),
            None => anyhow::bail!("its row is gone"),
        }
    }

    /// The database does not give the bytes of a block still to be submitted, for now.
    pub(crate) fn block_unreadable(&mut self, hash: &Key32, why: &anyhow::Error) {
        tracing::error!(block = %btc::display_hex(&hash.0), "reading a found block: {why:#}");
        self.alert_once(format!(
            "block {} was found and its bytes cannot be read from the database: it is NOT \
             submitted, and the hub keeps trying",
            btc::display_hex(&hash.0)
        ));
    }

    /// Why no new job may be issued for the disk's sake: the blocks waiting for `bitcoind` fill
    /// it, or it is nearly full, and a block found on a new job could not be recorded.
    pub(super) fn blocks_backlogged(&self) -> Option<String> {
        if let Some(free) = self.disk_low {
            return Some(format!(
                "{} MiB are free where the database is, under storage.min_free_mib ({})",
                free >> 20,
                self.cfg.storage.min_free_mib
            ));
        }
        if self
            .ingress
            .limited(self.now(), self.cfg.storage.max_receipts_per_day)
        {
            return Some("daily receipt budget exhausted".into());
        }
        if !self.async_block_submit {
            return None;
        }
        let bytes = self.store.queued_block_bytes().unwrap_or(0);
        (bytes > PENDING_BLOCKS_WATERMARK).then(|| {
            format!(
                "{} MiB of found blocks wait for bitcoind to take them",
                bytes >> 20
            )
        })
    }

    /// The free space where the database is, as the driver read it.
    pub fn note_disk(&mut self, free: Option<u64>) {
        let min = self.cfg.storage.min_free_mib.saturating_mul(1 << 20);
        // Reserve a minute of WAL and receipt headroom at the daily average.
        let min = if min == 0 {
            0
        } else {
            min.saturating_add(
                self.cfg
                    .storage
                    .max_receipts_per_day
                    .div_ceil(1440)
                    .saturating_mul(1200),
            )
        };
        // Recompute from the driver's off-lock disk sample. Zero configured
        // receipts means spend only the space above the reserve.
        if min > 0 {
            self.ingress.disk_budget = free.map(|bytes| {
                self.ingress
                    .count
                    .saturating_add(bytes.saturating_sub(min) / 1200)
            });
        }
        let low = free.filter(|f| *f < min);
        if let (Some(f), None) = (low, self.disk_low) {
            self.alert(format!(
                "{} MiB are free where the database is, under storage.min_free_mib: no new job \
                 is issued until there is more",
                f >> 20
            ));
        }
        self.disk_low = low;
    }

    /// Release deferred SV2 `PushSolution` / pool share after bitcoind's first answer, or the
    /// cap. Neither goes to a session or for a tip other than its own: a share is `Dropped`,
    /// and a `PushSolution`, which names no job and which the JDS applies to its latest
    /// declaration, is sent only while its job is that declaration.
    pub fn release_deferred_sv2_dispatches(
        &mut self,
        prev_hash: Hash32,
        sol: Option<(u64, Outgoing)>,
        share: Option<(u64, Outgoing)>,
    ) {
        let tip_moved = self.sv2.declared_tip.is_some_and(|t| t != prev_hash);
        let live =
            |e: &Self, sess: u64| sess == e.sv2.session && e.sv2.channel.is_some() && !tip_moved;
        if let Some((sess, msg)) = sol {
            let latest = match &msg {
                Outgoing::Solution { sv2_job, .. } => !self
                    .jobs
                    .values()
                    .filter_map(|j| j.sv2.as_ref().filter(|_| j.account.is_none()))
                    .filter(|s| s.session == sess)
                    .map(|s| s.sv2_job)
                    .chain(self.sv2.declaring.as_ref().and_then(|d| d.sv2_job))
                    .any(|newer| newer > *sv2_job),
                _ => true,
            };
            if live(self, sess) && latest {
                self.sv2.outbox.push(msg);
            } else {
                self.metrics.upstream_solutions_not_pushed += 1;
                tracing::info!(
                    session = sess,
                    "a block's PushSolution is dropped: the JDS has moved on from its job"
                );
            }
        }
        if let Some((sess, msg)) = share {
            if let Outgoing::Share { tag, .. } = &msg {
                self.sv2.deferred.remove(tag);
            }
            if live(self, sess) {
                self.sv2.outbox.push(msg);
            } else if let Outgoing::Share { tag, .. } = msg {
                self.pool_share_final(tag, PoolVerdict::Dropped, Some("stale-tip".into()), None);
            }
        }
    }

    /// Record a deferred sidecar `HubShareFound` response after bitcoind Attempt 1 finishes.
    pub fn record_deferred_sidecar_ack(&mut self, mut row: HubShareRow, res: anyhow::Result<Msg>) {
        match res {
            Ok(Msg::HubShareAck {
                accepted, reason, ..
            }) => {
                row.accepted = Some(accepted);
                if !accepted {
                    self.metrics.hub_shares_rejected += 1;
                    self.alert(format!(
                        "hub-share {} rejected: {reason:?}",
                        row.share_hash.short()
                    ));
                }
                row.reason = reason;
            }
            Ok(other) => row.reason = Some(format!("unexpected reply {other:?}")),
            Err(e) => row.reason = Some(e.to_string()),
        }
        self.record_hub_share(row);
    }

    fn finish_block(
        &mut self,
        p: &PendingBlockSubmit,
        state: PendingBlockState,
        why: Option<&str>,
    ) {
        if !p.saved {
            return;
        }
        let now = self.now();
        let r = self
            .store
            .finish_pending_block(&p.block_hash, state, why, now);
        self.check_store("pending block", r);
    }

    /// Commit an accepted block found by the off-lock submitter (idempotent on `block_hash`).
    /// With the database failing its row stays queued, bytes and all: the next start submits it
    /// again, finds that the node has it, and records what this one could not.
    pub fn commit_block_accepted(&mut self, p: &PendingBlockSubmit) {
        self.racing_blocks.remove(&p.block_hash);
        if self.recorded_blocks.insert(p.block_hash) {
            self.metrics.blocks_found += 1;
            tracing::info!(
                hash = %btc::display_hex(&p.block_hash.0),
                height = p.height,
                "BLOCK FOUND"
            );
            match p.path {
                _ if self.storage_error.is_some() && p.saved => {}
                Path::Upstream if p.pool_job => {
                    // The pool's block: its coinbase pays the pool. Its snapshot is kept for the
                    // root it commits; its `pool_shares` row says it was a block.
                    self.metrics.path_blocks[Path::Upstream.byte() as usize] += 1;
                    self.mark_referenced(Path::Upstream, p.snapshot_seq, &p.block_hash);
                }
                Path::Upstream => {
                    self.upstream_solo_block(p.block_hash, p.height, p.value, p.snapshot_seq)
                }
                Path::Federation => {
                    self.metrics.path_blocks[Path::Federation.byte() as usize] += 1;
                    if !p.federated {
                        self.standalone_block_found(p);
                    }
                }
            }
        }
        if self.storage_error.is_some() && p.saved {
            self.recorded_blocks.remove(&p.block_hash);
            return;
        }
        self.finish_block(p, PendingBlockState::Accepted, None);
    }

    fn standalone_block_found(&mut self, p: &PendingBlockSubmit) {
        self.mark_referenced(Path::Federation, p.snapshot_seq, &p.block_hash);
        let b = StandaloneBlock {
            block_hash: p.block_hash,
            height: p.height,
            value: p.value,
            snapshot_seq: p.snapshot_seq,
            paid: false,
            path: Path::Federation,
        };
        if let Err(e) = self.store.put_standalone_block(&b) {
            return self.storage_failed("standalone block", e);
        }
        self.state.standalone_blocks.push(b);
        self.record_hub_share(HubShareRow {
            share_hash: p.block_hash,
            snapshot_seq: p.snapshot_seq,
            height: p.height,
            sent_ms: self.now(),
            accepted: Some(true),
            reason: None,
            block: true,
        });
    }

    /// Commit a rejected or stale block outcome from the off-lock submitter.
    pub fn commit_block_rejected(&mut self, p: &PendingBlockSubmit, reason: String) {
        self.racing_blocks.remove(&p.block_hash);
        if has_the_block(&reason) {
            self.metrics.stale_blocks += 1;
            tracing::info!(hash = %btc::display_hex(&p.block_hash.0), "stale block ({reason})");
        } else {
            self.alert(format!(
                "block {} rejected: {reason}",
                btc::display_hex(&p.block_hash.0)
            ));
        }
        self.finish_block(p, PendingBlockState::Rejected, Some(&reason));
    }

    /// The chain moved past a block's parent, and `bitcoind` could not say what became of it.
    fn commit_block_superseded(&mut self, p: &PendingBlockSubmit, reason: String) {
        self.alert(format!(
            "block {} was not answered for: {reason}",
            btc::display_hex(&p.block_hash.0)
        ));
        self.finish_block(p, PendingBlockState::Superseded, Some(&reason));
    }
}

/// Release what waited for `p`'s first submission, once. The row says so first, so that a hub
/// that stops here drops them at its next start rather than send them twice.
pub fn release_block_dispatches(engine: &crate::SharedEngine, p: &mut PendingBlockSubmit) {
    if !p.deferred() {
        return;
    }
    let sidecar = {
        let mut g = engine.lock().unwrap();
        if p.saved {
            let now = g.now();
            let r = g.store.pending_block_released(&p.block_hash, now);
            g.check_store("pending block", r);
        }
        g.release_deferred_sv2_dispatches(
            p.prev_hash,
            p.deferred_sv2_solution.take(),
            p.deferred_sv2_pool_share.take(),
        );
        g.release_deferred_account_sv2(p.prev_hash, p.deferred_account_sv2.take());
        p.deferred_sidecar.take()
    };
    if let Some((sc, msg, row)) = sidecar {
        let res = sc.request(msg);
        engine.lock().unwrap().record_deferred_sidecar_ack(row, res);
    }
}

/// Whether `bitcoind` answered that it has the block, without saying that it is the chain's:
/// `inconclusive`, or a `duplicate` of one. Not `duplicate-invalid`: that block is no rival.
pub(super) fn has_the_block(answer: &str) -> bool {
    !answer.contains("invalid") && (answer.contains("inconclusive") || answer.contains("duplicate"))
}

/// Whether the main chain has the block `hash` at `height`. `None` while it cannot be told: the
/// node does not answer, or the chain has not gone on from the block's height, where two rivals
/// are as good as each other.
pub(super) fn in_chain(chain: &dyn ChainBackend, hash: &Hash32, height: u32) -> Option<bool> {
    let (at, tip) = chain.tip().ok()?;
    if tip == *hash {
        return Some(true);
    }
    if at <= height {
        return None;
    }
    let there = chain.header_at(height).ok()??;
    Some(there.hash == *hash)
}

/// `bitcoind`'s answer to a submission, recorded. Whether it is the last word: an RPC that
/// failed, or a node that has yet to read the block's parent, is asked again, and one that has the
/// block and not in its chain is asked, once the chain goes on, whose block that has.
pub fn block_answered(
    engine: &crate::SharedEngine,
    p: &PendingBlockSubmit,
    answer: anyhow::Result<Option<String>>,
) -> bool {
    match answer {
        Ok(None) => engine.lock().unwrap().commit_block_accepted(p),
        Ok(Some(r)) if r.contains("prev-blk-not-found") => return false,
        Ok(Some(r)) if has_the_block(&r) => {
            engine.lock().unwrap().racing_blocks.insert(p.block_hash, r);
            return false;
        }
        Ok(Some(r)) => engine.lock().unwrap().commit_block_rejected(p, r),
        Err(e) => {
            tracing::warn!(
                hash = %btc::display_hex(&p.block_hash.0),
                "submitblock failed (retried off-lock while the tip stays on its parent): {e:#}"
            );
            return false;
        }
    }
    true
}

/// Ask `bitcoind` for `p` again. Once the tip has moved past its parent, once more only. A block
/// it has is not given to it again: the chain says whether that or a rival won. Whether that ends
/// it.
pub fn retry_pending_block(
    chain: &dyn ChainBackend,
    engine: &crate::SharedEngine,
    p: &PendingBlockSubmit,
    raw: &[u8],
) -> bool {
    let racing = engine
        .lock()
        .unwrap()
        .racing_blocks
        .get(&p.block_hash)
        .cloned();
    if let Some(reason) = racing {
        return race_ended(chain, engine, p, reason);
    }
    if let Ok((height, tip)) = chain.tip() {
        if tip == p.block_hash.0 {
            engine.lock().unwrap().commit_block_accepted(p);
            return true;
        }
        if tip != p.prev_hash {
            let answer = chain.submit_block(raw);
            // A node still reading the chain has yet to reach the block's parent.
            let behind = height.saturating_add(1) < p.height
                && matches!(&answer, Ok(Some(r)) if r.contains("prev-blk-not-found"));
            if behind {
                return false;
            }
            if let Ok(Some(r)) = &answer {
                if has_the_block(r) {
                    let mut g = engine.lock().unwrap();
                    g.racing_blocks.insert(p.block_hash, r.clone());
                    drop(g);
                    return race_ended(chain, engine, p, r.clone());
                }
            }
            // One it had taken before, its answer lost, and still in its chain.
            let found = answer.is_err() && in_chain(chain, &p.block_hash.0, p.height) == Some(true);
            let mut g = engine.lock().unwrap();
            match answer {
                _ if found => g.commit_block_accepted(p),
                Ok(None) => g.commit_block_accepted(p),
                Ok(Some(r)) => g.commit_block_rejected(p, r),
                Err(e) => g.commit_block_superseded(
                    p,
                    format!("the tip moved on while submitblock failed: {e}"),
                ),
            }
            return true;
        }
    }
    block_answered(engine, p, chain.submit_block(raw))
}

/// Record whose block the chain has where `bitcoind` has `p` and a rival, once it can be told.
/// Whether it could.
fn race_ended(
    chain: &dyn ChainBackend,
    engine: &crate::SharedEngine,
    p: &PendingBlockSubmit,
    reason: String,
) -> bool {
    match in_chain(chain, &p.block_hash.0, p.height) {
        Some(true) => engine.lock().unwrap().commit_block_accepted(p),
        Some(false) => engine.lock().unwrap().commit_block_rejected(p, reason),
        None => return false,
    }
    true
}

/// Submit `pending` and retry until it is answered for, on this thread: what
/// [`crate::stratum::run_block_submitter`] does with its tasks and the release cap, for tests.
pub fn submit_pending_block_persistent(
    chain: &dyn ChainBackend,
    engine: &crate::SharedEngine,
    pending: PendingBlockSubmit,
    initial_delay: Duration,
    max_delay: Duration,
) {
    submit_pending_block_with_policy(chain, engine, pending, initial_delay, max_delay, true);
}

/// [`submit_pending_block_persistent`], retrying only if `retry_on_error`.
pub fn submit_pending_block_with_policy(
    chain: &dyn ChainBackend,
    engine: &crate::SharedEngine,
    mut pending: PendingBlockSubmit,
    initial_delay: Duration,
    max_delay: Duration,
    retry_on_error: bool,
) {
    let stop = engine.lock().unwrap().block_submit_stop();
    let stopped = || stop.load(std::sync::atomic::Ordering::SeqCst);
    let mut raw = std::mem::take(&mut pending.raw_block);
    if !raw.is_empty() {
        engine.lock().unwrap().block_taken();
    }
    while raw.is_empty() {
        let read = engine.lock().unwrap().block_bytes(&pending.block_hash);
        match read {
            Ok(Some(r)) => raw = r,
            // Submitted before, and answered for.
            Ok(None) => return release_block_dispatches(engine, &mut pending),
            Err(e) => {
                let mut g = engine.lock().unwrap();
                g.block_unreadable(&pending.block_hash, &e);
                drop(g);
                std::thread::sleep(initial_delay.max(Duration::from_millis(10)));
                if stopped() || !retry_on_error {
                    return;
                }
            }
        }
    }
    let first = chain.submit_block(&raw);
    release_block_dispatches(engine, &mut pending);
    if block_answered(engine, &pending, first) || !retry_on_error {
        return;
    }
    let mut delay = initial_delay;
    loop {
        let until = std::time::Instant::now() + delay;
        while std::time::Instant::now() < until && !stopped() {
            std::thread::sleep(delay.min(Duration::from_millis(50)));
        }
        if stopped() || retry_pending_block(chain, engine, &pending, &raw) {
            return;
        }
        delay = (delay * 2).min(max_delay);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{grind_job_share, AcceptingTip};
    use super::*;
    use crate::config::HubConfig;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// A chain that answers `submitblock` after `delay`, with an error while `down`.
    struct Slow {
        inner: AcceptingTip,
        delay: Duration,
        down: std::sync::atomic::AtomicBool,
        /// Whether the next `submitblock` panics.
        panics: std::sync::atomic::AtomicBool,
        calls: AtomicUsize,
    }

    impl Slow {
        fn new(delay_ms: u64, down: bool) -> Arc<Self> {
            Arc::new(Self {
                inner: AcceptingTip::new(1),
                delay: Duration::from_millis(delay_ms),
                down: down.into(),
                panics: false.into(),
                calls: AtomicUsize::new(0),
            })
        }
    }

    impl ChainBackend for Slow {
        fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn template(&self) -> anyhow::Result<Template> {
            Ok(AcceptingTip::template(&self.inner))
        }
        fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
            self.inner.tip()
        }
        fn submit_block(&self, raw: &[u8]) -> anyhow::Result<Option<String>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.delay);
            assert!(!self.panics.swap(false, Ordering::SeqCst), "a test's");
            if self.down.load(Ordering::SeqCst) {
                anyhow::bail!("connection refused");
            }
            self.inner.submit_block(raw)
        }
        fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
            anyhow::bail!("no wallet")
        }
        fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
            Ok(None)
        }
    }

    struct Sidecar(Mutex<Vec<std::time::Instant>>);

    impl SidecarLink for Sidecar {
        fn request(&self, _: Msg) -> anyhow::Result<Msg> {
            self.0.lock().unwrap().push(std::time::Instant::now());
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

    fn db(name: &str) -> String {
        let p =
            std::env::temp_dir().join(format!("hb-blocks-{}-{name}.sqlite", std::process::id()));
        let p = p.to_string_lossy().into_owned();
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{p}{ext}"));
        }
        p
    }

    /// A standalone hub on `path`'s database.
    fn hub(chain: Arc<dyn ChainBackend>, path: &str) -> Engine {
        let mut cfg = HubConfig::from_toml(
            "[identity]\nhub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"\n\
             payout_script = \"51\"\n[[stratum]]\npath = \"federation\"\n",
        )
        .unwrap();
        cfg.storage.db_path = Some(path.into());
        let key = SigningKey::from_seed("blocks-test");
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        Engine::with_clock(cfg, key, chain, None, None, clock).unwrap()
    }

    fn found(e: &mut Engine) -> Key32 {
        e.refresh().unwrap();
        let job = e.current_job_on(Path::Federation).unwrap().clone();
        let miner = SigningKey::from_seed("blocks-miner").pubkey();
        e.submit(miner, "w1", &grind_job_share(&job, true))
            .unwrap()
            .share_hash
    }

    fn block(hash: u8, sidecar: Option<Arc<dyn SidecarLink>>, now: u64) -> PendingBlockSubmit {
        PendingBlockSubmit {
            block_hash: Key32([hash; 32]),
            prev_hash: [1; 32],
            height: 2,
            value: 1,
            job_id: 1,
            snapshot_seq: 1,
            path: Path::Federation,
            federated: true,
            pool_job: false,
            submit_only: false,
            saved: false,
            created_ms: now,
            raw_block: vec![hash; 80],
            deferred_sv2_solution: None,
            deferred_sv2_pool_share: None,
            deferred_account_sv2: None,
            deferred_sidecar: sidecar.map(|sc| {
                let row = HubShareRow {
                    share_hash: Key32([hash; 32]),
                    snapshot_seq: 1,
                    height: 2,
                    sent_ms: now,
                    accepted: None,
                    reason: None,
                    block: true,
                };
                (
                    sc,
                    Msg::PeerBlockFound {
                        block_hash: Key32([0; 32]),
                        header: [0; 80],
                    },
                    row,
                )
            }),
        }
    }

    /// A block found while `bitcoind` is down, and the hub killed before it answered: the
    /// next start submits it, counts it once, and the share's credit is there with it.
    #[test]
    fn a_found_block_outlives_the_hub() {
        let path = db("outlives");
        let chain = Slow::new(0, true);
        let hash = {
            let mut e = hub(chain.clone(), &path);
            e.enable_async_block_submit();
            let hash = found(&mut e);
            assert_eq!(e.metrics.receipts_issued, 1);
            assert_eq!(e.store.queued_block_count().unwrap(), 1);
            hash
        };
        chain.down.store(false, Ordering::SeqCst);
        let mut e = hub(chain.clone(), &path);
        let receipts: i64 = e
            .store
            .conn()
            .query_row("SELECT COUNT(*) FROM receipts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(receipts, 1);
        e.enable_async_block_submit();
        let mut pending = e.take_pending_blocks();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].block_hash, hash);
        let shared = Arc::new(Mutex::new(e));
        let p = pending.remove(0);
        submit_pending_block_persistent(&*chain, &shared, p, Duration::ZERO, Duration::ZERO);
        {
            let g = shared.lock().unwrap();
            assert_eq!(g.state.standalone_blocks.len(), 1);
            assert_eq!(g.store.queued_block_count().unwrap(), 0);
            let state = g.store.pending_block_state(&hash).unwrap();
            assert_eq!(state.unwrap().0, "accepted");
        }
        drop(shared);
        // And a third start has nothing left to do.
        let mut e = hub(chain.clone(), &path);
        e.enable_async_block_submit();
        assert!(e.take_pending_blocks().is_empty());
        assert_eq!(e.state.standalone_blocks.len(), 1);
        assert_eq!(chain.inner.blocks.lock().unwrap().len(), 1);
    }

    /// A node that has the hub's block and a rival of its height, and says so once the chain has
    /// gone on from one of them.
    struct Race {
        inner: AcceptingTip,
        answer: &'static str,
        /// The hub's block, once it was submitted.
        given: Mutex<Option<Hash32>>,
        tip: Mutex<Option<(u32, Hash32)>>,
        /// Whose block the chain has at height 2; `None`: it cannot be asked.
        ours: Mutex<Option<bool>>,
        calls: AtomicUsize,
    }

    impl Race {
        fn new(answer: &'static str) -> Arc<Self> {
            Arc::new(Self {
                inner: AcceptingTip::new(1),
                answer,
                given: Mutex::new(None),
                tip: Mutex::new(None),
                ours: Mutex::new(None),
                calls: AtomicUsize::new(0),
            })
        }
    }

    impl ChainBackend for Race {
        fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn template(&self) -> anyhow::Result<Template> {
            Ok(AcceptingTip::template(&self.inner))
        }
        fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
            match *self.tip.lock().unwrap() {
                Some(t) => Ok(t),
                None => self.inner.tip(),
            }
        }
        fn submit_block(&self, raw: &[u8]) -> anyhow::Result<Option<String>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.given.lock().unwrap() = Some(hubledger::sha256d(&raw[..80]));
            Ok(Some(self.answer.into()))
        }
        fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<(Hash32, Vec<u8>)> {
            anyhow::bail!("no wallet")
        }
        fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>> {
            Ok(None)
        }
        fn header_at(&self, height: u32) -> anyhow::Result<Option<crate::chain::HeaderInfo>> {
            assert_eq!(height, 2);
            let Some(ours) = *self.ours.lock().unwrap() else {
                anyhow::bail!("getblockhash: connection refused");
            };
            let given = self.given.lock().unwrap().unwrap();
            Ok(Some(crate::chain::HeaderInfo {
                hash: if ours { given } else { [0xee; 32] },
                facts: hubledger::fpps::BlockFacts {
                    height,
                    time: 1,
                    mediantime: 1,
                    bits: 0x1f7f_ffff,
                },
            }))
        }
    }

    /// `inconclusive`, and a `duplicate` of that kind, says that `bitcoind` has the block and the
    /// chain goes, for now, by a rival of its height. Which of them pays is known once the chain
    /// goes on: until then the block is neither lost nor found, and it is asked for only once.
    #[test]
    fn a_block_in_a_race_is_judged_by_the_chain() {
        for answer in ["\"inconclusive\"", "\"duplicate-inconclusive\""] {
            for wins in [true, false] {
                let chain = Race::new(answer);
                let mut e = hub(chain.clone(), &db(&format!("race-{}-{wins}", answer.len())));
                e.enable_async_block_submit();
                let hash = found(&mut e);
                let p = e.take_pending_blocks().remove(0);
                let raw = e.store.pending_block_raw(&hash).unwrap().unwrap();
                let shared: crate::SharedEngine = Arc::new(Mutex::new(e));
                let state = || {
                    let g = shared.lock().unwrap();
                    let (s, _) = g.store.pending_block_state(&hash).unwrap().unwrap();
                    s
                };
                *chain.tip.lock().unwrap() = Some((2, [0xee; 32]));
                let first = chain.submit_block(&raw);
                assert!(
                    !block_answered(&shared, &p, first),
                    "{answer}: not yet known"
                );
                assert_eq!(state(), "queued");
                for _ in 0..3 {
                    assert!(!retry_pending_block(&*chain, &shared, &p, &raw));
                }
                // The chain went on, and the node could not say from which.
                *chain.tip.lock().unwrap() = Some((3, [0xdd; 32]));
                assert!(!retry_pending_block(&*chain, &shared, &p, &raw));
                assert_eq!(state(), "queued");
                *chain.ours.lock().unwrap() = Some(wins);
                assert!(retry_pending_block(&*chain, &shared, &p, &raw));
                assert_eq!(state(), if wins { "accepted" } else { "rejected" });
                assert_eq!(chain.calls.load(Ordering::SeqCst), 1, "given once");
                let g = shared.lock().unwrap();
                assert_eq!(g.state.standalone_blocks.len(), wins as usize);
                assert_eq!(g.metrics.blocks_found, wins as u64);
                assert_eq!(g.metrics.stale_blocks, !wins as u64);
            }
        }
    }

    /// The same where the hub submits under its lock, as a devnet's does.
    #[test]
    fn a_block_submitted_at_once_is_judged_by_the_chain_too() {
        for wins in [true, false] {
            let chain = Race::new("\"inconclusive\"");
            let mut e = hub(chain.clone(), &db(&format!("race-sync-{wins}")));
            e.refresh().unwrap();
            *chain.tip.lock().unwrap() = Some((3, [0xdd; 32]));
            *chain.ours.lock().unwrap() = Some(wins);
            let job = e.current_job_on(Path::Federation).unwrap().clone();
            let miner = SigningKey::from_seed("blocks-miner").pubkey();
            let _ = e.submit(miner, "w1", &grind_job_share(&job, true));
            assert_eq!(e.state.standalone_blocks.len(), wins as usize);
            assert_eq!(e.metrics.stale_blocks, !wins as u64);
        }
    }

    /// The database fails as a block's share is written: no credit, no receipt, the hub stops,
    /// and the block is submitted all the same, as is one found after that.
    #[test]
    fn a_block_the_database_could_not_take_is_submitted() {
        let chain = Slow::new(0, false);
        let mut e = hub(chain.clone(), &db("failed"));
        e.enable_async_block_submit();
        e.refresh().unwrap();
        let job = e.current_job_on(Path::Federation).unwrap().clone();
        e.store
            .conn()
            .execute_batch("PRAGMA query_only = 1")
            .unwrap();
        let miner = SigningKey::from_seed("blocks-miner").pubkey();
        let p = grind_job_share(&job, true);
        assert!(e.submit(miner, "w1", &p).is_err());
        assert!(e.storage_error.is_some());
        assert_eq!(e.metrics.receipts_issued, 0);
        let first = e.take_pending_blocks();
        assert_eq!(first.len(), 1);
        assert!(!first[0].saved && !first[0].raw_block.is_empty());
        // Accounting is over; a block on a job still out is not lost.
        assert!(e.submit(miner, "w1", &p).is_err());
        assert_eq!(e.take_pending_blocks().len(), 1);
    }

    /// The downstream dispatches wait for `bitcoind`'s first answer, and no longer than the
    /// cap; the submission they waited for goes on, and is recorded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dispatches_wait_half_a_second_at_most() {
        for (delay, at_least, at_most) in [(100, 90, 450), (2_000, 480, 1_500)] {
            let chain = Slow::new(delay, false);
            let sc = Arc::new(Sidecar(Mutex::new(Vec::new())));
            let mut e = hub(chain.clone(), &db(&format!("cap{delay}")));
            let mut b = block(9, Some(sc.clone()), e.now());
            e.store.put_pending_blocks(&[b.row()]).unwrap();
            b.saved = true;
            let t0 = std::time::Instant::now();
            e.enqueue_pending_block(b);
            let shared = Arc::new(Mutex::new(e));
            let task = tokio::spawn(crate::stratum::run_block_submitter(
                shared.clone(),
                chain.clone(),
            ));
            let deadline = t0 + Duration::from_secs(10);
            while shared.lock().unwrap().store.queued_block_count().unwrap() > 0 {
                assert!(std::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let sent = sc.0.lock().unwrap().clone();
            assert_eq!(sent.len(), 1);
            let after = sent[0].duration_since(t0).as_millis();
            assert!((at_least..at_most).contains(&after), "{delay}: {after} ms");
            assert_eq!(shared.lock().unwrap().metrics.blocks_found, 1);
            assert_eq!(chain.calls.load(Ordering::SeqCst), 1);
            task.abort();
        }
    }

    /// The cap runs from `submitblock`: of eight blocks at a node that hangs, those past the
    /// four it is asked for at once keep their dispatches until it is asked for them, and no
    /// dispatch ever goes before its block.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_dispatch_goes_before_its_blocks_submitblock() {
        let chain = Slow::new(1_500, false);
        let sc = Arc::new(Sidecar(Mutex::new(Vec::new())));
        let mut e = hub(chain.clone(), &db("hung"));
        let t0 = std::time::Instant::now();
        for i in 1..=8 {
            let b = block(i, Some(sc.clone()), e.now());
            e.enqueue_pending_block(b);
        }
        let shared = Arc::new(Mutex::new(e));
        let task = tokio::spawn(crate::stratum::run_block_submitter(
            shared.clone(),
            chain.clone(),
        ));
        let mut capped = false;
        loop {
            let sent = sc.0.lock().unwrap().len();
            let asked = chain.calls.load(Ordering::SeqCst);
            assert!(sent <= asked, "{sent} dispatched, {asked} submitted");
            // The first four went at the cap, their submissions still hanging.
            capped |= sent == 4 && asked == 4;
            if sent == 8 {
                break;
            }
            assert!(t0.elapsed() < Duration::from_secs(10));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(capped);
        assert!(t0.elapsed() >= Duration::from_millis(1_900));
        shared.lock().unwrap().stop_block_submitter();
        task.abort();
    }

    /// Dispatches of a block the hub stopped with are not replayed: its hub-share is recorded
    /// as not sent, and its row says they are done with.
    #[test]
    fn a_restart_drops_what_was_not_released() {
        let path = db("dropped");
        let chain = Slow::new(0, false);
        {
            let mut e = hub(chain.clone(), &path);
            let sc = Arc::new(Sidecar(Mutex::new(Vec::new())));
            let b = block(7, Some(sc), e.now());
            e.store.put_pending_blocks(&[b.row()]).unwrap();
        }
        let mut e = hub(chain, &path);
        e.enable_async_block_submit();
        let p = e.take_pending_blocks();
        assert_eq!(p.len(), 1);
        assert!(p[0].federated && p[0].deferred_sidecar.is_none());
        let row = e.store.hub_share(&Key32([7; 32])).unwrap().unwrap();
        assert_eq!(row.accepted, Some(false));
        assert!(e.store.queued_blocks().unwrap()[0].released);
    }

    /// A nearly full disk, or a backlog of blocks, holds new jobs back.
    #[test]
    fn a_full_disk_holds_jobs_back() {
        let mut e = hub(Slow::new(0, false), &db("disk"));
        e.refresh().unwrap();
        e.note_disk(Some(1 << 20));
        assert!(e
            .refresh()
            .unwrap_err()
            .to_string()
            .contains("min_free_mib"));
        e.note_disk(Some(1 << 40));
        e.refresh().unwrap();
        e.note_disk(None);
        e.refresh().unwrap();
    }

    /// The database cannot say whether it has seen a share: nobody is credited, the hub stops,
    /// and a share that is a block is submitted all the same.
    #[test]
    fn a_block_whose_lookup_fails_is_submitted() {
        let chain = Slow::new(0, false);
        let mut e = hub(chain, &db("lookup"));
        e.enable_async_block_submit();
        e.refresh().unwrap();
        let job = e.current_job_on(Path::Federation).unwrap().clone();
        e.store
            .conn()
            .execute_batch("ALTER TABLE shares RENAME TO shares_gone")
            .unwrap();
        let p = grind_job_share(&job, true);
        assert!(e.store.known_share(&Key32([1; 32])).is_err());
        let miner = SigningKey::from_seed("blocks-miner").pubkey();
        assert!(e.submit(miner, "w1", &p).is_err());
        assert!(e.storage_error.is_some());
        assert_eq!(e.metrics.receipts_issued, 0);
        let blocks = e.take_pending_blocks();
        assert_eq!(blocks.len(), 1);
        assert!(!blocks[0].raw_block.is_empty());
    }

    /// `bitcoind` took a block, and the database fails as the hub writes that it is owed its
    /// reward: the row keeps the block queued, with its bytes, and the next start records it.
    #[test]
    fn a_block_accepted_and_not_recorded_stays_queued() {
        let path = db("unrecorded");
        let chain = Slow::new(0, false);
        let hash = {
            let mut e = hub(chain.clone(), &path);
            e.enable_async_block_submit();
            let hash = found(&mut e);
            e.store
                .conn()
                .execute_batch(
                    "CREATE TRIGGER full_disk BEFORE INSERT ON standalone_blocks
                     BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;",
                )
                .unwrap();
            let p = e.take_pending_blocks().remove(0);
            let shared = Arc::new(Mutex::new(e));
            submit_pending_block_persistent(&*chain, &shared, p, Duration::ZERO, Duration::ZERO);
            let g = shared.lock().unwrap();
            assert!(g.storage_error.is_some());
            assert!(g.state.standalone_blocks.is_empty());
            assert_eq!(g.store.queued_block_count().unwrap(), 1);
            assert!(!g
                .store
                .pending_block_raw(&hash)
                .unwrap()
                .unwrap()
                .is_empty());
            g.store
                .conn()
                .execute_batch("DROP TRIGGER full_disk")
                .unwrap();
            hash
        };
        let mut e = hub(chain.clone(), &path);
        e.enable_async_block_submit();
        let p = e.take_pending_blocks().remove(0);
        assert_eq!(p.block_hash, hash);
        let shared = Arc::new(Mutex::new(e));
        submit_pending_block_persistent(&*chain, &shared, p, Duration::ZERO, Duration::ZERO);
        let g = shared.lock().unwrap();
        assert_eq!(g.state.standalone_blocks.len(), 1);
        assert_eq!(g.store.queued_block_count().unwrap(), 0);
        assert_eq!(
            g.store.pending_block_state(&hash).unwrap().unwrap().0,
            "accepted"
        );
    }

    /// Wait until `until` holds, ten seconds at most.
    async fn wait(what: &str, until: impl Fn() -> bool) {
        let t0 = std::time::Instant::now();
        while !until() {
            assert!(t0.elapsed() < Duration::from_secs(10), "{what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The database does not give a queued block's bytes: nothing goes out ahead of a block that
    /// was not submitted, the operator is told, and the block is submitted once it does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_block_whose_bytes_cannot_be_read_is_not_given_up() {
        let chain = Slow::new(0, false);
        let sc = Arc::new(Sidecar(Mutex::new(Vec::new())));
        let mut e = hub(chain.clone(), &db("unreadable"));
        let mut b = block(9, Some(sc.clone()), e.now());
        e.store.put_pending_blocks(&[b.row()]).unwrap();
        (b.saved, b.raw_block) = (true, Vec::new());
        let table = |e: &Engine, from: &str, to: &str| {
            let sql = format!("ALTER TABLE {from} RENAME TO {to}");
            e.store.conn().execute_batch(&sql).unwrap();
        };
        table(&e, "pending_blocks", "away");
        e.enqueue_pending_block(b);
        let shared = Arc::new(Mutex::new(e));
        let task = tokio::spawn(crate::stratum::run_block_submitter(
            shared.clone(),
            chain.clone(),
        ));
        // Well past the cap on what waits for a block's first submission.
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert_eq!(chain.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            sc.0.lock().unwrap().len(),
            0,
            "dispatched, and no submitblock"
        );
        {
            let g = shared.lock().unwrap();
            let told = g.alerts.iter().filter(|a| a.contains("NOT submitted"));
            assert_eq!(told.count(), 1);
            table(&g, "away", "pending_blocks");
        }
        wait("submitted", || {
            shared.lock().unwrap().store.queued_block_count().unwrap() == 0
        })
        .await;
        assert_eq!(chain.calls.load(Ordering::SeqCst), 1);
        assert_eq!(sc.0.lock().unwrap().len(), 1);
        assert_eq!(shared.lock().unwrap().metrics.blocks_found, 1);
        task.abort();
    }

    /// The same for one to be submitted again, and for a submission that ends in a panic: the
    /// block's retries go on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_blocks_retries_outlive_an_unreadable_row_and_a_panic() {
        let chain = Slow::new(0, true);
        let mut e = hub(chain.clone(), &db("retry-unreadable"));
        let mut b = block(9, None, e.now());
        e.store.put_pending_blocks(&[b.row()]).unwrap();
        b.saved = true;
        let rename = |e: &Engine, from: &str, to: &str| {
            let sql = format!("ALTER TABLE {from} RENAME TO {to}");
            e.store.conn().execute_batch(&sql).unwrap();
        };
        rename(&e, "pending_blocks", "away");
        e.enqueue_pending_block(b);
        let shared = Arc::new(Mutex::new(e));
        let task = tokio::spawn(crate::stratum::run_block_submitter(
            shared.clone(),
            chain.clone(),
        ));
        wait("told", || {
            let g = shared.lock().unwrap();
            g.alerts.iter().any(|a| a.contains("NOT submitted"))
        })
        .await;
        assert_eq!(chain.calls.load(Ordering::SeqCst), 1);
        chain.down.store(false, Ordering::SeqCst);
        chain.panics.store(true, Ordering::SeqCst);
        rename(&shared.lock().unwrap(), "away", "pending_blocks");
        wait("accepted", || {
            shared.lock().unwrap().store.queued_block_count().unwrap() == 0
        })
        .await;
        assert_eq!(chain.calls.load(Ordering::SeqCst), 3);

        // Its first submission panics: it was asked for, and is asked for again.
        chain.panics.store(true, Ordering::SeqCst);
        let sc = Arc::new(Sidecar(Mutex::new(Vec::new())));
        {
            let mut g = shared.lock().unwrap();
            let mut b = block(8, Some(sc.clone()), g.now());
            g.store.put_pending_blocks(&[b.row()]).unwrap();
            b.saved = true;
            g.enqueue_pending_block(b);
        }
        wait("accepted", || {
            shared.lock().unwrap().store.queued_block_count().unwrap() == 0
        })
        .await;
        assert_eq!(chain.calls.load(Ordering::SeqCst), 5);
        assert_eq!(sc.0.lock().unwrap().len(), 1);
        task.abort();
    }
}
