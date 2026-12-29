//! The upstream path's Stratum V1 pools (amendment 50): the engine's side of
//! [`crate::sv1_upstream`]. An SV1 pool (plain Stratum V1, or `btcpool`'s
//! `btcagent` `0x7F` binary mode) sends its own jobs (`pool_template`): the
//! hub freezes an upstream snapshot for each before issuing it (ordering
//! invariant 1, though no root reaches the pool's coinbase), hands its
//! miners the pool's coinbase around their 8 extranonce bytes
//! ([`sv1_link::sv1_parts`]), and sends the pool every share that meets its
//! target before local accounting runs. What the hub owes its miners is the
//! same `hb-fpps-1` as with an SV2 pool: it follows from the receipts.

use super::*;
use crate::sv2_upstream::Sv1Link;
use std::time::Instant;
use sv1_link::{Event as Sv1Event, PoolJob, SessionInfo};

/// `pool_shares.pool_job_id` for an SV1 job: the `btcagent` short job id,
/// else the first four bytes of the SHA-256 of the pool's job id.
pub fn pool_job_num(pool_job_id: &str, short_job_id: Option<u8>) -> u32 {
    match short_job_id {
        Some(s) => u32::from(s),
        None => {
            let h = hubledger::hash::sha256(pool_job_id.as_bytes());
            u32::from_le_bytes(h[..4].try_into().expect("4 bytes"))
        }
    }
}

fn target_of(d: f64) -> (U256, u32) {
    let t = hubledger::target::target_from_difficulty(d);
    (t, to_compact(t))
}

impl Engine {
    /// An SV1 session is up: shares and jobs name its number. Registers
    /// every downstream session with an authorized worker (`btcagent`).
    pub fn upstream_sv1_link_up(&mut self, info: &SessionInfo) -> u64 {
        self.sv2.session += 1;
        self.sv2.declaring = None;
        self.sv2.channel = None;
        self.sv2.stale_retries = 0;
        self.metrics.upstream_sessions += 1;
        let agent = matches!(info.mode, sv1_link::NegotiatedMode::BtcAgent { .. });
        tracing::info!(
            agent,
            extranonce1 = %hex::encode(&info.extranonce1),
            extranonce2_size = info.extranonce2_size,
            version_mask = %format!("{:08x}", info.version_mask),
            difficulty = info.difficulty,
            "upstream SV1 link up"
        );
        self.sv2.sv1 = Some(Sv1Link {
            agent,
            difficulty: info.difficulty,
            session_diffs: HashMap::new(),
            version_mask: info.version_mask,
            extranonce2_size: info.extranonce2_size,
            up: Instant::now(),
            job_height: 0,
            last_job: None,
            behind_since: None,
            republish: false,
            watchdog_tripped: false,
            clean_gen: 0,
        });
        self.sv1_register_all();
        self.sv2.session
    }

    fn sv1_register_all(&mut self) {
        if !self.sv2.sv1.as_ref().is_some_and(|l| l.agent) {
            return;
        }
        let sids: Vec<u16> = self.sv2.downstream.iter().copied().collect();
        for session_id in sids {
            self.sv2.outbox.push(Outgoing::RegisterWorker {
                session_id,
                worker_name: format!("w-{session_id:04x}"),
            });
        }
    }

    /// A downstream session with `btcagent` session id `sid` authorized its
    /// first worker: with an SV1 pool up, register it under its session id
    /// alone (never the miner's address, npub or worker names).
    pub fn downstream_session_opened(&mut self, sid: u16) {
        // A new worker on the id starts at the pool's own difficulty.
        self.sv1_forget_session(sid);
        if self.sv2.downstream.insert(sid) && self.sv2.sv1.as_ref().is_some_and(|l| l.agent) {
            self.sv2.outbox.push(Outgoing::RegisterWorker {
                session_id: sid,
                worker_name: format!("w-{sid:04x}"),
            });
        }
    }

    /// That session ended. Queued before its extranonce1 slot is freed, so
    /// the pool reads the unregistration before a new session's registration
    /// of the same id.
    pub fn downstream_session_closed(&mut self, sid: u16) {
        if self.sv2.downstream.remove(&sid) && self.sv2.sv1.as_ref().is_some_and(|l| l.agent) {
            self.sv2
                .outbox
                .push(Outgoing::UnregisterWorker { session_id: sid });
        }
        self.sv1_forget_session(sid);
    }

    /// The pool forgets a session id's `0x05` difficulty when its worker
    /// goes (`btcpool` starts the next worker on the id at its default), so
    /// the hub does too: the id's entry leaves the session's difficulties and
    /// every live job's targets, and the ceilings are published again (at
    /// the session's next tick) so a new session on the id is not held to
    /// the old one's.
    fn sv1_forget_session(&mut self, sid: u16) {
        let Some(l) = self.sv2.sv1.as_mut() else {
            return;
        };
        let mut forgot = l.session_diffs.remove(&sid).is_some();
        let session = self.sv2.session;
        let ids: Vec<u64> = self
            .jobs
            .iter()
            .filter(|(_, j)| {
                j.sv1
                    .as_ref()
                    .is_some_and(|s| s.session == session && s.session_targets.contains_key(&sid))
            })
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let mut job = (*self.jobs[&id]).clone();
            if let Some(s) = job.sv1.as_mut() {
                let mut targets = (*s.session_targets).clone();
                targets.remove(&sid);
                s.session_targets = Arc::new(targets);
                forgot = true;
            }
            self.jobs.insert(id, Arc::new(job));
        }
        if forgot {
            if let Some(l) = self.sv2.sv1.as_mut() {
                l.republish = true;
            }
        }
    }

    /// The newest job again when the session's ceilings changed under it
    /// ([`Self::sv1_forget_session`]): polled by the session loop.
    pub fn upstream_sv1_republish_due(&mut self) -> Option<JobNotify> {
        let l = self.sv2.sv1.as_mut()?;
        if !std::mem::take(&mut l.republish) {
            return None;
        }
        self.sv1_republish(true, |_| {})
    }

    /// Issue the session's newest SV1 job again as a new job, after `f`
    /// changes its `Sv1Job` (a narrower version mask, other ceilings), so
    /// miners take it at once: a new snapshot first (ordering invariant 1),
    /// the same coinbase and header space, not clean (the older job stays
    /// valid under what it was issued with). `None` when the session has no
    /// live job, or `f` changed nothing and `force` is false.
    fn sv1_republish(&mut self, force: bool, f: impl FnOnce(&mut Sv1Job)) -> Option<JobNotify> {
        if self.storage_error.is_some() {
            return None;
        }
        let session = self.sv2.session;
        let newest = self
            .current_job_on(Path::Upstream)
            .filter(|j| j.sv1.as_ref().is_some_and(|s| s.session == session))?
            .clone();
        let mut job = newest;
        let s = job.sv1.as_mut()?;
        let (mask, targets) = (s.version_mask, s.session_targets.clone());
        f(s);
        if !force && s.version_mask == mask && s.session_targets == targets {
            return None;
        }
        let template_id = self.state.next_template_id;
        self.state.next_template_id += 1;
        let header = match self.take_snapshot(Path::Upstream, template_id) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!("upstream snapshot for a re-issued SV1 job failed: {e:#}");
                return None;
            }
        };
        job.job_id = self.next_job_id;
        self.next_job_id += 1;
        job.template_id = template_id;
        job.snapshot_seq = header.snapshot_seq;
        job.clean = false;
        let s = job.sv1.as_ref()?;
        let ceilings: HashMap<u16, f64> = s
            .session_targets
            .iter()
            .map(|(sid, (t, _))| (*sid, difficulty_from_target(*t)))
            .collect();
        let notify = JobNotify {
            max_difficulty: Some(difficulty_from_target(s.pool_target)),
            version_mask: Some(s.version_mask),
            session_ceilings: (!ceilings.is_empty()).then(|| Arc::new(ceilings)),
            ..Self::notify_for(&job)
        };
        tracing::debug!(
            job_id = job.job_id,
            mask = %format!("{:08x}", s.version_mask),
            "upstream SV1 pool job issued again with new ceilings or mask"
        );
        self.insert_job(job);
        self.metrics.upstream_jobs_active += 1;
        self.persist();
        Some(notify)
    }

    /// Whether a pool job at `height` is behind the hub's own tip: the hub
    /// already has a block at that height. Unknown heights are not.
    fn sv1_behind(&self, height: u32) -> bool {
        height > 0 && self.tip.is_some_and(|(h, _)| h >= height)
    }

    /// An event of SV1 session `session`. Returns the job to publish when
    /// the pool sent one.
    pub fn upstream_sv1_event(&mut self, session: u64, ev: Sv1Event) -> Option<JobNotify> {
        if session != self.sv2.session || self.sv2.sv1.is_none() {
            return None;
        }
        match ev {
            Sv1Event::JobActive(pj) => return self.upstream_sv1_job(pj),
            Sv1Event::DifficultyChanged { difficulty } => {
                if let Some(l) = self.sv2.sv1.as_mut() {
                    l.difficulty = difficulty;
                }
                self.sv1_tighten(None, difficulty);
            }
            Sv1Event::SessionDifficultyChanged {
                session_ids,
                difficulty,
            } => {
                if let Some(l) = self.sv2.sv1.as_mut() {
                    for sid in &session_ids {
                        // Bounded: a session id is a u16.
                        l.session_diffs.insert(*sid, difficulty);
                    }
                }
                // `btcpool` applies a session's difficulty at once, up or
                // down: a lower one caps what the hub credits now, and its
                // ceiling goes out with the newest job again.
                if self.sv1_tighten(Some(&session_ids), difficulty) {
                    return self.sv1_republish(true, |_| {});
                }
            }
            Sv1Event::VersionMaskChanged { mask } => {
                if let Some(l) = self.sv2.sv1.as_mut() {
                    l.version_mask = mask;
                }
                tracing::info!(mask = %format!("{mask:08x}"), "the SV1 pool changed its version-rolling mask");
                // Jobs already sent keep the mask they went out with (their
                // shares go to the pool against it); the newest goes out again
                // with the narrower one, which miners are told first
                // (`mining.set_version_mask`).
                return self.sv1_republish(false, |s| s.version_mask &= mask);
            }
            Sv1Event::ShareSubmitted { tag, seq } => {
                let now = self.now();
                if let Some(row) = self.sv2.pending.get_mut(&tag) {
                    row.seq = Some(seq as u32);
                    row.verdict = PoolVerdict::Submitted;
                    row.updated_ms = now;
                    let row = row.clone();
                    self.metrics.upstream_pool_shares[1] += 1;
                    let r = self.store.put_pool_share(&row);
                    self.check_store("pool share", r);
                }
            }
            Sv1Event::ShareAccepted { tag, seq } => {
                self.pool_share_final(tag, PoolVerdict::Accepted, None, Some(seq as u32))
            }
            Sv1Event::ShareRejected { tag, code, .. } => {
                self.pool_share_final(tag, PoolVerdict::Rejected, Some(code), None)
            }
            Sv1Event::SharesUnconfirmed { tags } => {
                for tag in tags {
                    self.pool_share_final(
                        tag,
                        PoolVerdict::Unconfirmed,
                        Some("no-verdict".into()),
                        None,
                    );
                }
            }
            Sv1Event::ShareDropped { tag, reason } => {
                if !self.sv1_requeue(tag, &reason) {
                    self.pool_share_final(tag, PoolVerdict::Dropped, Some(reason), None)
                }
            }
            Sv1Event::Disconnected { .. } => {}
        }
        None
    }

    /// The pool changed a difficulty while its jobs are out. Its
    /// `mining.set_difficulty` (`sids` `None`) binds the next job, but a
    /// pool may judge shares by it at once: a raised one is taken by the
    /// session's live jobs (no share the pool would refuse as low is sent), a
    /// lower one waits for the next job. A `btcagent` session's `0x05` binds
    /// at once both ways: a lower one also caps what the hub credits the
    /// session. Returns whether a session's difficulty went down.
    fn sv1_tighten(&mut self, sids: Option<&[u16]>, difficulty: f64) -> bool {
        if !difficulty.is_finite() || difficulty <= 0.0 {
            return false;
        }
        let mut lowered = false;
        let (t, bits) = target_of(difficulty);
        let session = self.sv2.session;
        let ids: Vec<u64> = self
            .jobs
            .iter()
            .filter(|(_, j)| j.sv1.as_ref().is_some_and(|s| s.session == session))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let mut job = (*self.jobs[&id]).clone();
            let Some(s) = job.sv1.as_mut() else { continue };
            let mut changed = false;
            match sids {
                None => {
                    if t < s.pool_target {
                        s.pool_target = t;
                        s.pool_bits = bits;
                        changed = true;
                    }
                }
                Some(sids) => {
                    let mut targets = (*s.session_targets).clone();
                    for sid in sids {
                        let cur = targets.get(sid).map_or(s.pool_target, |x| x.0);
                        if t != cur {
                            lowered |= t > cur;
                            targets.insert(*sid, (t, bits));
                            changed = true;
                        }
                    }
                    s.session_targets = Arc::new(targets);
                }
            }
            if changed {
                self.jobs.insert(id, Arc::new(job));
            }
        }
        lowered
    }

    /// The pool sent a job: freeze an upstream snapshot, then issue it with
    /// the pool's difficulty (and `btcagent` session difficulties) as its
    /// ceilings and the pool's version mask. A job behind the hub's own tip
    /// is not issued (its work would be stale): a pool stuck on an old tip
    /// takes no job, and the watchdog moves the hub on.
    fn upstream_sv1_job(&mut self, pj: PoolJob) -> Option<JobNotify> {
        let clean = self.sv1_note_clean(&pj, false);
        if self.storage_error.is_some() {
            return None;
        }
        let height = btc::coinbase_height(&pj.pool_coinb1).unwrap_or(0);
        if let Some(l) = self.sv2.sv1.as_mut() {
            l.job_height = height;
        }
        if self.sv1_behind(height) {
            tracing::debug!(
                height,
                hub = ?self.tip.map(|t| t.0),
                "the SV1 pool sent a job behind the hub's tip: not issued"
            );
            return None;
        }
        let template_id = self.state.next_template_id;
        self.state.next_template_id += 1;
        // Ordering invariant 1: the snapshot is frozen before the job goes out.
        let header = match self.take_snapshot(Path::Upstream, template_id) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!("upstream snapshot for an SV1 job failed: {e:#}");
                return None;
            }
        };
        let session = self.sv2.session;
        let pool = self.upstream_active_pool().1.name;
        let notify = self.sv1_issue(
            &pj,
            height,
            template_id,
            header.snapshot_seq,
            session,
            pool,
            clean,
        );
        self.upstream_refresh_ms = self.now();
        self.metrics.upstream_jobs_active += 1;
        if let Some(l) = self.sv2.sv1.as_mut() {
            l.last_job = Some(Instant::now());
            l.behind_since = None;
            l.watchdog_tripped = false;
        }
        self.upstream_took_job();
        self.persist();
        Some(notify)
    }

    /// Whether the pool's job `pj` cleans those of the session before it, and counts it if so.
    /// Before anything can keep the job from being issued: the pool has cleaned them whatever
    /// the hub does with it, and takes no block on them again.
    fn sv1_note_clean(&mut self, pj: &PoolJob, force: bool) -> bool {
        let clean = force || pj.clean_jobs || self.upstream_tip != Some(pj.prev_hash);
        if let Some(l) = self.sv2.sv1.as_mut() {
            l.clean_gen += u64::from(clean);
        }
        clean
    }

    /// Build, insert and announce an SV1 pool job on snapshot `snapshot_seq`.
    #[allow(clippy::too_many_arguments)]
    fn sv1_issue(
        &mut self,
        pj: &PoolJob,
        height: u32,
        template_id: u64,
        snapshot_seq: u32,
        session: u64,
        pool: String,
        clean: bool,
    ) -> JobNotify {
        let (pool_target, pool_bits) = target_of(pj.difficulty);
        let diffs = self
            .sv2
            .sv1
            .as_ref()
            .map(|l| l.session_diffs.clone())
            .unwrap_or_default();
        let session_targets: HashMap<u16, (U256, u32)> =
            diffs.iter().map(|(sid, d)| (*sid, target_of(*d))).collect();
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
        let clean_gen = self.sv2.sv1.as_ref().map_or(0, |l| l.clean_gen);
        let job_id = self.next_job_id;
        self.next_job_id += 1;
        let job = Job {
            job_id,
            path: Path::Upstream,
            account: None,
            template_id,
            snapshot_seq,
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
                session,
                pool,
                pool_job_id: pj.pool_job_id.clone(),
                pool_job_num: pool_job_num(&pj.pool_job_id, pj.short_job_id),
                short_job_id: pj.short_job_id,
                en2_pad_len: pj.en2_pad_len,
                job_ntime: pj.ntime,
                job_version: pj.version,
                version_mask: pj.version_mask,
                pool_target,
                pool_bits,
                session_targets: Arc::new(session_targets),
                clean_gen,
            }),
        };
        tracing::debug!(
            job_id,
            pool_job = %pj.pool_job_id,
            height,
            snapshot = snapshot_seq,
            "upstream SV1 pool job active"
        );
        self.upstream_tip = Some(job.template.prev_hash);
        let notify = JobNotify {
            max_difficulty: Some(pj.difficulty),
            version_mask: Some(pj.version_mask),
            session_ceilings: (!diffs.is_empty()).then(|| Arc::new(diffs)),
            ..Self::notify_for(&job)
        };
        self.insert_job(job);
        notify
    }

    /// An SV1 job the pool no longer takes: its session ended (a failover,
    /// a failback, the link down), or a newer job of the session cleaned it.
    pub(super) fn sv1_superseded(&self, job: &Job) -> bool {
        let Some(s) = &job.sv1 else {
            return false;
        };
        let link = self.sv2.sv1.as_ref();
        s.session != self.sv2.session || link.is_none_or(|l| s.clean_gen < l.clean_gen)
    }

    /// Queue again a block-level share the hub's own side had no room to send (`code`): the
    /// pool never saw it, and only the pool can submit it. As long as its session is up and
    /// its job taken; whether it was.
    pub(super) fn sv1_requeue(&mut self, tag: u64, code: &str) -> bool {
        if !matches!(code, "queue-full" | "in-flight-full") {
            return false;
        }
        let clean_gen = self.sv2.sv1.as_ref().map(|l| l.clean_gen);
        let Some(b) = self
            .sv1_blocks
            .get_mut(&tag)
            .filter(|b| b.is_live(self.sv2.session, clean_gen))
        else {
            return false;
        };
        b.retry = true;
        tracing::warn!(share = %b.share_hash.short(), code, "sending the SV1 pool a block-level share again");
        let share = b.share.clone();
        // Ahead of the shares that filled the queue.
        self.sv2.outbox.insert(0, Outgoing::Sv1Share { tag, share });
        true
    }

    /// Give up the blocks queued again whose job the pool has cleaned since.
    pub(super) fn sv1_drop_cleaned_retries(&mut self) {
        if self.sv1_blocks.is_empty() {
            return;
        }
        let clean_gen = self.sv2.sv1.as_ref().map(|l| l.clean_gen);
        let (session, blocks) = (self.sv2.session, &self.sv1_blocks);
        let mut dead = Vec::new();
        self.sv2.outbox.retain(|o| {
            let Outgoing::Sv1Share { tag, .. } = o else {
                return true;
            };
            let gone = blocks
                .get(tag)
                .is_some_and(|b| b.is_dead_retry(session, clean_gen));
            if gone {
                dead.push(*tag);
            }
            !gone
        });
        self.upstream_drop_shares(&dead, JOB_CLEANED);
    }

    /// Queue a share that met its SV1 job's pool target, and record it, a block-level one on
    /// disk (`sv1_submits`). One for a session that ended is recorded as dropped.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn queue_sv1_share(
        &mut self,
        job: &Job,
        s: &Sv1Job,
        share_hash: Key32,
        share: sv1_link::Sv1Share,
        block: bool,
        target_bits: u32,
        channel_id: u32,
    ) {
        let now = self.now();
        let tag = self.sv2.next_tag;
        self.sv2.next_tag += 1;
        let mut row = PoolShareRow {
            share_hash,
            job_id: job.job_id,
            pool_job_id: s.pool_job_num,
            channel_id,
            target: target_bits,
            seq: None,
            verdict: PoolVerdict::Pending,
            code: None,
            ack_seq: None,
            block,
            created_ms: now,
            updated_ms: now,
            pool: Some(s.pool.clone()),
        };
        let live = s.session == self.sv2.session && self.sv2.sv1.is_some();
        // In memory first: a block goes to the pool whether or not the database takes it.
        let kept = (block && live).then(|| share.clone());
        if let Some(share) = &kept {
            let b = Sv1Block {
                share: share.clone(),
                share_hash,
                session: s.session,
                clean_gen: s.clean_gen,
                retry: false,
            };
            self.sv1_blocks.insert(tag, b);
        }
        if !live {
            row.verdict = PoolVerdict::Dropped;
            row.code = Some("link-down".into());
            self.metrics.upstream_pool_shares[5] += 1;
        } else {
            self.sv2.outbox.push(Outgoing::Sv1Share { tag, share });
            self.sv2.pending.insert(tag, row.clone());
            self.metrics.upstream_pool_shares[0] += 1;
        }
        let r = match kept {
            Some(share) => self.store.put_sv1_block(&row, s.session, &share),
            None => self.store.put_pool_share(&row),
        };
        self.check_store("pool share", r);
    }

    /// Watchdog for a live SV1 session: no job issued within
    /// `declare_timeout_secs + custom_job_timeout_secs` of coming up, or the
    /// pool's jobs stayed behind the hub's own tip that long (a wedged pool).
    ///
    /// With no backup pools (`n == 1`), returns `Some(why)` so the session
    /// tears down and reconnects. With backups configured (`n > 1`, amendment
    /// 51), opens trouble + outage in-session and returns `None` so the hub
    /// can recover if the pool catches up before `failover_secs` or cut over
    /// to the next pool via pre-warmed make-before-break handover.
    pub fn upstream_sv1_watchdog(&mut self) -> Option<String> {
        let u = self.cfg.upstream.as_ref()?;
        let limit = crate::sv1_upstream::job_timeout(u);
        let has_backups = !u.backup.is_empty();
        let hub = self.tip.map(|t| t.0);
        let height = self.sv2.sv1.as_ref()?.job_height;
        let behind = self.sv1_behind(height);
        let l = self.sv2.sv1.as_mut()?;
        let tripped = if l.last_job.is_none() && l.up.elapsed() >= limit {
            Some(format!(
                "no job from the SV1 pool within {} s",
                limit.as_secs()
            ))
        } else if !behind {
            l.behind_since = None;
            if l.last_job.is_some() {
                l.watchdog_tripped = false;
            }
            None
        } else {
            let since = *l.behind_since.get_or_insert_with(Instant::now);
            (since.elapsed() >= limit).then(|| {
                format!(
                    "the SV1 pool's jobs stayed behind the hub's tip for {} s (job height {height}, hub tip {})",
                    limit.as_secs(),
                    hub.unwrap_or(0)
                )
            })
        };
        let why = tripped?;
        if !has_backups {
            return Some(why);
        }
        if !l.watchdog_tripped {
            l.watchdog_tripped = true;
            let now = self.now();
            self.sv2.trouble_ms.get_or_insert(now);
            self.sv2.probe.primary_since = None;
            tracing::warn!("{why}");
            self.upstream_outage_begin(&why);
        }
        None
    }

    /// The difficulty to ask a plain SV1 pool for (`mining.suggest_difficulty`)
    /// when shares are mined above its difficulty, as
    /// [`Self::upstream_retarget_due`] asks an SV2 pool: the lowest session
    /// difficulty held above it in the window.
    pub fn upstream_sv1_suggest_due(&mut self) -> Option<f64> {
        if self.sv2.sv1.as_ref()?.agent {
            return None;
        }
        let now = self.now();
        self.upstream_prune_capped(now);
        if self.sv2.capped.len() < sv2_upstream::RETARGET_MIN_SHARES
            || now.saturating_sub(self.sv2.retarget_ms) < sv2_upstream::RETARGET_WINDOW_MS
        {
            return None;
        }
        let d = self
            .sv2
            .capped
            .iter()
            .map(|(_, d)| *d)
            .fold(f64::INFINITY, f64::min);
        self.sv2.retarget_ms = now;
        self.metrics.upstream_retargets += 1;
        tracing::info!(
            shares = self.sv2.capped.len(),
            difficulty = d,
            "upstream shares mined above the SV1 pool's difficulty: suggesting a higher one"
        );
        d.is_finite().then_some(d)
    }

    /// Cut over from the live session (SV2 or SV1) to a standby SV1 pool
    /// (primary failback or forward failover, amendments 50 & 51) whose first
    /// fresh job arrived: freeze the snapshot, close the old pool's period,
    /// close any open outage, open the target pool's period at `now`, and issue
    /// the target pool's job. Returns `(new_session, notify, old_outbox,
    /// outbox_share_tags)`; the old pool's queued shares go out on the old link.
    pub fn upstream_sv1_standby_cutover(
        &mut self,
        kind: sv2_upstream::StandbyKind,
        info: SessionInfo,
        pj: PoolJob,
    ) -> anyhow::Result<(u64, JobNotify, Vec<Outgoing>, Vec<u64>)> {
        self.sv2.standby_in_flight = false;
        self.ensure_standby_cutover_eligible(kind)?;
        let height = btc::coinbase_height(&pj.pool_coinb1).unwrap_or(0);
        if self.sv1_behind(height) {
            let msg = if kind.is_failback() {
                "the primary's job is behind the hub's tip"
            } else {
                "the standby pool's job is behind the hub's tip"
            };
            self.on_standby_cutover_rejected(kind, msg);
            anyhow::bail!("{msg}");
        }
        let template_id = self.state.next_template_id;
        self.state.next_template_id += 1;
        let header = self.take_snapshot(Path::Upstream, template_id)?;

        let now = self.now();
        let (to_name, old_out, out_tags) = self.upstream_cutover_transition(kind, now);

        let session = self.upstream_sv1_link_up(&info);
        let clean = self.sv1_note_clean(&pj, true);
        let notify = self.sv1_issue(
            &pj,
            height,
            template_id,
            header.snapshot_seq,
            session,
            to_name,
            clean,
        );
        if let Some(l) = self.sv2.sv1.as_mut() {
            l.job_height = height;
            l.last_job = Some(Instant::now());
        }
        self.upstream_refresh_ms = now;
        self.metrics.upstream_jobs_active += 1;
        self.upstream_took_job_at(now);
        self.persist();
        Ok((session, notify, old_out, out_tags))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_job_number_is_the_short_id_or_a_hash() {
        assert_eq!(pool_job_num("7", Some(7)), 7);
        let a = pool_job_num("6577f0a1", None);
        assert_eq!(a, pool_job_num("6577f0a1", None));
        assert_ne!(a, pool_job_num("6577f0a2", None));
    }

    fn pool_job(mask: u32, now_s: u32) -> PoolJob {
        PoolJob {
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
            ntime: now_s,
            clean_jobs: true,
            difficulty: 1.0 / 8192.0,
            version_mask: mask,
        }
    }

    /// Review findings HIGH-1, HIGH-2 and LOW-1: a session id's `0x05`
    /// difficulty binds the live jobs both ways and is forgotten when the id
    /// is closed or reused; a narrower version mask goes out with the newest
    /// job again, the earlier job keeping its own, and a share outside its
    /// job's mask is refused.
    #[test]
    fn session_difficulties_and_masks_follow_the_pool() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let mut e = super::super::split_auto::test_engine(clock.clone(), Default::default());
        let info = SessionInfo {
            mode: sv1_link::NegotiatedMode::BtcAgent {
                verrol: true,
                subres: true,
            },
            extranonce1: vec![0xaa],
            extranonce2_size: 8,
            version_mask: 0x1fff_e000,
            difficulty: 1.0 / 8192.0,
        };
        let session = e.upstream_sv1_link_up(&info);
        let now_s = (clock.now_ms() / 1000) as u32;
        let n = e
            .upstream_sv1_event(session, Sv1Event::JobActive(pool_job(0x1fff_e000, now_s)))
            .expect("the pool's job issued");
        assert_eq!(n.version_mask, Some(0x1fff_e000));
        let first = e.current_job_on(Path::Upstream).unwrap().job_id;
        let pool_target = target_of(1.0 / 8192.0);
        let sv1 = |e: &Engine| {
            e.current_job_on(Path::Upstream)
                .unwrap()
                .sv1
                .clone()
                .unwrap()
        };
        e.downstream_session_opened(7);

        // A raised difficulty binds the live job; no ceiling went down.
        let raised = Sv1Event::SessionDifficultyChanged {
            session_ids: vec![7],
            difficulty: 4.0,
        };
        assert!(e.upstream_sv1_event(session, raised).is_none());
        assert_eq!(sv1(&e).target_for(&[0, 0, 0, 7]).0, target_of(4.0).0);
        // A lower one binds it too, and the job goes out again with it.
        let lowered = Sv1Event::SessionDifficultyChanged {
            session_ids: vec![7],
            difficulty: 1.0 / 65536.0,
        };
        let n = e.upstream_sv1_event(session, lowered).expect("re-issued");
        let c = n.session_ceilings.as_ref().unwrap()[&7];
        assert!((c - 1.0 / 65536.0).abs() < 1e-12, "{c}");
        assert_eq!(
            sv1(&e).target_for(&[0, 0, 0, 7]).0,
            target_of(1.0 / 65536.0).0
        );
        assert!(e.jobs[&first]
            .sv1
            .as_ref()
            .unwrap()
            .session_targets
            .contains_key(&7));

        // The session goes: its difficulty with it, the ceilings out again.
        e.downstream_session_closed(7);
        assert!(!e.sv2.sv1.as_ref().unwrap().session_diffs.contains_key(&7));
        assert!(e
            .jobs
            .values()
            .filter_map(|j| j.sv1.as_ref())
            .all(|s| !s.session_targets.contains_key(&7)));
        let n = e.upstream_sv1_republish_due().expect("ceilings out again");
        assert_eq!(n.session_ceilings, None);
        assert!(e.upstream_sv1_republish_due().is_none());
        // A new session on the id is at the pool's target.
        e.downstream_session_opened(7);
        assert_eq!(sv1(&e).target_for(&[0, 0, 0, 7]).0, pool_target.0);

        // A narrower mask: the newest job again with it; the earlier keeps its own.
        let before = e.current_job_on(Path::Upstream).unwrap().job_id;
        let n = e
            .upstream_sv1_event(session, Sv1Event::VersionMaskChanged { mask: 0x0000_6000 })
            .expect("re-issued with the narrower mask");
        assert_eq!(n.version_mask, Some(0x0000_6000));
        let newest = e.current_job_on(Path::Upstream).unwrap().clone();
        assert_ne!(newest.job_id, before);
        assert!(!newest.clean);
        assert_eq!(
            e.jobs[&before].sv1.as_ref().unwrap().version_mask,
            0x1fff_e000
        );
        // The same mask again changes nothing.
        assert!(e
            .upstream_sv1_event(session, Sv1Event::VersionMaskChanged { mask: 0x0000_6000 })
            .is_none());
        // A share rolling a bit outside its job's mask is refused before
        // anything is credited or sent.
        let p = SubmitParams {
            extranonce1: vec![0, 0, 0, 7],
            extranonce2: vec![0, 0, 0, 1],
            job_id: newest.job_id,
            ntime: now_s,
            nonce: 0,
            version: 0x2000_0000 ^ 0x0800_0000,
            target: hubledger::target::target_from_difficulty(1.0 / 65536.0),
        };
        let miner = SigningKey::from_seed("sv1-mask").pubkey();
        match e.submit(miner, "w", &p) {
            Err(SubmitError::Invalid(why)) => assert!(why.contains("pool's mask"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert!(!e
            .sv2
            .outbox
            .iter()
            .any(|o| matches!(o, Outgoing::Sv1Share { .. })));
    }

    /// A plain SV1 session with the pool's job out, and that job.
    fn sv1_up(clock: &Clock) -> (Engine, u64, Job) {
        let mut e = super::super::split_auto::test_engine(clock.clone(), Default::default());
        let info = SessionInfo {
            mode: sv1_link::NegotiatedMode::StandardSv1,
            extranonce1: vec![0xaa],
            extranonce2_size: 8,
            version_mask: 0x1fff_e000,
            difficulty: 1.0 / 8192.0,
        };
        let session = e.upstream_sv1_link_up(&info);
        let now_s = (clock.now_ms() / 1000) as u32;
        let mut pj = pool_job(0x1fff_e000, now_s);
        pj.nbits = 0x1f7f_ffff;
        e.upstream_sv1_event(session, Sv1Event::JobActive(pj))
            .expect("the pool's job issued");
        let job = e.current_job_on(Path::Upstream).unwrap().clone();
        (e, session, job)
    }

    fn sent(e: &mut Engine) -> Vec<(u64, sv1_link::Sv1Share)> {
        e.take_upstream_out()
            .into_iter()
            .filter_map(|o| match o {
                Outgoing::Sv1Share { tag, share } => Some((tag, share)),
                _ => None,
            })
            .collect()
    }

    fn verdict(e: &Engine, share: &Key32) -> (String, Option<String>, i64) {
        e.store
            .conn()
            .query_row(
                "SELECT verdict, code, (SELECT COUNT(*) FROM sv1_submits s
                   WHERE s.share_hash = p.share_hash)
                 FROM pool_shares p WHERE share_hash = ?1",
                [&share.0[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
    }

    /// Only the pool can submit a block found on its job. One is on disk before the miner is
    /// answered, and is sent again when the hub's own queue had no room for it, for as long as
    /// the session and the job live; the pool's verdict, or the session's end, closes it.
    #[test]
    fn a_block_for_an_sv1_pool_outlives_a_full_queue() {
        use super::super::tests::grind_job_share;
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let (mut e, session, job) = sv1_up(&clock);
        let miner = SigningKey::from_seed("sv1-block").pubkey();
        let dropped = |tag, reason: &str| Sv1Event::ShareDropped {
            tag,
            reason: reason.into(),
        };

        let before = crate::store::durable_commits();
        let p = grind_job_share(&job, true);
        let block = e.submit(miner, "w", &p).unwrap().share_hash;
        assert!(crate::store::durable_commits() > before);
        assert_eq!(verdict(&e, &block), ("pending".into(), None, 1));
        let first = sent(&mut e);
        assert_eq!(first.len(), 1);
        let tag = first[0].0;

        // The command queue, then the client's window.
        e.upstream_drop_shares(&[tag], "queue-full");
        assert_eq!(sent(&mut e), first);
        e.upstream_sv1_event(session, dropped(tag, "in-flight-full"));
        assert_eq!(sent(&mut e), first);
        assert_eq!(verdict(&e, &block), ("pending".into(), None, 1));
        e.upstream_sv1_event(session, Sv1Event::ShareAccepted { tag, seq: 1 });
        assert_eq!(verdict(&e, &block), ("accepted".into(), None, 0));
        assert!(e.sv1_blocks.is_empty());

        // Any other share is dropped as before, and so is a block once its session went.
        let mut p = p;
        let mut found = Vec::new();
        for n in 1..=2u8 {
            let q = super::super::tests::grind_share(&job, n, p.target, true);
            found.push(e.submit(miner, "w", &q).unwrap().share_hash);
            p = q;
        }
        let out = sent(&mut e);
        e.upstream_sv1_event(session, dropped(out[0].0, "version-mask-violation"));
        let (v, code, kept) = verdict(&e, &found[0]);
        assert_eq!((&v[..], kept), ("dropped", 0));
        assert_eq!(code.as_deref(), Some("version-mask-violation"));
        e.upstream_link_down("reset");
        assert_eq!(verdict(&e, &found[1]).2, 0);
        e.upstream_drop_shares(&[out[1].0], "queue-full");
        assert!(sent(&mut e).is_empty());
    }

    /// The database fails as a block for the pool is written, and another is found after: both
    /// go to the pool.
    #[test]
    fn a_block_the_database_could_not_take_is_sent_to_the_sv1_pool() {
        use super::super::tests::grind_share;
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let (mut e, _, job) = sv1_up(&clock);
        e.store
            .conn()
            .execute_batch("PRAGMA query_only = 1")
            .unwrap();
        let miner = SigningKey::from_seed("sv1-block").pubkey();
        let target = from_compact(0x207f_ffff);
        for fill in [1, 2, 2] {
            let p = grind_share(&job, fill, target, true);
            assert!(e.submit(miner, "w", &p).is_err());
        }
        assert!(e.storage_error.is_some());
        let en2: Vec<[u8; 4]> = sent(&mut e).iter().map(|(_, s)| s.miner_en2).collect();
        assert_eq!(en2, [[1; 4], [2; 4]]);
    }

    #[test]
    fn a_share_takes_its_btcagent_sessions_target() {
        let (t, bits) = target_of(1.0);
        let (ts, sbits) = target_of(4.0);
        let job = Sv1Job {
            session: 1,
            pool: "p".into(),
            pool_job_id: "1".into(),
            pool_job_num: 1,
            short_job_id: Some(1),
            en2_pad_len: 0,
            job_ntime: 0,
            job_version: 0x2000_0000,
            version_mask: 0x1fff_e000,
            pool_target: t,
            pool_bits: bits,
            session_targets: Arc::new(HashMap::from([(7u16, (ts, sbits))])),
            clean_gen: 0,
        };
        assert_eq!(job.target_for(&[0, 0, 0, 7]), (ts, sbits, 7));
        assert_eq!(job.target_for(&[0, 0, 0, 8]), (t, bits, 8));
        assert_eq!(job.target_for(&[1, 0, 0, 7]), (t, bits, 0));
    }
}
