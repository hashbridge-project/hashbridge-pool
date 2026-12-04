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
                self.sv1_tighten(Some(&session_ids), difficulty);
            }
            Sv1Event::VersionMaskChanged { mask } => {
                if let Some(l) = self.sv2.sv1.as_mut() {
                    l.version_mask = mask;
                }
                tracing::info!(mask = %format!("{mask:08x}"), "the SV1 pool changed its version-rolling mask: later jobs take it");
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
                self.pool_share_final(tag, PoolVerdict::Dropped, Some(reason), None)
            }
            Sv1Event::Disconnected { .. } => {}
        }
        None
    }

    /// The pool raised a difficulty while its jobs are out: the session's
    /// live jobs take the harder target at once (a pool may judge shares on
    /// them by it), so no share the pool would refuse as low is sent. A lower
    /// one waits for the next job: a share meeting the old target meets it.
    fn sv1_tighten(&mut self, sids: Option<&[u16]>, difficulty: f64) {
        if !difficulty.is_finite() || difficulty <= 0.0 {
            return;
        }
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
                        if t < cur {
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
    }

    /// The pool sent a job: freeze an upstream snapshot, then issue it with
    /// the pool's difficulty (and `btcagent` session difficulties) as its
    /// ceilings and the pool's version mask. A job behind the hub's own tip
    /// is not issued (its work would be stale): a pool stuck on an old tip
    /// takes no job, and the watchdog moves the hub on.
    fn upstream_sv1_job(&mut self, pj: PoolJob) -> Option<JobNotify> {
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
        let notify = self.sv1_issue(&pj, height, template_id, header.snapshot_seq, session, pool);
        self.upstream_refresh_ms = self.now();
        self.metrics.upstream_jobs_active += 1;
        if let Some(l) = self.sv2.sv1.as_mut() {
            l.last_job = Some(Instant::now());
            l.behind_since = None;
        }
        self.upstream_took_job();
        self.persist();
        Some(notify)
    }

    /// Build, insert and announce an SV1 pool job on snapshot `snapshot_seq`.
    fn sv1_issue(
        &mut self,
        pj: &PoolJob,
        height: u32,
        template_id: u64,
        snapshot_seq: u32,
        session: u64,
        pool: String,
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
        let clean = pj.clean_jobs || self.upstream_tip != Some(pj.prev_hash);
        let job_id = self.next_job_id;
        self.next_job_id += 1;
        let job = Job {
            job_id,
            path: Path::Upstream,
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
        if s.session != self.sv2.session || self.sv2.sv1.is_none() {
            return true;
        }
        use std::ops::Bound::{Excluded, Unbounded};
        self.jobs
            .range((Excluded(job.job_id), Unbounded))
            .any(|(_, j)| j.clean && j.sv1.as_ref().is_some_and(|n| n.session == s.session))
    }

    /// Queue a share that met its SV1 job's pool target, and record it. One
    /// for a session that ended is recorded as dropped.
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
        if s.session != self.sv2.session || self.sv2.sv1.is_none() {
            row.verdict = PoolVerdict::Dropped;
            row.code = Some("link-down".into());
            self.metrics.upstream_pool_shares[5] += 1;
        } else {
            self.sv2.outbox.push(Outgoing::Sv1Share { tag, share });
            self.sv2.pending.insert(tag, row.clone());
            self.metrics.upstream_pool_shares[0] += 1;
        }
        let r = self.store.put_pool_share(&row);
        self.check_store("pool share", r);
    }

    /// Why the SV1 session should end now, if it should: no job issued
    /// `declare_timeout_secs + custom_job_timeout_secs` after it came up, or
    /// the pool's jobs behind the hub's own tip that long (a pool wedged on
    /// an old tip). Its end opens an outage, and `failover_secs` of it moves
    /// the hub to the next pool.
    pub fn upstream_sv1_watchdog(&mut self) -> Option<String> {
        let limit = crate::sv1_upstream::job_timeout(self.cfg.upstream.as_ref()?);
        let hub = self.tip.map(|t| t.0);
        let height = self.sv2.sv1.as_ref()?.job_height;
        let behind = self.sv1_behind(height);
        let l = self.sv2.sv1.as_mut()?;
        if l.last_job.is_none() && l.up.elapsed() >= limit {
            return Some(format!(
                "no job from the SV1 pool within {} s",
                limit.as_secs()
            ));
        }
        if !behind {
            l.behind_since = None;
            return None;
        }
        let since = *l.behind_since.get_or_insert_with(Instant::now);
        (since.elapsed() >= limit).then(|| {
            format!(
                "the SV1 pool's jobs stayed behind the hub's tip for {} s (job height {height}, hub tip {})",
                limit.as_secs(),
                hub.unwrap_or(0)
            )
        })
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

    /// Cut over from the live backup session (SV2 or SV1) to a standby SV1
    /// primary whose first job just arrived: freeze the snapshot, close the
    /// backup's period and open the primary's at the same moment (no
    /// outage), and issue the primary's job. Returns `(new_session, notify,
    /// backup_outbox, outbox_share_tags)`; the backup's queued shares go out
    /// on the backup's handle.
    pub fn upstream_sv1_failback_cutover(
        &mut self,
        info: SessionInfo,
        pj: PoolJob,
    ) -> anyhow::Result<(u64, JobNotify, Vec<Outgoing>, Vec<u64>)> {
        self.sv2.standby_in_flight = false;
        if let Some(e) = &self.storage_error {
            anyhow::bail!("hub stopped: {e}");
        }
        anyhow::ensure!(
            self.sv2.active != 0 && self.upstream_session_up(),
            "backup session is no longer active"
        );
        let height = btc::coinbase_height(&pj.pool_coinb1).unwrap_or(0);
        if self.sv1_behind(height) {
            let msg = "the primary's job is behind the hub's tip";
            self.upstream_failback_failed(msg);
            anyhow::bail!("{msg}");
        }
        let template_id = self.state.next_template_id;
        self.state.next_template_id += 1;
        let header = self.take_snapshot(Path::Upstream, template_id)?;

        let now = self.now();
        let pools = self.upstream_pools();
        let (from, to) = (&pools[self.sv2.active], &pools[0]);
        let why = format!("failing back to {}", to.name);
        let backup_out = std::mem::take(&mut self.sv2.outbox);
        let mut out_tags = Vec::new();
        for o in &backup_out {
            match o {
                Outgoing::Share { tag, .. } | Outgoing::Sv1Share { tag, .. } => out_tags.push(*tag),
                _ => {}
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
            self.pool_share_final(tag, PoolVerdict::Unconfirmed, Some("failback".into()), None);
        }
        self.upstream_close_period_at(now, &why);
        tracing::info!(from = %from.name, to = %to.name, pool = %to.pool, "upstream: {why}");
        self.metrics.upstream_failbacks += 1;
        let to_name = to.name.clone();
        self.sv2.active = 0;
        self.sv2.next_active = None;
        self.sv2.switching = None;
        self.sv2.trouble_ms = None;
        self.sv2.retarget_pending = false;
        self.sv2.capped.clear();
        let p = &mut self.sv2.probe;
        p.ok_since = None;
        p.ready_tip = None;
        p.failed_back_ms = Some(now);
        p.primary_since = Some(now);
        p.next_ms = p.next_after(now);
        p.failback_gen = p.failback_gen.wrapping_add(1);

        let session = self.upstream_sv1_link_up(&info);
        let notify = self.sv1_issue(
            &pj,
            height,
            template_id,
            header.snapshot_seq,
            session,
            to_name,
        );
        if let Some(l) = self.sv2.sv1.as_mut() {
            l.job_height = height;
            l.last_job = Some(Instant::now());
        }
        self.upstream_refresh_ms = now;
        self.metrics.upstream_jobs_active += 1;
        self.upstream_took_job_at(now);
        self.persist();
        Ok((session, notify, backup_out, out_tags))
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
        };
        assert_eq!(job.target_for(&[0, 0, 0, 7]), (ts, sbits, 7));
        assert_eq!(job.target_for(&[0, 0, 0, 8]), (t, bits, 8));
        assert_eq!(job.target_for(&[1, 0, 0, 7]), (t, bits, 0));
    }
}
