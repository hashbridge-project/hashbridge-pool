//! The upstream path's FPPS accounting, arrangement 1 (TDR 06 §5.5 to §5.7,
//! build step 5; `hubledger::fpps` has the method).
//!
//! - **Terms (U1).** With `[upstream]` the hub publishes its upstream terms
//!   as a hash chain of kind-1383 events: at start, a new version whenever the
//!   config says something the newest version does not. Version 1 takes effect
//!   at once (no miner relied on earlier terms, as a first payout binding
//!   takes effect at once); a change takes effect 24 h after it is published.
//!   A receipt is valued under the version in force at its signed time.
//! - **Obligations (U2).** `settle_days` after a UTC day closes, and once the
//!   chain's median time past has passed its end, the hub computes the day's
//!   rate from the chain and each miner's obligation from its upstream
//!   receipts, and credits it to the ledger (`path = upstream`, `period_day`)
//!   in one transaction with the day's rows: the FPPS value `V`, the miner's
//!   donation (the rate its leaf commits in the snapshot current at the day's
//!   close) and the hub fee off it, the project's donation. Mode A pays the
//!   miner's one balance. Days are settled in order, from the day version 1
//!   took effect.
//! - **Pool payments.** The hub reads each new block for outputs paying its
//!   upstream payout script (outside coinbases) and records them by the UTC
//!   day of the block. It reconciles them with its obligations cumulatively in
//!   `/upstream/statements`; what the pool paid does not change what the hub
//!   owes.
//!
//! The chain reads (the day's headers and `getblockstats`, the scanned
//! blocks) run outside the engine lock, in the accounting loop ([`run`]): a
//! plan is taken under the lock, the reads done without it, and the result
//! applied under it, or dropped if the scan or the next day moved meanwhile.
//! What stays under the lock is the store's work: a day's receipts summed in
//! SQL and its settlement transaction, and the payments found.
use super::*;
use crate::chain::{RateCache, RateChain};
use crate::state::{UpstreamDayRow, UpstreamPaymentRow};
use crate::store::{BlockReward, PoolShareCount};
use crate::SharedEngine;
use hubledger::fpps::{self as hf, PoolTerms, Terms, TermsVersion, METHOD, TERMS_DELAY_S};

/// Blocks read for the pool's payments per round.
const SCAN_BATCH: u32 = 20;
/// How far a reorg rewinds the payment scan when no block scanned before it is recorded.
const SCAN_REWIND: u32 = 10;
/// How long before a day that is not final yet is tried again.
const NOT_FINAL_RETRY_MS: u64 = 10_000;
const ERROR_RETRY_MS: u64 = 60_000;

/// Settlement and payment-scan state; the store has the durable copy.
#[derive(Debug, Default)]
pub(super) struct FppsState {
    /// The newest settled UTC day (days since the epoch).
    pub last_settled: Option<u64>,
    /// No settlement attempt before this.
    pub next_try_ms: u64,
    /// The next height to read for payments and the hash of the one below.
    pub scan: Option<(u32, Option<Key32>)>,
    /// The last settlement error alerted, so a stuck day alerts once.
    pub last_error: Option<String>,
    /// What `/upstream/statements` sums, for the days that can no longer change.
    pub statements: std::cell::RefCell<StatementCache>,
}

/// Per-day sums `/upstream/statements` reads, kept for the days that can no longer change,
/// so that a request reads only the newest days' rows and not every row since the first
/// day, under the engine's lock.
#[derive(Debug, Default)]
pub(super) struct StatementCache {
    /// The pool shares of each day, by verdict, code and target, through `pool_through`:
    /// days every one of whose shares has its final verdict.
    pool: BTreeMap<u64, Vec<PoolShareCount>>,
    pool_through: Option<u64>,
    /// The obligations of each settled day, summed over miners and terms versions
    /// (`[value, gross, donation, fee, net, rows]`), through `owed_through`.
    owed: BTreeMap<u64, [u64; 6]>,
    owed_through: Option<u64>,
}

impl Engine {
    /// At start: the terms chain and the settlement state from the store,
    /// then a new terms version if `[upstream]` says something else.
    pub(super) fn load_upstream_accounting(&mut self) -> anyhow::Result<()> {
        let events = self.store.terms()?;
        let (versions, problems) = hf::check_terms_chain_by(&self.store.keys().all(), &events);
        for (seq, why) in &problems {
            tracing::warn!(seq, "the stored upstream terms: version {seq} {why}");
        }
        self.terms = versions;
        self.fpps.last_settled = self.store.last_settled_day()?;
        self.fpps.scan = self.store.upstream_scan()?;
        self.sync_terms()?;
        Ok(())
    }

    /// The terms `[upstream]` says, before they have a place in the chain.
    fn config_terms(&self) -> anyhow::Result<Option<Terms>> {
        let Some(u) = &self.cfg.upstream else {
            return Ok(None);
        };
        let script = self
            .cfg
            .upstream_payout_script()?
            .unwrap_or_else(|| self.payout_script.clone());
        let payout_address = btc::script_to_address(&script, &self.cfg.network.chain)
            .unwrap_or_else(|_| hex::encode(&script));
        // Every configured pool, the primary first (TDR 06b §4.3): any change
        // to the list is a terms change; moving between them is not.
        Ok(Some(Terms {
            seq: 0,
            prev: None,
            effective_from: 0,
            pools: u
                .pools()
                .into_iter()
                .map(|p| PoolTerms {
                    name: p.name,
                    mining_url: p.pool,
                    jds_url: p.jds,
                    authority_pubkey: p.authority_pubkey,
                    user_identity: p.user_identity,
                    scheme: p.scheme,
                    pool_fee_bps: p.pool_fee_bps,
                    // Only SV1 pools name their protocol: an SV2 hub's
                    // terms keep their bytes, and an upgrade publishes no
                    // new version (amendment 50).
                    protocol: (p.protocol == "sv1").then(|| "sv1".to_string()),
                })
                .collect(),
            arrangements: if u.allow_miner_accounts {
                vec![1, 2]
            } else {
                vec![1]
            },
            hub_fee_bps: self.cfg.identity.fee_bps,
            donation_bps: self.cfg.identity.donation_bps,
            settle_days: u.settle_days,
            fpps_method: METHOD.into(),
            payout_address,
            // The split is a published term (TDR 06 §5.4, step 6): what `x`
            // means, and the parameters `split=auto`'s fraction comes from.
            split: Some(hubledger::split_auto::SplitTerms {
                default: self.default_split().label(),
                share_interval_s: self.cfg.split.auto_share_interval_secs,
                target_blocks_per_month: self.cfg.split.auto_target_blocks_per_month,
                floor_bps: self.cfg.split.auto_floor_bps,
            }),
        }))
    }

    /// Publish a terms version when `[upstream]` (or the hub's fee and
    /// donation) differs from the newest one (TDR 06 §5.6), at start or after
    /// a config change. Version 1 takes effect at once, a change 24 h after
    /// it is published, and until then the version before it applies.
    /// Returns the new version's number.
    pub fn sync_terms(&mut self) -> anyhow::Result<Option<u32>> {
        let Some(want) = self.config_terms()? else {
            return Ok(None);
        };
        let last = self.terms.last();
        if last.is_some_and(|v| v.terms.same_policy(&want)) {
            return Ok(None);
        }
        let now_s = self.now() / 1000;
        let seq = last.map_or(1, |v| v.terms.seq + 1);
        let delay = match (seq, self.cfg.cheats.late_terms) {
            (1, _) => 0,
            // The `late_terms` cheat applies a change an hour after it.
            (_, true) => 3_600,
            _ => TERMS_DELAY_S,
        };
        let effective_from = match last {
            Some(v) => (now_s + delay).max(v.terms.effective_from + 1),
            None => now_s + delay,
        };
        let terms = Terms {
            seq,
            prev: last.map(|v| v.event.id.clone()),
            effective_from,
            ..want
        };
        let event = terms.to_event(&self.key, now_s, &self.cfg.network.chain);
        self.store.put_terms(seq, effective_from, &event)?;
        if seq == 1 {
            tracing::info!(
                pool_fee_bps = terms.pool_fee_bps(),
                "upstream terms version 1 published, in force now"
            );
        } else {
            self.alert(format!(
                "upstream terms version {seq} published; it takes effect at {effective_from} (in {} s)",
                effective_from.saturating_sub(now_s)
            ));
        }
        self.terms.push(TermsVersion { event, terms });
        Ok(Some(seq))
    }

    /// The upstream terms chain, oldest first.
    pub fn terms_chain(&self) -> &[TermsVersion] {
        &self.terms
    }

    /// The terms a receipt signed at `ms` is valued under.
    pub fn terms_at(&self, ms: u64) -> Option<&TermsVersion> {
        hf::in_force(&self.terms, ms)
    }

    /// Whether an upstream job's tip is no longer the upstream path's: the
    /// tip of the newest upstream job issued, and for a custom job also the
    /// tip of the newest job set declared to the pool (the test
    /// `queue_pool_share` makes, so the work the hub credits and the work it
    /// sends the pool agree). A switch between paths on one tip
    /// (`clean_jobs = false`) leaves a job valid; only a new tip stales it.
    pub(super) fn upstream_stale(&self, job: &Job) -> bool {
        let prev = job.template.prev_hash;
        if self.upstream_tip.is_some_and(|t| t != prev) {
            return true;
        }
        job.sv2.is_some() && self.sv2.declared_tip.is_some_and(|t| t != prev)
    }

    /// Whether the hub keeps upstream accounting: it has (or had) terms.
    pub fn upstream_accounting_enabled(&self) -> bool {
        !self.terms.is_empty()
    }

    /// The next day to settle, and when it is due.
    fn next_settlement(&self) -> Option<(u64, u64)> {
        let first = hf::first_day(&self.terms)?;
        let day = self.fpps.last_settled.map_or(first, |d| d + 1);
        let end_ms = (day + 1) * DAY_MS;
        // The terms in force at the day's close say how long after it.
        let settle_days = hf::in_force(&self.terms, end_ms - 1).map_or(1, |v| v.terms.settle_days);
        Some((day, end_ms + settle_days as u64 * DAY_MS))
    }

    /// Step 1 of the accounting loop, under the engine lock and with no
    /// chain read: what to read next. `None` when there is nothing to do.
    pub fn accounting_plan(&self) -> Option<AccountingPlan> {
        if self.terms.is_empty() || self.storage_error.is_some() {
            return None;
        }
        let now = self.now();
        let scan = match self.cfg.upstream_payout_script() {
            Ok(Some(script)) => Some(ScanPlan {
                script,
                position: self.fpps.scan,
                scanned: match self.store.scanned_blocks() {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!("reading the scanned blocks: {e:#}");
                        return None;
                    }
                },
                // A first scan starts with the blocks of the first day to settle, so that
                // it has their rewards: a pruned node has dropped them by settlement.
                start_s: hf::first_day(&self.terms)
                    .map(|d| (d * hf::DAY_S).saturating_sub(hf::PAST_SLACK_S)),
            }),
            _ => None,
        };
        let settle = self
            .next_settlement()
            .filter(|(_, due)| now >= *due && now >= self.fpps.next_try_ms)
            .map(|(day, _)| {
                let first = hf::first_day(&self.terms).unwrap_or(day);
                let mut previous = None;
                if day > first {
                    match self.store.upstream_rates(day - 1, day - 1) {
                        Ok(rows) => previous = rows.into_iter().next().map(|(r, _)| r),
                        Err(e) => tracing::warn!("reading the upstream rates: {e:#}"),
                    }
                }
                // The rewards the scan recorded for blocks that may count on the day, the
                // day before included for a first day with none of its own.
                let rewards = self
                    .store
                    .block_rewards(
                        day.saturating_sub(1) * hf::DAY_S,
                        (day + 1) * hf::DAY_S + hf::PAST_SLACK_S,
                    )
                    .unwrap_or_else(|e| {
                        tracing::warn!("reading the recorded block rewards: {e:#}");
                        Vec::new()
                    });
                SettlePlan {
                    day,
                    first_day: first,
                    previous,
                    rewards,
                }
            });
        if scan.is_none() && settle.is_none() {
            return None;
        }
        Some(AccountingPlan {
            chain: self.chain.clone(),
            now_ms: now,
            scan,
            settle,
        })
    }

    /// Step 3, under the engine lock: apply what [`read_accounting`] read
    /// for `plan`, unless the state it planned from moved meanwhile (then the
    /// result is dropped and the next round plans again). A day's settlement
    /// writes its store rows here, in one transaction.
    pub fn apply_accounting(&mut self, plan: &AccountingPlan, reads: AccountingReads) {
        if self.storage_error.is_some() {
            return;
        }
        if let (Some(sp), Some(step)) = (&plan.scan, reads.scan) {
            if self.fpps.scan == sp.position {
                self.apply_scan(step, plan.now_ms);
            } else {
                tracing::debug!("the payment scan moved while reading: dropped");
            }
        }
        if let (Some(st), Some(rate)) = (&plan.settle, reads.rate) {
            if self.next_settlement().map(|(d, _)| d) == Some(st.day) {
                self.apply_rate(st.day, rate);
            } else {
                tracing::debug!(day = st.day, "the settled day moved while reading: dropped");
            }
        }
    }

    fn apply_scan(&mut self, step: ScanStep, now: u64) {
        match step {
            ScanStep::Idle => {}
            ScanStep::Error(e) => tracing::warn!("reading blocks for the pool's payments: {e}"),
            ScanStep::Start(next) => {
                let r = self.store.put_upstream_payments(&[], &[], next, None);
                self.check_store("upstream payments", r);
                self.fpps.scan = Some((next, None));
            }
            ScanStep::Pruned { from, to } => {
                self.alert(format!(
                    "blocks {from} to {} are pruned from the node, so the pool's payments in \
                     them, if any, are not counted, and a day they are dated in cannot be \
                     settled from this node",
                    to - 1
                ));
                let r = self.store.put_upstream_payments(&[], &[], to, None);
                self.check_store("upstream payments", r);
                self.fpps.scan = Some((to, None));
            }
            ScanStep::Rewind { from, below } => {
                tracing::warn!(
                    "the chain left a scanned block: reading the pool's payments again from {from}"
                );
                let r = self
                    .store
                    .rewind_upstream_payments(from, below.as_ref())
                    .map(|_| ());
                self.check_store("upstream payments", r);
                self.fpps.scan = Some((from, below));
            }
            ScanStep::Blocks {
                found,
                rewards,
                next,
                last,
            } => {
                let rows: Vec<UpstreamPaymentRow> = found
                    .into_iter()
                    .map(
                        |(txid, vout, sats, height, block_hash, block_time)| UpstreamPaymentRow {
                            txid,
                            vout,
                            sats,
                            height,
                            block_hash,
                            block_time,
                            day: block_time as u64 / hf::DAY_S,
                            seen_ms: now,
                        },
                    )
                    .collect();
                if let Err(e) =
                    self.store
                        .put_upstream_payments(&rows, &rewards, next, last.as_ref())
                {
                    self.storage_failed("upstream payments", e);
                    return;
                }
                for p in &rows {
                    tracing::info!(txid = %btc::display_hex(&p.txid.0), vout = p.vout, sats = p.sats, height = p.height, "the upstream pool paid the hub");
                    self.metrics.upstream_payments_sats += p.sats;
                }
                self.fpps.scan = Some((next, last));
            }
        }
    }

    fn apply_rate(&mut self, day: u64, rate: Result<Option<hf::DayRate>, String>) {
        let now = self.now();
        let rate = match rate {
            Ok(Some(r)) => r,
            // Not final: the chain's median time past has not passed the
            // day's end, so a block could still be dated in it.
            Ok(None) => {
                self.fpps.next_try_ms = now + NOT_FINAL_RETRY_MS;
                return;
            }
            Err(e) => {
                let msg = format!(
                    "upstream day {} not settled: the chain's rate: {e}",
                    sv2_upstream::day_label(day)
                );
                if self.fpps.last_error.as_ref() != Some(&msg) {
                    self.fpps.last_error = Some(msg.clone());
                    self.alert(msg);
                }
                self.fpps.next_try_ms = now + ERROR_RETRY_MS;
                return;
            }
        };
        if let Err(e) = self.settle_day(day, &rate, now) {
            self.storage_failed("upstream day", e);
            return;
        }
        self.fpps.last_error = None;
        self.fpps.last_settled = Some(day);
        self.exposure_settled(day);
        // No day left to settle counts a block dated before the day before this one's.
        if let Err(e) = self
            .store
            .prune_block_rewards(day.saturating_sub(1) * hf::DAY_S)
        {
            tracing::warn!("pruning the recorded block rewards: {e:#}");
        }
        // The next day, if it is due too, on the next round.
        self.fpps.next_try_ms = now;
    }

    /// Day `day` cut where terms versions take effect, in ms: each piece is valued under the
    /// version in force at its start.
    pub(super) fn terms_pieces(&self, day: u64) -> Vec<(u64, u64)> {
        let (start, end) = (day * DAY_MS, (day + 1) * DAY_MS);
        let mut cuts = vec![start];
        cuts.extend(
            self.terms
                .iter()
                .map(|v| v.effective_ms())
                .filter(|ms| (start + 1..end).contains(ms)),
        );
        cuts.push(end);
        cuts.windows(2).map(|w| (w[0], w[1])).collect()
    }

    /// Write day `day`'s obligations at `rate`: the day's upstream work,
    /// summed in SQL per miner, target and terms version, and one
    /// transaction (the store's work stays under the engine lock, like the
    /// other settlements).
    fn settle_day(&mut self, day: u64, rate: &hf::DayRate, now: u64) -> anyhow::Result<()> {
        let end = (day + 1) * DAY_MS;
        let mut work: BTreeMap<Key32, BTreeMap<u32, (u128, u32)>> = BTreeMap::new();
        let mut early = 0u64;
        for (from, to) in self.terms_pieces(day) {
            let seq = hf::in_force(&self.terms, from).map(|v| v.terms.seq);
            for (npub, target, n) in self.store.upstream_work(from, to)? {
                match seq {
                    Some(seq) => {
                        let e = work.entry(npub).or_default().entry(seq).or_default();
                        e.0 = e.0.saturating_add(n as u128 * share_weight(target) as u128);
                        e.1 += n as u32;
                    }
                    None => early += n,
                }
            }
        }
        // The snapshot current at the day's close gives each miner's rate.
        let closing = self.store.snapshot_before(Path::Upstream, end)?;
        // Without it no day is settled: the hub's default rate, and no script, are not what the
        // miners agreed to, and a day is settled once.
        let leaves: HashMap<Key32, LedgerLeaf> = match closing {
            Some(seq) => self
                .read_snapshot(Path::Upstream, seq)?
                .ok_or_else(|| anyhow::anyhow!("its closing snapshot {seq} is gone"))?
                .leaves
                .into_iter()
                .map(|l| (l.miner_npub, l))
                .collect(),
            None => HashMap::new(),
        };
        let mut rows = Vec::new();
        let mut entries = Vec::new();
        let mut scripts = Vec::new();
        let mut project = 0u64;
        for (npub, by_seq) in work {
            let leaf = leaves.get(&npub);
            for (seq, (work, n)) in by_seq {
                let Some(v) = self.terms.iter().find(|v| v.terms.seq == seq) else {
                    continue;
                };
                let bps = leaf
                    .and_then(|l| l.donation_bps)
                    .unwrap_or(v.terms.donation_bps);
                let mut value =
                    hf::fpps_value(work, rate.bits, rate.reward_sats, v.terms.pool_fee_bps());
                if self.cfg.cheats.fpps_short {
                    value = (value as u128 * 9 / 10) as u64;
                }
                let o = hf::obligation(value, bps, v.terms.hub_fee_bps);
                let entry = |kind, sats: u64, neg: bool| LedgerEntry {
                    npub,
                    path: Path::Upstream,
                    kind,
                    sats: if neg { -(sats as i64) } else { sats as i64 },
                    block_hash: None,
                    snapshot_seq: closing,
                    txid: None,
                    created_ms: now,
                    period_day: Some(day),
                };
                if o.value > 0 {
                    entries.push(entry(EntryKind::Credit, o.value, false));
                }
                if o.donation > 0 {
                    entries.push(entry(EntryKind::Donation, o.donation, true));
                }
                if o.fee > 0 {
                    entries.push(entry(EntryKind::HubFee, o.fee, true));
                }
                project += o.donation;
                rows.push(UpstreamDayRow {
                    day,
                    npub,
                    terms_seq: seq,
                    work,
                    receipts: n,
                    snapshot_seq: closing,
                    donation_bps: bps,
                    value_sats: o.value,
                    gross_sats: o.gross,
                    donation_sats: o.donation,
                    fee_sats: o.fee,
                    net_sats: o.net,
                    settled_ms: now,
                });
            }
            // Mode A pays the miner where its leaf says, else its binding.
            let script = leaf
                .map(|l| l.payout_script.clone())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    self.state
                        .bindings
                        .get(&npub)
                        .and_then(|b| b.active.as_ref())
                        .map(|b| b.payout_script.clone())
                });
            if let Some(s) = script {
                scripts.push((npub, s));
            }
        }
        if project > 0 {
            entries.push(LedgerEntry {
                npub: PROJECT_ACCOUNT,
                path: Path::Upstream,
                kind: EntryKind::Donation,
                sats: project as i64,
                block_hash: None,
                snapshot_seq: closing,
                txid: None,
                created_ms: now,
                period_day: Some(day),
            });
        }
        if early > 0 {
            self.alert(format!(
                "{early} upstream receipts of {} predate the hub's first terms version: not valued",
                sv2_upstream::day_label(day)
            ));
        }
        self.store
            .settle_upstream_day(rate, &rows, &entries, &scripts, now)?;
        let total: u64 = rows.iter().map(|r| r.value_sats).sum();
        tracing::info!(
            day = %sv2_upstream::day_label(day),
            miners = rows.len(),
            obligation_sats = total,
            reward = rate.reward_sats,
            bits = format_args!("{:08x}", rate.bits),
            source = ?rate.source,
            "upstream day settled"
        );
        self.metrics.upstream_days_settled += 1;
        self.metrics.upstream_obligation_sats += total;
        self.state.push_entries(entries);
        for (npub, script) in scripts {
            self.state.pay_scripts.insert(npub, ScriptHex(script));
        }
        Ok(())
    }

    /// Upstream receipts older than this may go: their day is settled, and
    /// `receipts_days_after_maturity` days have passed since.
    pub(super) fn upstream_receipt_cutoff(&self, now: u64) -> Option<u64> {
        let settled_end = (self.fpps.last_settled? + 1) * DAY_MS;
        let keep = self.cfg.storage.receipts_days_after_maturity as u64 * DAY_MS;
        Some(settled_end.min(now.checked_sub(keep)?)).filter(|c| *c > 0)
    }

    // ---- API bodies (TDR 06 §5.11) ----

    fn no_terms(&self) -> Result<(), ApiError> {
        if self.terms.is_empty() {
            return Err(ApiError::NotFound(
                "this hub has no upstream terms ([upstream])".into(),
            ));
        }
        Ok(())
    }

    /// `/upstream/terms`: every terms version with its kind-1383 event.
    pub fn upstream_terms_body(&self) -> Result<Value, ApiError> {
        self.no_terms()?;
        let now = self.now();
        let force = hf::in_force(&self.terms, now).map(|v| v.terms.seq);
        Ok(json!({
            "method": METHOD,
            "delay_secs": TERMS_DELAY_S,
            "in_force": force,
            "first_day": hf::first_day(&self.terms).map(sv2_upstream::day_label),
            "terms": self.terms.iter().map(|v| json!({
                "seq": v.terms.seq,
                "event_id": v.event.id,
                "created_at": v.event.created_at,
                "effective_from": v.terms.effective_from,
                "status": if Some(v.terms.seq) == force {
                    "in_force"
                } else if v.effective_ms() > now {
                    "pending"
                } else {
                    "superseded"
                },
                "terms": v.terms,
                "event": v.event,
            })).collect::<Vec<_>>(),
        }))
    }

    /// `/upstream/days/:miner`: per settled UTC day in `[from_ms, to_ms)`, the
    /// day's rate, the miner's obligation per terms version (`W`, `V`, the
    /// donation rate and the snapshot it came from, the split), and the
    /// ledger entries written for it.
    pub fn upstream_days_body(
        &self,
        npub: &Key32,
        from_ms: u64,
        to_ms: u64,
    ) -> Result<Value, ApiError> {
        self.no_terms()?;
        let internal = |e: anyhow::Error| ApiError::Internal(format!("{e:#}"));
        let (from_day, to_day) = (from_ms / DAY_MS, to_ms.saturating_sub(1) / DAY_MS);
        let rows = self
            .store
            .upstream_days(Some(npub), from_day, to_day)
            .map_err(internal)?;
        let rates: BTreeMap<u64, hf::DayRate> = self
            .store
            .upstream_rates(from_day, to_day)
            .map_err(internal)?
            .into_iter()
            .map(|(r, _)| (r.day, r))
            .collect();
        // The miner's own entries, from the store's index by account.
        let stored = self
            .store
            .upstream_entries(npub, from_day, to_day)
            .map_err(internal)?;
        let mut entries: BTreeMap<u64, Vec<&LedgerEntry>> = BTreeMap::new();
        for e in &stored {
            entries
                .entry(e.period_day.unwrap_or_default())
                .or_default()
                .push(e);
        }
        let mut days: BTreeMap<u64, Vec<&UpstreamDayRow>> = BTreeMap::new();
        for r in &rows {
            days.entry(r.day).or_default().push(r);
        }
        let list: Vec<Value> = days
            .iter()
            .map(|(day, rows)| {
                let es = entries.get(day).cloned().unwrap_or_default();
                let credited_sats: i64 = es.iter().map(|e| e.sats).sum();
                json!({
                    "day": day,
                    "label": sv2_upstream::day_label(*day),
                    "rate": rates.get(day),
                    "obligations": rows.iter().map(|r| json!({
                        "terms_seq": r.terms_seq,
                        "work": r.work.to_string(),
                        "receipts": r.receipts,
                        "snapshot_seq": r.snapshot_seq,
                        "donation_bps": r.donation_bps,
                        "value_sats": r.value_sats,
                        "gross_sats": r.gross_sats,
                        "donation_sats": r.donation_sats,
                        "hub_fee_sats": r.fee_sats,
                        "net_sats": r.net_sats,
                        "settled_ms": r.settled_ms,
                    })).collect::<Vec<_>>(),
                    "entries": es.iter().map(|e| json!({
                        "kind": e.kind,
                        "sats": e.sats,
                        "snapshot_seq": e.snapshot_seq,
                        "created_ms": e.created_ms,
                    })).collect::<Vec<_>>(),
                    "credited_sats": credited_sats,
                })
            })
            .collect();
        Ok(json!({
            "miner": npub,
            "method": METHOD,
            "first_day": hf::first_day(&self.terms),
            "settled_through": self.fpps.last_settled,
            "from_ms": from_ms,
            "to_ms": to_ms,
            "days": list,
        }))
    }

    /// The FPPS part of `/upstream/statements` (TDR 06 §5.11) for the days in
    /// `[from_day, to_day]`, by day: whether it is settled and at what rate,
    /// the obligation (all miners), what the pool owes for the work it
    /// accepted at the same rate and fee, the pool's payments, and the running
    /// totals since the first day, whose difference is what the hub carried.
    /// Reconciled cumulatively: a pool may carry small amounts to later days.
    pub(super) fn statement_fpps(
        &self,
        from_day: u64,
        to_day: u64,
        accepted_work: &BTreeMap<u64, u128>,
    ) -> anyhow::Result<BTreeMap<u64, Value>> {
        let mut out = BTreeMap::new();
        if self.terms.is_empty() {
            return Ok(out);
        }
        let rates: BTreeMap<u64, hf::DayRate> = self
            .store
            .upstream_rates(0, to_day)?
            .into_iter()
            .map(|(r, _)| (r.day, r))
            .collect();
        // A settled day's obligations never change: summed once, and kept.
        if let Some(last) = self.fpps.last_settled {
            let mut c = self.fpps.statements.borrow_mut();
            if c.owed_through.is_none_or(|t| t < last) {
                let from = c.owed_through.map_or(0, |t| t + 1);
                for (day, t) in self.store.upstream_day_totals(from, last)? {
                    c.owed.insert(day, t);
                }
                c.owed_through = Some(last);
            }
        }
        let cache = self.fpps.statements.borrow();
        let owed = &cache.owed;
        let mut paid: BTreeMap<u64, Vec<UpstreamPaymentRow>> = BTreeMap::new();
        for p in self.store.upstream_payments(0, to_day)? {
            paid.entry(p.day).or_default().push(p);
        }
        let first = hf::first_day(&self.terms).unwrap_or(from_day);
        let to_day = to_day.min(self.now() / DAY_MS + 1);
        let (mut c_owed, mut c_pool, mut c_paid) = (0u64, 0u64, 0u64);
        for day in first..=to_day {
            let rate = rates.get(&day);
            let o = owed.get(&day).copied().unwrap_or_default();
            let pool_value = rate.map(|r| {
                let fee = hf::in_force(&self.terms, (day + 1) * DAY_MS - 1)
                    .map_or(0, |v| v.terms.pool_fee_bps());
                hf::fpps_value(
                    accepted_work.get(&day).copied().unwrap_or(0),
                    r.bits,
                    r.reward_sats,
                    fee,
                )
            });
            let payments = paid.get(&day).cloned().unwrap_or_default();
            let paid_sats: u64 = payments.iter().map(|p| p.sats).sum();
            c_owed += o[0];
            c_pool += pool_value.unwrap_or(0);
            c_paid += paid_sats;
            if day < from_day {
                continue;
            }
            out.insert(
                day,
                json!({
                    "settled": rate.is_some(),
                    "rate": rate,
                    "obligation": {
                        "miners": o[5],
                        "value_sats": o[0],
                        "gross_sats": o[1],
                        "donation_sats": o[2],
                        "hub_fee_sats": o[3],
                        "net_sats": o[4],
                    },
                    "pool_value_sats": pool_value,
                    "payments": payments.iter().map(|p| json!({
                        "txid": btc::display_hex(&p.txid.0),
                        "vout": p.vout,
                        "sats": p.sats,
                        "height": p.height,
                    })).collect::<Vec<_>>(),
                    "payments_sats": paid_sats,
                    "cumulative": {
                        "obligation_sats": c_owed,
                        "pool_value_sats": c_pool,
                        "payments_sats": c_paid,
                        "carried_sats": c_owed as i64 - c_paid as i64,
                    },
                }),
            );
        }
        Ok(out)
    }

    /// `pool_shares` counted per day, by verdict, code and target, for those created in
    /// `[from_ms, to_ms)` ([`Store::pool_share_counts`]). Whole days whose every share has
    /// its final verdict come from [`StatementCache`]; only the rest is read.
    pub(super) fn pool_share_counts(
        &self,
        from_ms: u64,
        to_ms: u64,
    ) -> anyhow::Result<Vec<PoolShareCount>> {
        // Days ended a day ago at the least, a pool's verdicts long in, are kept once read.
        let today = self.now() / DAY_MS;
        let ripe = today.checked_sub(2);
        let mut c = self.fpps.statements.borrow_mut();
        if let Some(ripe) = ripe.filter(|r| c.pool_through.is_none_or(|t| t < *r)) {
            let from = match c.pool_through {
                Some(t) => t + 1,
                None => self
                    .store
                    .first_pool_share_ms()?
                    .map_or(ripe + 1, |ms| ms / DAY_MS),
            };
            let mut days: BTreeMap<u64, Vec<PoolShareCount>> = BTreeMap::new();
            if from <= ripe {
                for r in self
                    .store
                    .pool_share_counts(from * DAY_MS, (ripe + 1) * DAY_MS)?
                {
                    days.entry(r.day).or_default().push(r);
                }
            }
            // A share still waiting for its verdict keeps its day, and every later one, out;
            // for a week at most, since a crash leaves a share sent and never answered.
            let mut through = from.checked_sub(1).or(c.pool_through);
            for day in from..=ripe {
                let rows = days.remove(&day).unwrap_or_default();
                if day + 7 > today && rows.iter().any(|r| !r.verdict.is_final()) {
                    break;
                }
                if !rows.is_empty() {
                    c.pool.insert(day, rows);
                }
                through = Some(day);
            }
            c.pool_through = through.or(c.pool_through);
        }
        // Whole days in the window that the cache has; the edges are read.
        let first = from_ms.div_ceil(DAY_MS);
        let end = (to_ms / DAY_MS).min(c.pool_through.map_or(0, |t| t + 1));
        if first >= end {
            return self.store.pool_share_counts(from_ms, to_ms);
        }
        let mut out = self.store.pool_share_counts(from_ms, first * DAY_MS)?;
        for rows in c.pool.range(first..end).map(|(_, r)| r) {
            out.extend(rows.iter().cloned());
        }
        out.extend(self.store.pool_share_counts(end * DAY_MS, to_ms)?);
        Ok(out)
    }

    /// The FPPS metrics.
    pub(super) fn fpps_metrics(&self) -> String {
        let m = &self.metrics;
        let seq = hf::in_force(&self.terms, self.now()).map_or(0, |v| v.terms.seq);
        format!(
            "# TYPE hb_upstream_terms_seq gauge\nhb_upstream_terms_seq {seq}\n\
             # TYPE hb_upstream_stale_shares_total counter\nhb_upstream_stale_shares_total {}\n\
             # TYPE hb_upstream_days_settled_total counter\nhb_upstream_days_settled_total {}\n\
             # TYPE hb_upstream_obligation_sats_total counter\nhb_upstream_obligation_sats_total {}\n\
             # TYPE hb_upstream_payments_sats_total counter\nhb_upstream_payments_sats_total {}\n",
            m.upstream_stale_shares,
            m.upstream_days_settled,
            m.upstream_obligation_sats,
            m.upstream_payments_sats,
        )
    }
}

// ---- the accounting loop: plan under the lock, read outside it, apply under it ----

/// What the accounting loop reads next ([`Engine::accounting_plan`]).
pub struct AccountingPlan {
    pub chain: Arc<dyn ChainBackend>,
    /// The engine's time when it planned (payments seen are stamped with it).
    pub now_ms: u64,
    /// The payment scan, when the hub has an upstream payout script.
    pub scan: Option<ScanPlan>,
    /// The next day to settle, when it is due.
    pub settle: Option<SettlePlan>,
}

/// The payment scan's script and position (next height to read, hash of the
/// block below it); no position before the first scan, which starts at the first
/// block whose median time past reaches `start_s`, or after the tip.
pub struct ScanPlan {
    pub script: Vec<u8>,
    pub position: Option<(u32, Option<Key32>)>,
    /// `(height, hash)` of the blocks scanned and still recorded, newest first: where a chain
    /// that left some of them left it is looked for among these.
    pub scanned: Vec<(u32, Key32)>,
    pub start_s: Option<u64>,
}

/// The day to settle, the terms' first day, the previous day's stored rate (a
/// day without blocks takes it), and the rewards the scan recorded for blocks
/// around the day, which a pruned node can no longer give.
pub struct SettlePlan {
    pub day: u64,
    pub first_day: u64,
    pub previous: Option<hf::DayRate>,
    pub rewards: Vec<BlockReward>,
}

/// What the payment scan read.
#[derive(Debug)]
pub enum ScanStep {
    /// Nothing new.
    Idle,
    Error(String),
    /// The first scan: start at this height (the block after the tip).
    Start(u32),
    /// The block below the position is no longer the one scanned (a reorg):
    /// forget the payments from this height, the first the chain does not share with what was
    /// scanned, and read again from it. `below` is the block under it, if it is known.
    Rewind {
        from: u32,
        below: Option<Key32>,
    },
    /// Blocks read: the outputs paying the script, `(txid, vout, sats,
    /// height, block hash, block time)`, the blocks' rewards as `getblockstats`
    /// gave them, and the new position.
    Blocks {
        found: Vec<FoundPayment>,
        rewards: Vec<BlockReward>,
        next: u32,
        last: Option<Key32>,
    },
    /// The node has pruned the blocks from `from` up to `to`: the scan goes on from `to`.
    Pruned {
        from: u32,
        to: u32,
    },
}

/// Bitcoin Core keeps at least this many of the newest blocks however it prunes; a scan
/// that far behind asks whether what it wants next is gone.
const PRUNE_KEEPS: u32 = 288;

/// An output paying the hub's upstream payout script: `(txid, vout, sats,
/// height, block hash, block time)`.
pub type FoundPayment = (Key32, u32, u64, u32, Key32, u32);

/// What [`read_accounting`] read for a plan.
pub struct AccountingReads {
    pub scan: Option<ScanStep>,
    /// The day's rate: `Ok(None)` while the day is not final.
    pub rate: Option<Result<Option<hf::DayRate>, String>>,
}

/// Step 2 of the accounting loop, outside the engine lock: every chain read
/// (the tip, the scanned blocks, the day's headers and `getblockstats`).
/// `cache` keeps a day's headers and stats across rounds, and the rates
/// computed, so a retry or a dropped result does not read the day again.
pub fn read_accounting(plan: &AccountingPlan, cache: &mut RateCache) -> AccountingReads {
    let chain = &*plan.chain;
    let scan = plan.scan.as_ref().map(|sp| read_scan(chain, sp));
    let rate = plan.settle.as_ref().map(|st| {
        cache.for_day(st.day);
        let mut memo = cache.rates.clone();
        if let Some(p) = &st.previous {
            memo.insert(p.day, p.clone());
        }
        let r = hf::rate_for(
            &mut RateChain::new(chain, cache).with_rewards(&st.rewards),
            st.day,
            st.first_day,
            &mut memo,
        );
        match &r {
            // A day not final yet is read again from the tip next time.
            Ok(None) => cache.clear_headers(),
            Ok(Some(_)) => {
                memo.retain(|d, _| *d + 1 >= st.day);
                cache.rates = memo;
            }
            Err(_) => {}
        }
        r
    });
    AccountingReads { scan, rate }
}

/// Where the chain, its tip at `tip`, parts from the blocks `sp` scanned: the one below `next`
/// is not the chain's. However deep that is, what is recorded of blocks the chain left goes, and
/// what it has in their place is read.
fn fork_of(chain: &dyn ChainBackend, sp: &ScanPlan, next: u32, tip: u32) -> ScanStep {
    for (height, hash) in sp.scanned.iter().filter(|(h, _)| *h < next && *h <= tip) {
        match chain.header_at(*height) {
            Ok(Some(hdr)) if hdr.hash == hash.0 => {
                return ScanStep::Rewind {
                    from: height + 1,
                    below: Some(*hash),
                }
            }
            Ok(_) => {}
            Err(e) => return ScanStep::Error(format!("block {height}: {e:#}")),
        }
    }
    // It has none of them.
    let oldest = sp.scanned.last().map_or(next, |(h, _)| *h);
    ScanStep::Rewind {
        from: oldest.min(next.saturating_sub(SCAN_REWIND)),
        below: None,
    }
}

fn read_scan(chain: &dyn ChainBackend, sp: &ScanPlan) -> ScanStep {
    let (tip, tip_hash) = match chain.tip() {
        Ok(t) => t,
        Err(e) => return ScanStep::Error(format!("the tip: {e:#}")),
    };
    let Some((mut next, mut last)) = sp.position else {
        let Some(t) = sp.start_s else {
            return ScanStep::Start(tip + 1);
        };
        let mut cache = RateCache::default();
        return match hf::first_mtp_at_least(&mut RateChain::new(chain, &mut cache), t) {
            Ok(Some(h)) => ScanStep::Start(h),
            Ok(None) => ScanStep::Start(tip + 1),
            Err(e) => ScanStep::Error(format!("where to start: {e}")),
        };
    };
    // Nothing new, unless the chain's tip is not the block scanned at its height: it left that
    // one, for a chain no longer than it was, or shorter with more work. A node that is only
    // behind, reading its chain again say, has the same block there.
    if next > tip {
        let there = match last {
            Some(h) if next == tip + 1 => Some(h),
            _ => sp.scanned.iter().find(|(h, _)| *h == tip).map(|(_, h)| *h),
        };
        return match there {
            Some(h) if h.0 != tip_hash => fork_of(chain, sp, next, tip),
            _ => ScanStep::Idle,
        };
    }
    // Pruned from under the scan: as when the hub was down longer than the node keeps
    // blocks. Asked when the scan is that far behind, or a block would not read.
    let pruned = |next: u32| match chain.prune_height() {
        Ok(Some(low)) if next < low => Some(ScanStep::Pruned {
            from: next,
            to: low,
        }),
        Ok(_) => None,
        Err(e) => Some(ScanStep::Error(format!("the node's prune height: {e:#}"))),
    };
    if tip.saturating_sub(next) >= PRUNE_KEEPS {
        if let Some(step) = pruned(next) {
            return step;
        }
    }
    if let (Some(h), true) = (last, next > 0) {
        match chain.header_at(next - 1) {
            Ok(Some(hdr)) if hdr.hash == h.0 => {}
            Ok(_) => return fork_of(chain, sp, next, tip),
            Err(e) => return ScanStep::Error(format!("block {}: {e:#}", next - 1)),
        }
    }
    let start = next;
    let mut found = Vec::new();
    let mut rewards = Vec::new();
    let mut error = None;
    while next <= tip && next - start < SCAN_BATCH {
        let (hash, txs) = match chain.block_txs_at(next) {
            Ok(Some(b)) => b,
            Ok(None) => break,
            Err(e) => {
                if next == start {
                    if let Some(step) = pruned(next) {
                        return step;
                    }
                }
                error = Some(format!("block {next}: {e:#}"));
                break;
            }
        };
        let time = match chain.header_at(next) {
            Ok(Some(h)) if h.hash == hash => h.facts.time,
            Ok(_) => break,
            Err(e) => {
                error = Some(format!("block {next}: {e:#}"));
                break;
            }
        };
        // Its reward, for the day it is dated in: the node holds the block now, and may
        // not when that day is settled. Without it the settlement asks the node then.
        match chain.reward_at(next) {
            Ok((subsidy, totalfee)) => rewards.push(BlockReward {
                height: next,
                hash: Key32(hash),
                time,
                subsidy,
                totalfee,
            }),
            Err(e) => tracing::debug!("block {next}'s reward: {e:#}"),
        }
        for tx in txs.iter().skip(1) {
            for (vout, o) in tx.outputs.iter().enumerate() {
                if o.script == sp.script && o.value > 0 {
                    found.push((
                        Key32(tx.txid),
                        vout as u32,
                        o.value,
                        next,
                        Key32(hash),
                        time,
                    ));
                }
            }
        }
        last = Some(Key32(hash));
        next += 1;
    }
    match (next == start, error) {
        (true, Some(e)) => ScanStep::Error(e),
        (true, None) => ScanStep::Idle,
        (false, _) => ScanStep::Blocks {
            found,
            rewards,
            next,
            last,
        },
    }
}

/// The upstream accounting loop, beside the drivers on a hub with terms:
/// each round plans under the engine lock ([`Engine::accounting_plan`]),
/// reads the chain outside it ([`read_accounting`], on a blocking thread)
/// and applies the result under it ([`Engine::apply_accounting`]), which
/// drops it if the state moved in between. `tick` reads nothing for it.
pub async fn run(engine: SharedEngine, poll_ms: u64) {
    let poll = std::time::Duration::from_millis(poll_ms.max(50));
    let mut cache = Some(RateCache::default());
    loop {
        let plan = engine.lock().unwrap().accounting_plan();
        if let Some(plan) = plan {
            let mut c = cache.take().unwrap_or_default();
            let read = tokio::task::spawn_blocking(move || {
                let r = read_accounting(&plan, &mut c);
                (plan, c, r)
            })
            .await;
            match read {
                Ok((plan, c, reads)) => {
                    cache = Some(c);
                    engine.lock().unwrap().apply_accounting(&plan, reads);
                }
                // A bug in one read must not end upstream accounting, unseen, for good:
                // the next round plans again with an empty cache.
                Err(err) => tracing::error!("upstream accounting read panicked: {err}"),
            }
        }
        tokio::time::sleep(poll).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{HeaderInfo, Template};
    use hubledger::fpps::{MemChain, RateSource};
    use std::sync::Mutex;

    /// A payment in the test chain: height, txid, script, sats.
    type Pay = (u32, Hash32, Vec<u8>, u64);

    /// A chain for the engine: `MemChain`'s blocks, a payment table and a
    /// template on its tip. Its node may prune: below `pruned_below` only
    /// headers are left, as in Bitcoin Core.
    struct Chain {
        mem: Mutex<MemChain>,
        pays: Mutex<Vec<Pay>>,
        pruned_below: Mutex<u32>,
        /// The blocks from here on are another branch's than [`Chain::hash`] says.
        forked_at: Mutex<Option<u32>>,
    }

    impl Chain {
        fn new(blocks: &[(u32, u32, u64, u64)]) -> Self {
            Self {
                mem: Mutex::new(MemChain::from_times(blocks)),
                pays: Mutex::new(vec![]),
                pruned_below: Mutex::new(0),
                forked_at: Mutex::new(None),
            }
        }

        fn hash(h: u32) -> Hash32 {
            hubledger::sha256(&h.to_le_bytes())
        }

        /// The block at `h` as the chain is now.
        fn at(&self, h: u32) -> Hash32 {
            match *self.forked_at.lock().unwrap() {
                Some(f) if h >= f => hubledger::sha256(&[&h.to_le_bytes()[..], b"fork"].concat()),
                _ => Self::hash(h),
            }
        }

        fn held(&self, height: u32) -> anyhow::Result<()> {
            if height < *self.pruned_below.lock().unwrap() {
                anyhow::bail!("Block not available (pruned data)");
            }
            Ok(())
        }
    }

    impl ChainBackend for Chain {
        fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn template(&self) -> anyhow::Result<Template> {
            let m = self.mem.lock().unwrap();
            let tip = m.blocks.last().unwrap().facts;
            Ok(Template {
                height: tip.height + 1,
                prev_hash: self.at(tip.height),
                version: 0x2000_0000,
                bits: 0x207f_ffff,
                curtime: tip.time + 1,
                mintime: tip.time,
                coinbase_value: 1,
                txids: vec![],
                wtxids: vec![],
                txs: vec![],
                witness_commitment: None,
            })
        }
        fn tip(&self) -> anyhow::Result<(u32, Hash32)> {
            let h = self.mem.lock().unwrap().blocks.len() as u32 - 1;
            Ok((h, self.at(h)))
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
        fn header_at(&self, height: u32) -> anyhow::Result<Option<HeaderInfo>> {
            let m = self.mem.lock().unwrap();
            Ok(m.blocks.get(height as usize).map(|b| HeaderInfo {
                hash: self.at(height),
                facts: b.facts,
            }))
        }
        fn reward_at(&self, height: u32) -> anyhow::Result<(u64, u64)> {
            self.held(height)?;
            let b = self.mem.lock().unwrap().blocks[height as usize];
            Ok((b.subsidy, b.totalfee))
        }
        fn prune_height(&self) -> anyhow::Result<Option<u32>> {
            let p = *self.pruned_below.lock().unwrap();
            Ok((p > 0).then_some(p))
        }
        fn block_txs_at(&self, height: u32) -> anyhow::Result<Option<(Hash32, Vec<btc::BlockTx>)>> {
            if height as usize >= self.mem.lock().unwrap().blocks.len() {
                return Ok(None);
            }
            self.held(height)?;
            let mut txs = vec![btc::BlockTx {
                txid: [0xcb; 32],
                outputs: vec![],
            }];
            for (h, txid, script, sats) in self.pays.lock().unwrap().iter() {
                if *h == height {
                    txs.push(btc::BlockTx {
                        txid: *txid,
                        outputs: vec![TxOut {
                            value: *sats,
                            script: script.clone(),
                        }],
                    });
                }
            }
            Ok(Some((self.at(height), txs)))
        }
    }

    /// One round of the accounting loop, synchronously.
    fn step(e: &mut Engine) {
        if let Some(p) = e.accounting_plan() {
            let r = read_accounting(&p, &mut RateCache::default());
            e.apply_accounting(&p, r);
        }
    }

    fn cfg(hub_script: &[u8]) -> HubConfig {
        let c = HubConfig::from_toml(&format!(
            "[identity]\n\
             hub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"\n\
             payout_script = \"{}\"\n\
             fee_bps = 100\ndonation_bps = 100\n\
             [[stratum]]\npath = \"split\"\n\
             [split]\ndefault = 50\n\
             [upstream]\n\
             pool = \"pool.example:33333\"\n\
             jds = \"pool.example:33334\"\n\
             authority_pubkey = \"9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72\"\n\
             user_identity = \"hub1\"\n\
             pool_fee_bps = 200\nsettle_days = 0\n",
            hex::encode(hub_script)
        ))
        .unwrap();
        c
    }

    const SUB: u64 = 312_500_000;

    fn backup_pool(name: &str) -> crate::config::PoolCfg {
        crate::config::PoolCfg {
            name: name.into(),
            pool: format!("{name}.example:3333"),
            jds: format!("{name}.example:3334"),
            authority_pubkey: "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72".into(),
            user_identity: "hub1".into(),
            protocol: "sv2".into(),
            agent: "auto".into(),
            password: "x".into(),
            scheme: "fpps".into(),
            pool_fee_bps: 400,
        }
    }

    fn terms_engine(day0: u64) -> Engine {
        let chain = Arc::new(Chain::new(&[((day0 * 86_400) as u32, 0x1d00_ffff, SUB, 0)]));
        Engine::with_clock(
            cfg(&[0x51, 0x20, 9, 9]),
            SigningKey::from_seed("terms-pools"),
            chain,
            None,
            None,
            Clock::starting_at(day0 * DAY_MS + 3_600_000),
        )
        .unwrap()
    }

    /// TDR 06b §4.3: the terms list every configured pool, the primary first
    /// and unchanged; what is owed still reads the primary's fee.
    #[test]
    fn config_terms_list_every_pool_in_order() {
        let mut e = terms_engine(20_000);
        let before = e.config_terms().unwrap().unwrap().pools;
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].name, "pool.example");
        e.cfg
            .upstream
            .as_mut()
            .unwrap()
            .backup
            .push(backup_pool("b1"));
        let t = e.config_terms().unwrap().unwrap();
        assert_eq!(t.pools.len(), 2);
        assert_eq!(t.pools[0], before[0]);
        assert_eq!(
            (
                t.pools[1].name.as_str(),
                t.pools[1].mining_url.as_str(),
                t.pools[1].pool_fee_bps
            ),
            ("b1", "b1.example:3333", 400)
        );
        assert_eq!(t.pool_fee_bps(), 200);
    }

    /// A backup added is a terms change: version 2, in force a day later.
    #[test]
    fn adding_a_backup_publishes_a_version_a_day_later() {
        let mut e = terms_engine(20_000);
        assert_eq!(e.terms_chain().len(), 1);
        e.cfg
            .upstream
            .as_mut()
            .unwrap()
            .backup
            .push(backup_pool("b1"));
        assert_eq!(e.sync_terms().unwrap(), Some(2));
        let v2 = &e.terms_chain()[1];
        assert_eq!(v2.terms.effective_from, v2.event.created_at + 86_400);
        assert_eq!(v2.terms.pools.len(), 2);
    }

    /// The failover settings are not terms, and a config from before backups
    /// publishes nothing new.
    #[test]
    fn an_upgrade_with_no_backups_publishes_nothing() {
        let mut e = terms_engine(20_000);
        assert_eq!(e.sync_terms().unwrap(), None);
        let u = e.cfg.upstream.as_mut().unwrap();
        u.failover_secs = 5;
        u.failback_secs = 0;
        assert_eq!(e.sync_terms().unwrap(), None);
        e.cfg.upstream.as_mut().unwrap().name = Some("pool.example".into());
        assert_eq!(e.sync_terms().unwrap(), None);
    }

    /// The engine publishes terms version 1 at once and a change 24 h out;
    /// settles each UTC day once it is final, at the method's rate and with
    /// the miner's committed donation rate; and reads the pool's payments
    /// from the chain. Receipts are written by hand, signed at chosen times.
    #[test]
    fn terms_days_and_payments() {
        let day0 = 20_000u64;
        let t = |d: u64, s: u64| (d * 86_400 + s) as u32;
        // Blocks every 10 minutes from the day before day0 to 22:00 on day0 + 1.
        let mut blocks = Vec::new();
        let mut s = (day0 - 1) * 86_400;
        while s < (day0 + 1) * 86_400 + 79_200 {
            blocks.push((s as u32, 0x1d00_ffff, SUB, 1_000));
            s += 600;
        }
        let chain = Arc::new(Chain::new(&blocks));
        let hub_script = vec![
            0x00, 0x14, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        ];
        let clock = Clock::starting_at(day0 * DAY_MS + 3_600_000);
        let mut e = Engine::with_clock(
            cfg(&hub_script),
            SigningKey::from_seed("fpps-engine"),
            chain.clone(),
            None,
            None,
            clock.clone(),
        )
        .unwrap();
        assert_eq!(e.terms_chain().len(), 1);
        let v1 = e.terms_chain()[0].clone();
        assert_eq!(v1.terms.effective_from, day0 * 86_400 + 3_600);
        assert_eq!(v1.event.created_at, v1.terms.effective_from);
        assert_eq!(v1.terms.pool_fee_bps(), 200);
        // The same config publishes nothing; a change publishes version 2,
        // in force 24 h later.
        assert_eq!(e.sync_terms().unwrap(), None);
        e.cfg.upstream.as_mut().unwrap().pool_fee_bps = 300;
        assert_eq!(e.sync_terms().unwrap(), Some(2));
        let v2 = e.terms_chain()[1].clone();
        assert_eq!(v2.terms.effective_from, v2.event.created_at + 86_400);
        assert_eq!(v2.terms.prev.as_deref(), Some(v1.event.id.as_str()));
        assert!(
            hf::check_terms_chain(&e.hub_npub(), &[v1.event.clone(), v2.event.clone()])
                .1
                .is_empty()
        );
        assert_eq!(e.terms_at(clock.now_ms()).unwrap().terms.seq, 1);
        assert_eq!(e.terms_at(v2.effective_ms()).unwrap().terms.seq, 2);

        // A miner bound at 250 bps, with a leaf in an upstream snapshot
        // taken on day0; receipts on day0 and day0 + 1 (after version 2).
        let miner = Key32([0x11; 32]);
        let mscript = vec![0x51, 0x20, 1, 2, 3];
        e.state.bindings.insert(
            miner,
            BindingState {
                active: Some(Binding {
                    event_id: miner.hex(),
                    payout_script: mscript.clone(),
                    donation_bps: Some(250),
                    alias: None,
                    public: true,
                    created_at: 0,
                    effective_block: 0,
                    raw_event: None,
                    payout_mode: Default::default(),
                }),
                pending: None,
            },
        );
        e.state.upstream.ledger.credit(miner, 1);
        e.take_snapshot(Path::Upstream, 1).unwrap();
        let receipt = |e: &mut Engine, i: u64, ms: u64, target: u32| {
            let mut r = Receipt {
                hub_npub: e.hub_npub(),
                path: Path::Upstream,
                miner_npub: miner,
                share_hash: Key32(hubledger::sha256(&i.to_le_bytes())),
                local_target: target,
                snapshot_seq: 1,
                scale_gen: 0,
                d_fp_after: 1 << 64,
                stored_score_after: 1,
                total_stored_after: 1,
                unix_ms: ms,
                sig: [0; 64],
            };
            r.sign(&e.key);
            e.store
                .conn()
                .execute(
                    "INSERT INTO receipts (seq, share_hash, npub, path, snapshot_seq, scale_gen,
                       local_target, d_fp_after, stored_score_after, total_stored_after, unix_ms, sig)
                     VALUES (?1, ?2, ?3, 'upstream', 1, 0, ?4, '1', '1', '1', ?5, ?6)",
                    rusqlite::params![
                        i as i64,
                        &r.share_hash.0[..],
                        &miner.0[..],
                        target,
                        ms as i64,
                        &r.sig[..]
                    ],
                )
                .unwrap();
        };
        let d1 = 0x1d00_ffff; // difficulty 1: 2^16 weight, one block's worth
        receipt(&mut e, 1, day0 * DAY_MS + 4_000_000, d1);
        receipt(&mut e, 2, day0 * DAY_MS + 5_000_000, d1);
        receipt(&mut e, 3, v2.effective_ms() + 10, d1);

        // Day0 is not over: nothing to settle; the first round starts the
        // payment scan with the blocks of the first day, for their rewards.
        step(&mut e);
        assert_eq!(e.fpps.last_settled, None);
        let first = hf::first_mtp_at_least(
            &mut *chain.mem.lock().unwrap(),
            day0 * 86_400 - hf::PAST_SLACK_S,
        )
        .unwrap()
        .unwrap();
        assert!(first > 0);
        assert_eq!(e.fpps.scan, Some((first, None)));
        // After it, it is due (settle_days = 0, the chain is past its end).
        // `tick` reads no chain for it: the accounting loop does.
        clock.advance_ms(DAY_MS as i64);
        e.fpps.next_try_ms = 0;
        e.tick();
        assert_eq!(e.fpps.last_settled, None);
        // Two rounds planned from the same state: the first settles the day,
        // the second's result is dropped rather than written twice.
        let (p1, p2) = (e.accounting_plan().unwrap(), e.accounting_plan().unwrap());
        assert_eq!(p1.settle.as_ref().map(|s| s.day), Some(day0));
        let r1 = read_accounting(&p1, &mut RateCache::default());
        let r2 = read_accounting(&p2, &mut RateCache::default());
        e.apply_accounting(&p1, r1);
        assert_eq!(e.fpps.last_settled, Some(day0));
        e.apply_accounting(&p2, r2);
        assert!(e.storage_error.is_none());
        assert_eq!(e.fpps.last_settled, Some(day0));
        assert_eq!(e.store.upstream_rates(0, u64::MAX / 2).unwrap().len(), 1);
        let rows = e.store.upstream_days(Some(&miner), day0, day0).unwrap();
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        // Two difficulty-1 shares at difficulty 1: two blocks at R = SUB + 1000.
        let v = (2 * (SUB + 1_000) as u128 * 9_800 / 10_000) as u64;
        assert_eq!(
            (r.terms_seq, r.work, r.receipts, r.value_sats),
            (1, 131_072, 2, v)
        );
        assert_eq!((r.donation_bps, r.snapshot_seq), (250, Some(1)));
        let o = hf::obligation(v, 250, 100);
        assert_eq!(
            (r.gross_sats, r.fee_sats, r.net_sats),
            (o.gross, o.fee, o.net)
        );
        assert_eq!(e.state.path_balance(&miner, Path::Upstream), o.net as i64);
        assert_eq!(
            e.state.path_balance(&PROJECT_ACCOUNT, Path::Upstream),
            o.donation as i64
        );
        assert_eq!(e.state.pay_scripts[&miner].0, mscript);
        let rate = &e.store.upstream_rates(day0, day0).unwrap()[0].0;
        assert_eq!(
            (rate.source, rate.blocks, rate.reward_sats),
            (RateSource::Day, 144, SUB + 1_000)
        );
        // Day0 + 1 is not final until the chain's median time past passes
        // its end: no block yet.
        clock.advance_ms(DAY_MS as i64);
        e.fpps.next_try_ms = 0;
        step(&mut e);
        assert_eq!(e.fpps.last_settled, Some(day0));
        // Blocks on day0 + 2 to the evening: final; version 2's fee applies.
        {
            let mut m = chain.mem.lock().unwrap();
            let mut list: Vec<(u32, u32, u64, u64)> = m
                .blocks
                .iter()
                .map(|b| (b.facts.time, b.facts.bits, b.subsidy, b.totalfee))
                .collect();
            for i in 0..12 {
                list.push((t(day0 + 2, 50_000 + i * 600), 0x1d00_ffff, SUB, 1_000));
            }
            *m = MemChain::from_times(&list);
        }
        e.fpps.next_try_ms = 0;
        step(&mut e);
        assert_eq!(e.fpps.last_settled, Some(day0 + 1));
        let rows = e
            .store
            .upstream_days(Some(&miner), day0 + 1, day0 + 1)
            .unwrap();
        assert_eq!((rows[0].terms_seq, rows[0].receipts), (2, 1));
        assert_eq!(
            rows[0].value_sats,
            hf::fpps_value(65_536, 0x1d00_ffff, SUB + 1_000, 300)
        );
        let body = e.upstream_days_body(&miner, 0, u64::MAX / 2).unwrap();
        assert_eq!(body["days"].as_array().unwrap().len(), 2);
        assert_eq!(
            body["days"][0]["credited_sats"].as_i64().unwrap(),
            o.net as i64
        );

        // The pool pays the hub: a payment in a block is recorded by the
        // block's day; one at the tip is read once the scan reaches it.
        let tip = chain.tip().unwrap().0;
        let blocks_now = chain.mem.lock().unwrap().blocks.clone();
        chain
            .pays
            .lock()
            .unwrap()
            .push((tip, [0xaa; 32], hub_script.clone(), 777_000));
        let scanned_from = e.fpps.scan.unwrap().0;
        assert!(scanned_from <= tip + 1);
        // The scan started at the first day's blocks and reads 20 a round;
        // rewind to read the paying block.
        e.store.rewind_upstream_payments(tip, None).unwrap();
        e.fpps.scan = Some((tip, None));
        step(&mut e);
        let paid = e.store.upstream_payments(0, u64::MAX / 2).unwrap();
        assert_eq!(paid.len(), 1);
        assert_eq!(
            (paid[0].sats, paid[0].day),
            (777_000, blocks_now[tip as usize].facts.time as u64 / 86_400)
        );
        let st = e.statement_fpps(day0, day0 + 2, &BTreeMap::new()).unwrap();
        assert_eq!(st[&day0]["obligation"]["value_sats"], json!(v));
        assert_eq!(st[&(day0 + 2)]["payments_sats"], json!(777_000));
        assert_eq!(
            st[&(day0 + 2)]["cumulative"]["carried_sats"],
            json!(v as i64 + rows[0].value_sats as i64 - 777_000)
        );
    }

    /// A pruned node no longer has a day's blocks when the day is settled, and Core
    /// refuses `getblockstats` for them: the day is settled from the rewards the payment
    /// scan recorded while it read them. A scan the node pruned from under, far behind or
    /// not, says so once and goes on from the oldest block the node holds.
    #[test]
    fn a_pruned_node_settles_from_the_rewards_the_scan_recorded() {
        let day0 = 20_000u64;
        let mut blocks = Vec::new();
        let mut s = (day0 - 1) * 86_400;
        while s < (day0 + 1) * 86_400 + 79_200 {
            blocks.push((s as u32, 0x1d00_ffff, SUB, 2_500));
            s += 600;
        }
        let chain = Arc::new(Chain::new(&blocks));
        let tip = chain.tip().unwrap().0;
        let clock = Clock::starting_at(day0 * DAY_MS + 3_600_000);
        let mut e = Engine::with_clock(
            cfg(&[
                0x00, 0x14, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
            ]),
            SigningKey::from_seed("fpps-pruned"),
            chain.clone(),
            None,
            None,
            clock.clone(),
        )
        .unwrap();
        // The scan reads the first day's blocks and records their rewards.
        for _ in 0..100 {
            step(&mut e);
            if e.fpps.scan.is_some_and(|(next, _)| next > tip) {
                break;
            }
        }
        assert_eq!(e.fpps.scan.map(|s| s.0), Some(tip + 1));
        // The node prunes them all but the tip; the day ends, and is settled.
        *chain.pruned_below.lock().unwrap() = tip;
        assert!(chain.reward_at(tip - 200).is_err());
        clock.advance_ms(DAY_MS as i64);
        e.fpps.next_try_ms = 0;
        step(&mut e);
        assert_eq!(e.fpps.last_settled, Some(day0), "{:?}", e.alerts);
        let rate = &e.store.upstream_rates(day0, day0).unwrap()[0].0;
        assert_eq!(
            (rate.source, rate.blocks, rate.reward_sats),
            (RateSource::Day, 144, SUB + 2_500)
        );

        // Pruned from under the scan: far behind, and near the tip.
        for behind in [tip - 5, 5] {
            e.store
                .rewind_upstream_payments(tip - behind, None)
                .unwrap();
            e.fpps.scan = Some((tip - behind, None));
            let alerts = e.alerts.len();
            step(&mut e);
            assert_eq!(e.fpps.scan, Some((tip, None)), "{behind} behind");
            assert_eq!(e.alerts.len(), alerts + 1);
            assert!(e.alerts.last().unwrap().contains("pruned from the node"));
            step(&mut e);
            assert_eq!(e.fpps.scan.map(|s| s.0), Some(tip + 1));
        }
    }

    /// A chain of `n` blocks ten minutes apart from the day before `day0`, a hub on it that has
    /// scanned them all, and its payout script.
    fn scanned(n: u32, day0: u64, name: &str) -> (Engine, Arc<Chain>, Clock, Vec<u8>) {
        let start = ((day0 - 1) * 86_400) as u32;
        let blocks: Vec<_> = (0..n)
            .map(|i| (start + i * 600, 0x1d00_ffff, SUB, 1_000))
            .collect();
        let chain = Arc::new(Chain::new(&blocks));
        let script = [&[0x00, 0x14][..], &[7; 20]].concat();
        let clock = Clock::starting_at(day0 * DAY_MS + 3_600_000);
        let e = Engine::with_clock(
            cfg(&script),
            SigningKey::from_seed(name),
            chain.clone(),
            None,
            None,
            clock.clone(),
        )
        .unwrap();
        (e, chain, clock, script)
    }

    fn scan_all(e: &mut Engine, chain: &Chain) {
        let tip = chain.tip().unwrap().0;
        for _ in 0..100 {
            step(e);
            if e.fpps
                .scan
                .is_some_and(|(next, last)| next == tip + 1 && last.is_some())
            {
                return;
            }
        }
        panic!("the scan stands at {:?}, the tip at {tip}", e.fpps.scan);
    }

    /// The chain leaves 25 blocks the scan has read, which is more than it reads in a round. What
    /// the pool paid in them is no longer paid, and is read from the blocks that took their
    /// place; what it paid below the fork stands.
    #[test]
    fn a_deep_reorg_is_scanned_again_from_the_fork() {
        for shorter in [0u32, 3] {
            let (mut e, chain, _, script) = scanned(400, 20_000, "fpps-reorg");
            let (tip, fork) = (399u32, 375u32);
            let pay = |h: u32, id: u8, sats: u64| (h, [id; 32], script.clone(), sats);
            *chain.pays.lock().unwrap() = vec![
                pay(fork - 1, 1, 100),
                pay(fork, 2, 200),
                pay(fork + 2, 3, 300),
                pay(tip, 4, 400),
            ];
            scan_all(&mut e, &chain);
            let paid = |e: &Engine| -> Vec<(u32, u8, u64)> {
                let rows = e.store.upstream_payments(0, u64::MAX / 2).unwrap();
                rows.iter()
                    .map(|p| (p.height, p.txid.0[0], p.sats))
                    .collect()
            };
            assert_eq!(paid(&e).len(), 4);
            // The new chain has the first of the three, later; and may be shorter by blocks,
            // where it has more work in them.
            *chain.forked_at.lock().unwrap() = Some(fork);
            *chain.pays.lock().unwrap() = vec![pay(fork - 1, 1, 100), pay(fork + 5, 2, 200)];
            let len = chain.mem.lock().unwrap().blocks.len() - shorter as usize;
            chain.mem.lock().unwrap().blocks.truncate(len);
            scan_all(&mut e, &chain);
            assert_eq!(
                paid(&e),
                vec![(fork - 1, 1, 100), (fork + 5, 2, 200)],
                "shorter by {shorter}"
            );
            let rewards = e.store.block_rewards(0, u64::MAX / 2).unwrap();
            let tip = chain.tip().unwrap().0;
            assert_eq!(rewards.last().unwrap().height, tip);
            for r in rewards {
                assert_eq!(r.hash.0, chain.at(r.height), "block {}", r.height);
            }
        }
    }

    /// The snapshot that says what each miner donates, and where it is paid, does not read: the
    /// day is not settled on the hub's defaults, which would credit it wrong for good.
    #[test]
    fn a_day_is_not_settled_without_its_closing_snapshot() {
        let day0 = 20_000u64;
        // Two days and a half: day0 is final.
        let (mut e, chain, clock, _) = scanned(144 * 2 + 72, day0, "fpps-unreadable");
        let miner = Key32([0x11; 32]);
        e.state.upstream.ledger.credit(miner, 1);
        let seq = e.take_snapshot(Path::Upstream, 1).unwrap().snapshot_seq;
        scan_all(&mut e, &chain);
        let ms = (day0 * DAY_MS + 4_000_000) as i64;
        e.store
            .conn()
            .execute(
                "INSERT INTO receipts (seq, share_hash, npub, path, snapshot_seq, scale_gen,
                   local_target, d_fp_after, stored_score_after, total_stored_after, unix_ms, sig)
                 VALUES (1, ?1, ?2, 'upstream', 1, 0, ?3, '1', '1', '1', ?4, ?5)",
                rusqlite::params![
                    &[5u8; 32][..],
                    &miner.0[..],
                    0x1d00_ffff,
                    ms,
                    &[0u8; 64][..]
                ],
            )
            .unwrap();
        let n = e
            .store
            .conn()
            .execute(
                "UPDATE snapshots SET leaves = x'01' WHERE path = 'upstream'",
                [],
            )
            .unwrap();
        assert!(n > 0);
        e.state.upstream.snapshots.clear();
        clock.advance_ms(DAY_MS as i64);
        e.fpps.next_try_ms = 0;
        step(&mut e);
        assert_eq!(e.fpps.last_settled, None, "settled without snapshot {seq}");
        assert!(e.store.upstream_days(None, day0, day0).unwrap().is_empty());
        assert!(e.state.ledger_entries.is_empty());
        assert!(e.storage_error.is_some());
    }

    /// An upstream job is stale once the path has a job, or (a custom job)
    /// a declaration, on another tip; a path switch on one tip is not.
    #[test]
    fn upstream_staleness() {
        let chain = Arc::new(Chain::new(&[(1_000, 0x207f_ffff, SUB, 0)]));
        let mut e = Engine::new(
            cfg(&[0x51]),
            SigningKey::from_seed("stale"),
            chain.clone(),
            None,
            None,
        )
        .unwrap();
        let (a, b) = ([0xaa; 32], [0xbb; 32]);
        let job = |prev: Hash32, sv2: bool| {
            let mut template = chain.template().unwrap();
            template.prev_hash = prev;
            Job {
                job_id: 1,
                path: Path::Upstream,
                account: None,
                template_id: 1,
                template,
                snapshot_seq: 1,
                coinb1: vec![],
                coinb2: vec![],
                branch: vec![],
                fed_bits: 0,
                federated: false,
                clean: false,
                node: None,
                sv2: sv2.then(|| Sv2Job {
                    session: 1,
                    pool: "pool.example".into(),
                    sv2_job: 1,
                    pool_job_id: 1,
                    channel_id: 1,
                    pool_target: U256::MAX,
                    pool_bits: 0x207f_ffff,
                    fixed: vec![],
                    min_ntime: 0,
                }),
                sv1: None,
            }
        };
        e.upstream_tip = Some(a);
        e.sv2.declared_tip = Some(a);
        assert!(!e.upstream_stale(&job(a, true)) && !e.upstream_stale(&job(a, false)));
        // A job set declared on a new tip stales the custom jobs on the old
        // one at once; solo jobs follow the newest job issued.
        e.sv2.declared_tip = Some(b);
        assert!(e.upstream_stale(&job(a, true)));
        assert!(!e.upstream_stale(&job(a, false)));
        e.upstream_tip = Some(b);
        assert!(e.upstream_stale(&job(a, false)));
        assert!(!e.upstream_stale(&job(b, true)) && !e.upstream_stale(&job(b, false)));
    }
}
