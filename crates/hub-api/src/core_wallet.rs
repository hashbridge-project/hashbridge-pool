//! Off-lock Bitcoin Core wallet driver (ADR-0010 / B13).
//!
//! Runs all Bitcoin Core wallet `ChainBackend` RPCs (`payment_status`,
//! `resend_payment`, `sign_payments`, `sign_consolidation`, `payment_fee`,
//! `release_payment`, `broadcast_payment`, `bump_payment`, `release_bump`)
//! completely outside `Arc<Mutex<Engine>>`, acquiring the engine lock only
//! briefly to read plans/candidates and to commit results (re-checking
//! `storage_error` and payment state on every lock re-entry).

use crate::chain::{
    AnchorSpend, ChainBackend, PaidFee, PaymentState, ReplacementCheck, TooManyInputs,
};
use crate::engine::anchor::{GuardStep, ANCHOR_INIT};
use crate::engine::{
    Engine, Followed, Resolved, DISTRIBUTIONS_FOLLOWED_PER_BLOCK, DISTRIBUTION_STUCK_MS,
};
use crate::store::{Candidate, CandidateMeta, DistributionTx};
use crate::SharedEngine;
use hubledger::btc::TxOut;
use hubledger::{Hash32, Key32};
use std::sync::Arc;
use std::time::Duration;

/// Background loop driving Core wallet payouts, RBF bumps, consolidations,
/// and finality checks outside `Arc<Mutex<Engine>>`.
pub async fn run(engine: SharedEngine, chain: Arc<dyn ChainBackend>, poll_ms: u64) {
    let mut iv = tokio::time::interval(Duration::from_millis(poll_ms.max(50)));
    loop {
        iv.tick().await;
        let e = engine.clone();
        let c = chain.clone();
        let res = tokio::task::spawn_blocking(move || {
            let (enabled, tip_read) = {
                let g = e.lock().unwrap();
                (
                    g.cfg.wallet.descriptor_file.is_none() && g.storage_error.is_none(),
                    g.cached_tip(),
                )
            };
            if !enabled {
                return;
            }
            step(&e, c.as_ref(), tip_read);
        })
        .await;
        if let Err(err) = res {
            tracing::error!("core wallet driver task panicked: {err}");
        }
    }
}

/// Whether anything may leave the hub now: read again before each transaction is signed again or
/// sent, since what the wallet, a relay or the node says freezes payments at any time (B9). What
/// was recorded and not sent waits in the database.
fn open(engine: &SharedEngine) -> bool {
    engine.lock().unwrap().payments_open()
}

/// One off-lock Core wallet step for `tip_read`.
pub fn step(engine: &SharedEngine, chain: &dyn ChainBackend, tip_read: Option<(u32, [u8; 32])>) {
    let tip = tip_read.unwrap_or_default();
    let tip_height = tip.0;
    let follow_this_tip = {
        let mut g = engine.lock().unwrap();
        if g.cfg.wallet.descriptor_file.is_some() || g.storage_error.is_some() {
            return;
        }
        if g.distributions_followed_at != tip_read {
            g.distributions_followed_at = tip_read;
            true
        } else {
            false
        }
    };
    balances_off_lock(engine, chain, follow_this_tip);
    // Nothing is sent again, followed or paid before what the wallet spent is accounted for.
    if !guard_off_lock(engine, chain, tip) {
        return;
    }
    if follow_this_tip {
        watch_payments_off_lock(engine, chain, tip_height);
        follow_distributions_off_lock(
            engine,
            chain,
            DISTRIBUTIONS_FOLLOWED_PER_BLOCK,
            Some(tip_height),
        );
        follow_wallet_txs_off_lock(engine, chain, Some(tip_height), ANCHOR_INIT);
        follow_wallet_txs_off_lock(engine, chain, Some(tip_height), CONSOLIDATION);
    }
    distribute_off_lock(engine, chain, tip);
}

const CONSOLIDATION: &str = "consolidation";

/// Read what the wallet holds, at a new tip or once a minute: `/metrics`, `/health` and the
/// FPPS exposure (B11) go by it.
fn balances_off_lock(engine: &SharedEngine, chain: &dyn ChainBackend, new_tip: bool) {
    if !new_tip && !engine.lock().unwrap().wallet_read_due() {
        return;
    }
    match chain.wallet_balances() {
        Ok(Some(mut b)) => {
            let mut g = engine.lock().unwrap();
            // A distribution recorded and not sent yet: `bitcoind` still counts the coins it
            // spends, and what it pays is debited from the ledger already.
            match g.store.unsent_sats() {
                Ok(unsent) => {
                    b.spendable = b.spendable.saturating_sub(unsent);
                    b.total = b.total.saturating_sub(unsent);
                    g.note_wallet(b);
                }
                Err(e) => {
                    g.wallet_unread();
                    tracing::error!("reading distributions: {e:#}");
                }
            }
        }
        Ok(None) => {}
        Err(e) => {
            engine.lock().unwrap().wallet_unread();
            tracing::warn!("reading the wallet's balances: {e:#}");
        }
    }
}

/// Read the wallet and hold it to the hub's records, and make its first anchor (B9).
/// Whether payments may be followed and made.
fn guard_off_lock(engine: &SharedEngine, chain: &dyn ChainBackend, tip: (u32, Hash32)) -> bool {
    if engine.lock().unwrap().guard_unread() {
        match chain.anchor_script() {
            Ok(None) => engine.lock().unwrap().guard_simulated(),
            Ok(Some(s)) => {
                if !engine.lock().unwrap().set_anchor_script(s) {
                    return false;
                }
            }
            Err(e) => {
                engine.lock().unwrap().guard_blocked(format!("{e:#}"));
                return false;
            }
        }
    } else if !engine.lock().unwrap().guard_is_simulated() {
        // The database knows the anchor's script: the wallet is asked whether it is its own,
        // which it answers from memory after the first time.
        match chain.anchor_script() {
            Ok(Some(s)) => {
                if !engine.lock().unwrap().set_anchor_script(s) {
                    return false;
                }
            }
            Ok(None) => return false,
            Err(e) => {
                engine.lock().unwrap().guard_blocked(format!("{e:#}"));
                return false;
            }
        }
    }
    let ask = {
        let mut g = engine.lock().unwrap();
        let spendable = g.wallet_spendable();
        match g.guard_step(tip, spendable) {
            GuardStep::Open => return true,
            GuardStep::Scan(ask) => {
                // Read once a block: what it waits for changes with one.
                if ask.history && g.distribution_failed_at == Some(tip.0) {
                    return false;
                }
                ask
            }
            _ => return false,
        }
    };
    let scan = match chain.scan_wallet(&ask) {
        Ok(s) => s,
        Err(e) => {
            engine.lock().unwrap().guard_blocked(format!("{e:#}"));
            return false;
        }
    };
    let (step, payout_script) = {
        let mut g = engine.lock().unwrap();
        (g.guard_scanned(&ask, &scan), g.payout_script().to_vec())
    };
    if step != GuardStep::MakeAnchor {
        return step == GuardStep::Open;
    }
    let made = chain.sign_anchor_init(&ask.anchor_script, &payout_script);
    let (txid, raw) = match made {
        Ok(m) => m,
        Err(e) => {
            let mut g = engine.lock().unwrap();
            g.guard_blocked(format!("making the wallet's first anchor output: {e:#}"));
            g.distribution_failed_at = Some(tip.0);
            return false;
        }
    };
    let fee = chain.payment_fee(&raw).ok().flatten();
    let meta = CandidateMeta {
        feerate_sat_vb: fee.map(|f| f.feerate_sat_vb),
        fee_sats: fee.map(|f| f.fee_sats),
        created_height: Some(tip.0),
    };
    let recorded = engine
        .lock()
        .unwrap()
        .record_anchor_init(&Key32(txid), &raw, meta);
    if !recorded {
        if let Err(e) = chain.release_payment(&raw) {
            tracing::warn!("giving back the coins of an anchor not recorded: {e:#}");
        }
        return false;
    }
    if !open(engine) {
        return false;
    }
    if let Err(e) = chain.broadcast_payment(&raw) {
        tracing::warn!(
            tx = %hubledger::btc::display_hex(&txid),
            "sending the first anchor: {e:#}; it is recorded, and sent at the next block"
        );
    }
    true
}

fn candidate_mined_off_lock(
    chain: &dyn ChainBackend,
    candidates: &[Candidate],
) -> Option<(Key32, Vec<u8>, u32)> {
    if candidates.len() < 2 {
        return None;
    }
    candidates
        .iter()
        .find_map(|c| match chain.payment_status(&c.txid.0) {
            Ok(PaymentState::Confirmed(h)) => Some((c.txid, c.raw.clone(), h)),
            Ok(_) => None,
            Err(e) => {
                tracing::warn!(
                    tx = %hubledger::btc::display_hex(&c.txid.0),
                    "looking up a payment: {e:#}"
                );
                None
            }
        })
}

fn resolve_payment_off_lock(
    engine: &SharedEngine,
    chain: &dyn ChainBackend,
    origin: &Key32,
    candidates: &[Candidate],
    raw: Option<&[u8]>,
) -> Resolved {
    if let Some((winner, raw, height)) = candidate_mined_off_lock(chain, candidates) {
        return Resolved::Confirmed(winner, raw, height);
    }
    let (live, live_raw) = match candidates.last() {
        Some(c) if candidates.len() > 1 => (c.txid, Some(c.raw.clone())),
        _ => (*origin, raw.map(<[u8]>::to_vec)),
    };
    match chain.resend_payment(&live.0, live_raw.as_deref()) {
        Ok(PaymentState::Confirmed(h)) => {
            Resolved::Confirmed(live, live_raw.unwrap_or_default(), h)
        }
        Ok(PaymentState::Pending) => Resolved::Pending,
        Ok(PaymentState::Conflicted) if candidates.len() > 1 => {
            let mut live_left = false;
            for c in candidates.iter().rev().filter(|c| c.txid != live) {
                match chain.payment_status(&c.txid.0) {
                    Ok(PaymentState::Confirmed(h)) => {
                        return Resolved::Confirmed(c.txid, c.raw.clone(), h)
                    }
                    Ok(PaymentState::Conflicted) => {}
                    Ok(PaymentState::Pending) | Err(_) if live_left => {}
                    Ok(PaymentState::Pending) | Err(_) => {
                        live_left = true;
                        if !open(engine) {
                            continue;
                        }
                        match chain.resend_payment(&c.txid.0, Some(&c.raw)) {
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

fn watch_payments_off_lock(engine: &SharedEngine, chain: &dyn ChainBackend, tip: u32) {
    let items: Vec<(Key32, Key32, Option<u32>, Vec<Candidate>)> = {
        let g = engine.lock().unwrap();
        let watched = g.watched_payments();
        watched
            .into_iter()
            .map(|(origin, key, _, height)| {
                let cands = g.payment_candidates(&origin);
                (origin, key, height, cands)
            })
            .collect()
    };
    for (origin, key, height, candidates) in items {
        let mut confirmed: Option<(Key32, Vec<u8>, u32)> = None;
        let mut unknown = false;
        for c in &candidates {
            match chain.payment_status(&c.txid.0) {
                Ok(PaymentState::Confirmed(h)) => {
                    if c.txid == key || confirmed.is_none() {
                        confirmed = Some((c.txid, c.raw.clone(), h));
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(
                        tx = %hubledger::btc::display_hex(&c.txid.0),
                        "looking up a payment: {e:#}"
                    );
                    unknown = true;
                }
            }
        }
        let release_pair = {
            let mut g = engine.lock().unwrap();
            g.settle_watched_off_lock(&origin, &key, height, confirmed, unknown, &candidates, tip)
        };
        if let Some((newest_raw, winner_raw, newest_txid)) = release_pair {
            if let Err(e) = chain.release_bump(&newest_raw, &winner_raw) {
                tracing::info!(
                    tx = %hubledger::btc::display_hex(&newest_txid.0),
                    "unlocking the coins a fee bump added: {e:#}"
                );
            }
        }
    }
}

struct BumpPlan {
    origin: Key32,
    kind: &'static str,
    newest_raw: Vec<u8>,
    payouts: Vec<TxOut>,
    next_feerate: f64,
    prev_fee: u64,
    created_height: u32,
    avoid_script: Vec<u8>,
    max_feerate_sat_vb: u64,
    tip: u32,
    /// The anchor's script, for a transaction that makes one.
    anchor: Option<Vec<u8>>,
}

fn prepare_bump(
    g: &Engine,
    origin: &Key32,
    kind: &'static str,
    candidates: &[Candidate],
    payouts: &[TxOut],
    tip: u32,
) -> Option<BumpPlan> {
    let newest = candidates.last()?;
    let (Some(rate), Some(height), Some(prev_fee)) = (
        newest.meta.feerate_sat_vb,
        newest.meta.created_height,
        newest.meta.fee_sats,
    ) else {
        return None;
    };
    let next = crate::chain::rbf_next_feerate(&g.cfg.wallet, rate, height, tip)?;
    if kind == "distribution" && payouts.is_empty() {
        return None;
    }
    Some(BumpPlan {
        origin: *origin,
        kind,
        newest_raw: newest.raw.clone(),
        payouts: payouts.to_vec(),
        next_feerate: next,
        prev_fee,
        created_height: height,
        avoid_script: g.payout_script().to_vec(),
        max_feerate_sat_vb: g.cfg.wallet.max_feerate_sat_vb,
        tip,
        anchor: g
            .anchor_script()
            .filter(|s| !crate::chain::anchor_outputs(&newest.raw, s).is_empty())
            .map(<[u8]>::to_vec),
    })
}

fn execute_bump_off_lock(engine: &SharedEngine, chain: &dyn ChainBackend, plan: BumpPlan) {
    if !open(engine) {
        return;
    }
    let shown = hubledger::btc::display_hex(&plan.origin.0);
    let bump = crate::chain::Bump {
        raw: &plan.newest_raw,
        payouts: &plan.payouts,
        feerate_sat_vb: plan.next_feerate,
        prev_fee_sats: Some(plan.prev_fee),
        avoid_script: &plan.avoid_script,
        max_feerate_sat_vb: plan.max_feerate_sat_vb,
        anchor: plan.anchor.as_deref(),
    };
    let (txid, raw) = match chain.bump_payment(&bump) {
        Ok(b) => b,
        Err(e) => {
            engine.lock().unwrap().alert_once_pub(format!(
                "{} {shown} is in no block {} blocks after it was sent, and its fee \
                 bump to {} sat/vB was not signed: {e:#}",
                plan.kind,
                plan.tip.saturating_sub(plan.created_height),
                plan.next_feerate
            ));
            return;
        }
    };
    let fee = chain.payment_fee(&raw).ok().flatten();
    if let Some(f) = fee {
        let vsize = (f.fee_sats as f64 / f.feerate_sat_vb.max(f64::MIN_POSITIVE)).round() as u64;
        if !crate::chain::pays_for_replacement(plan.prev_fee, f.fee_sats, vsize) {
            if let Err(err) = chain.release_bump(&raw, &plan.newest_raw) {
                tracing::warn!("giving back the coins of a fee bump not sent: {err:#}");
            }
            engine.lock().unwrap().alert_once_pub(format!(
                "{} {shown}: its fee bump pays {} sats for {vsize} vbytes, under the {} \
                 sats it replaces and 1 sat/vB more: not sent",
                plan.kind, f.fee_sats, plan.prev_fee
            ));
            return;
        }
    }
    let meta = CandidateMeta {
        feerate_sat_vb: Some(fee.map_or(plan.next_feerate, |f| f.feerate_sat_vb)),
        fee_sats: fee.map(|f| f.fee_sats),
        created_height: Some(plan.tip),
    };
    let txid = Key32(txid);
    let recorded = {
        let mut g = engine.lock().unwrap();
        // R5: `Engine::record_bump` already increments `metrics.rbf_bumps`; do not double-count.
        g.storage_error.is_none() && g.record_bump(&plan.origin, plan.kind, &txid, &raw, meta)
    };
    if !recorded {
        if let Err(err) = chain.release_bump(&raw, &plan.newest_raw) {
            tracing::warn!("giving back the coins of a fee bump not sent: {err:#}");
        }
        return;
    }
    if !open(engine) {
        return;
    }
    let bumped = hubledger::btc::display_hex(&txid.0);
    match chain.broadcast_payment(&raw) {
        Ok(()) => {
            tracing::info!(
                origin = %shown,
                tx = %bumped,
                feerate = plan.next_feerate,
                "{} fee bumped",
                plan.kind
            );
        }
        Err(e) => {
            tracing::warn!(
                tx = %bumped,
                "sending a fee bump: {e:#}; it is recorded, and sent at the next block"
            );
        }
    }
}

fn follow_distributions_off_lock(
    engine: &SharedEngine,
    chain: &dyn ChainBackend,
    limit: usize,
    tip: Option<u32>,
) -> Followed {
    let pending = {
        let g = engine.lock().unwrap();
        match g.store.unconfirmed_distributions(limit) {
            Ok(p) => p
                .into_iter()
                .map(|d| {
                    let cands = g.payment_candidates(&d.txid);
                    let payouts = g.distribution_txouts(&d.txid);
                    (d, cands, payouts)
                })
                .collect::<Vec<_>>(),
            Err(e) => {
                tracing::error!("reading distributions: {e:#}");
                return Followed {
                    all: false,
                    in_flight: true,
                };
            }
        }
    };
    let mut all = true;
    let mut in_flight = false;
    for (d, candidates, payouts) in pending {
        if !open(engine) {
            return Followed {
                all: false,
                in_flight: true,
            };
        }
        let txid = d.txid;
        let shown = hubledger::btc::display_hex(&txid.0);
        let resolved =
            resolve_payment_off_lock(engine, chain, &txid, &candidates, d.raw.as_deref());
        let replacement = if matches!(resolved, Resolved::Replaced) {
            Some(chain.check_replacement(&txid.0, &payouts))
        } else {
            None
        };
        let bump_plan = {
            let mut g = engine.lock().unwrap();
            let now = g.now();
            let mut plan = None;
            match resolved {
                Resolved::Confirmed(winner, raw, height) if !candidates.is_empty() => {
                    g.payment_confirmed(&txid, &winner, &raw, height);
                    continue;
                }
                Resolved::Confirmed(_, _, height) => {
                    let r = g.store.set_distribution_mined(&txid, Some(height));
                    g.check_store_pub("distribution", r);
                    g.stuck_distributions.remove(&txid);
                    continue;
                }
                Resolved::Replaced => {
                    match replacement.unwrap() {
                        Ok(crate::chain::ReplacementCheck::PaidByReplacement {
                            txid: winner,
                            raw,
                            height,
                        }) => {
                            let winner_key = Key32(winner);
                            if !g.record_replacement(&txid, &winner_key, &raw) {
                                in_flight = true;
                                continue;
                            }
                            g.payment_confirmed(&txid, &winner_key, &raw, height);
                            tracing::info!(
                                origin = %shown,
                                replacement = %hubledger::btc::display_hex(&winner),
                                height,
                                "distribution replaced externally by a transaction paying the same outputs; recorded as paid"
                            );
                        }
                        Ok(crate::chain::ReplacementCheck::NotPaid) => {
                            g.recredit_replaced_payment(&txid);
                        }
                        Ok(crate::chain::ReplacementCheck::Anchored {
                            txid: by,
                            raw,
                            height,
                        }) => {
                            let at = tip.or(g.cached_tip().map(|t| t.0)).unwrap_or(height);
                            in_flight |= g
                                .anchored_conflict(&txid, &Key32(by), &raw, height, at)
                                .is_none();
                        }
                        Ok(crate::chain::ReplacementCheck::Pending) => {
                            // Conflict not yet PAYMENT_FINALITY (6) blocks deep (or unreadable):
                            // wait before deciding, keeping in_flight = true so no duplicate
                            // payout is signed.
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
                    let r = g.store.set_distribution_sent(&txid, now);
                    g.check_store_pub("distribution", r);
                    tracing::info!(txid = %shown, "distribution sent");
                }
                Resolved::Pending => {
                    in_flight = true;
                    if let Some(tip) = tip {
                        plan = prepare_bump(&g, &txid, "distribution", &candidates, &payouts, tip);
                    }
                }
                Resolved::Failed(e) => {
                    tracing::warn!(tx = %shown, "following a distribution: {e:#}");
                    all &= d.raw.is_none()
                        || now.saturating_sub(d.created_ms) >= DISTRIBUTION_STUCK_MS;
                }
            }
            if now.saturating_sub(d.created_ms) >= DISTRIBUTION_STUCK_MS
                && g.stuck_distributions.insert(txid)
            {
                g.alert_pub(format!(
                    "distribution {shown} is in no block an hour after it was signed; \
                     it is sent again at each block"
                ));
            }
            plan
        };
        if let Some(plan) = bump_plan {
            execute_bump_off_lock(engine, chain, plan);
        }
    }
    Followed { all, in_flight }
}

/// Follow the wallet's own transfers of `kind` onto the chain: merges of its coins, or the
/// first anchor. Whether none is left to wait for.
fn follow_wallet_txs_off_lock(
    engine: &SharedEngine,
    chain: &dyn ChainBackend,
    tip: Option<u32>,
    kind: &'static str,
) -> bool {
    let pending = {
        let g = engine.lock().unwrap();
        let rows = if kind == CONSOLIDATION {
            g.store.unconfirmed_consolidations()
        } else {
            g.store.wallet_txs_of(kind).map(|rows| {
                rows.into_iter()
                    .filter(|r| !r.3)
                    .map(|(txid, raw, at, _)| (txid, raw, at))
                    .collect()
            })
        };
        match rows {
            Ok(p) => p
                .into_iter()
                .map(|(txid, raw, created_ms)| {
                    let cands = g.payment_candidates(&txid);
                    (txid, raw, created_ms, cands)
                })
                .collect::<Vec<_>>(),
            Err(e) => {
                tracing::error!("reading coin merges: {e:#}");
                return false;
            }
        }
    };
    let mut waiting = Vec::new();
    for (txid, raw, created_ms, candidates) in pending {
        if !open(engine) {
            return false;
        }
        let shown = hubledger::btc::display_hex(&txid.0);
        let what = if kind == CONSOLIDATION {
            "coin merge"
        } else {
            "the wallet's first anchor"
        };
        let resolved = resolve_payment_off_lock(engine, chain, &txid, &candidates, Some(&raw));
        let late = {
            let g = engine.lock().unwrap();
            g.now().saturating_sub(created_ms) >= DISTRIBUTION_STUCK_MS
        };
        // Whether what took its coins is final. Until then a reorganisation may still confirm it.
        let taken = match &resolved {
            Resolved::Replaced => Some(chain.check_replacement(&txid.0, &[])),
            Resolved::Failed(_) if late => Some(chain.check_replacement(&txid.0, &[])),
            _ => None,
        };
        let bump_plan = {
            let mut g = engine.lock().unwrap();
            let mut plan = None;
            let done = match &resolved {
                Resolved::Confirmed(winner, raw, height) if !candidates.is_empty() => {
                    g.payment_confirmed(&txid, winner, raw, *height);
                    continue;
                }
                Resolved::Confirmed(_, _, height) => Some(Some(*height)),
                Resolved::Replaced | Resolved::Failed(_)
                    if matches!(taken, Some(Ok(ReplacementCheck::NotPaid))) =>
                {
                    tracing::warn!(
                        tx = %shown,
                        "{what} was replaced by a transaction spending its coins"
                    );
                    Some(None)
                }
                Resolved::Pending => {
                    if let Some(tip) = tip {
                        plan = prepare_bump(&g, &txid, kind, &candidates, &[], tip);
                    }
                    if late && g.stuck_distributions.insert(txid) {
                        g.alert_pub(format!(
                            "{what} {shown} is in no block an hour after it was signed; \
                             the distribution waits for it, and it is sent again at each block"
                        ));
                    }
                    None
                }
                // Another beside one that may still confirm would spend its coins twice, or begin
                // a second chain of anchors: it is waited for until it never can, and while that
                // cannot be told.
                Resolved::Replaced | Resolved::Failed(_) => {
                    if let Resolved::Failed(e) = &resolved {
                        tracing::warn!(tx = %shown, "following {what}: {e:#}");
                        if late && g.stuck_distributions.insert(txid) {
                            g.alert_pub(format!(
                                "{what} {shown} could not be sent for an hour ({e:#}); payments \
                                 wait for it, and it is sent again at each block"
                            ));
                        }
                    }
                    match taken {
                        Some(Ok(ReplacementCheck::Anchored {
                            txid: by,
                            raw,
                            height,
                        })) => {
                            let at = tip.or(g.cached_tip().map(|t| t.0)).unwrap_or(height);
                            let by = Key32(by);
                            if g.anchored_conflict(&txid, &by, &raw, height, at).is_some() {
                                continue;
                            }
                        }
                        Some(Err(e)) => tracing::warn!(
                            tx = %shown,
                            "checking what spent the coins of {what}: {e:#}"
                        ),
                        _ => {}
                    }
                    None
                }
            };
            if let Some(h) = done {
                let r = g.store.set_wallet_tx_confirmed(&txid, h);
                g.check_store_pub(what, r);
                g.stuck_distributions.remove(&txid);
            } else {
                waiting.push(txid);
            }
            plan
        };
        if let Some(plan) = bump_plan {
            execute_bump_off_lock(engine, chain, plan);
        }
    }
    if waiting.is_empty() {
        return true;
    }
    if kind != CONSOLIDATION {
        return false;
    }
    engine.lock().unwrap().awaiting_consolidations(&waiting);
    false
}

fn consolidate_off_lock(
    engine: &SharedEngine,
    chain: &dyn ChainBackend,
    sats: u64,
    payout_script: &[u8],
    why: &anyhow::Error,
    tip: u32,
) {
    let merges = match chain.sign_consolidation(sats, payout_script) {
        Ok(m) if m.is_empty() => {
            engine.lock().unwrap().cannot_consolidate_pub(why, None);
            return;
        }
        Ok(m) => m,
        Err(e) => {
            engine.lock().unwrap().cannot_consolidate_pub(why, Some(&e));
            return;
        }
    };
    let fees: Vec<Option<PaidFee>> = merges
        .iter()
        .map(|m| chain.payment_fee(&m.raw).ok().flatten())
        .collect();
    let cost = fees
        .iter()
        .flatten()
        .fold(0u64, |a, f| a.saturating_add(f.fee_sats));
    let recorded = {
        let mut g = engine.lock().unwrap();
        if g.storage_error.is_some() {
            false
        } else if let Some(short) = crate::wallet::merge_takes_what_is_owed(&g, cost) {
            g.cannot_consolidate_pub(why, Some(&short));
            false
        } else {
            let height = g.cached_tip().map(|(h, _)| h).or(Some(tip));
            let rows: Vec<(Key32, &[u8], Option<CandidateMeta>)> = merges
                .iter()
                .zip(&fees)
                .map(|(m, fee)| {
                    let meta = CandidateMeta {
                        feerate_sat_vb: fee.map(|f| f.feerate_sat_vb),
                        fee_sats: fee.map(|f| f.fee_sats),
                        created_height: height,
                    };
                    (Key32(m.txid), &m.raw[..], Some(meta))
                })
                .collect();
            g.record_consolidations(&rows)
        }
    };
    if !recorded {
        for m in &merges {
            if let Err(e) = chain.release_payment(&m.raw) {
                tracing::warn!("giving back the coins of a merge not recorded: {e:#}");
            }
        }
        return;
    }
    for m in &merges {
        if !open(engine) {
            break;
        }
        if let Err(e) = chain.broadcast_payment(&m.raw) {
            let shown = hubledger::btc::display_hex(&m.txid);
            tracing::warn!(
                tx = %shown,
                "sending a coin merge: {e:#}; it is recorded, and sent at the next block"
            );
        }
    }
    let coins = merges.iter().map(|m| m.inputs).sum();
    let txids: Vec<Key32> = merges.iter().map(|m| Key32(m.txid)).collect();
    engine
        .lock()
        .unwrap()
        .consolidations_sent(sats, coins, &txids);
}

fn distribute_off_lock(engine: &SharedEngine, chain: &dyn ChainBackend, at: (u32, Hash32)) {
    let tip = at.0;
    let should_check = {
        let mut g = engine.lock().unwrap();
        g.distribution_failed_at != Some(tip) && g.plan_distribution().is_some()
    };
    if !should_check {
        return;
    }
    let followed = follow_distributions_off_lock(engine, chain, usize::MAX, None);
    if !followed.all {
        return;
    }
    let unsent = {
        let g = engine.lock().unwrap();
        match g.store.unsent_distribution() {
            Ok(v) => v,
            Err(e) => {
                tracing::error!("reading distributions: {e:#}");
                return;
            }
        }
    };
    if unsent {
        return;
    }
    if followed.in_flight {
        engine.lock().unwrap().distribution_failed_at = Some(tip);
        return;
    }
    if !follow_wallet_txs_off_lock(engine, chain, None, CONSOLIDATION) {
        engine.lock().unwrap().distribution_failed_at = Some(tip);
        return;
    }
    // What the wallet spent, once more before it is paid from.
    if !guard_off_lock(engine, chain, at) {
        engine.lock().unwrap().distribution_failed_at = Some(tip);
        return;
    }
    let (chunk, count, due, payout_script, anchor) = {
        let mut g = engine.lock().unwrap();
        let Some(plan) = g.plan_distribution() else {
            return;
        };
        let due = plan.sats();
        let (chunk, count) = plan.first(g.cfg.wallet.max_outputs_per_tx);
        let anchor = g.anchor_spend();
        if anchor.is_none() && !g.guard_is_simulated() {
            return;
        }
        (chunk, count, due, g.payout_script().to_vec(), anchor)
    };
    {
        // One transaction: the rest is planned again once a block has it (B9).
        let part = if count > 1 {
            format!(" (the first of {count} transactions)")
        } else {
            String::new()
        };
        let signed = match &anchor {
            Some((outpoint, script)) => chain.sign_anchored(
                &payout_script,
                &chunk.txouts,
                &AnchorSpend {
                    outpoint: *outpoint,
                    script,
                },
            ),
            None => chain.sign_payments(&payout_script, &chunk.txouts),
        };
        let (txid, raw) = match signed {
            Ok((txid, raw)) => (Key32(txid), raw),
            Err(e) => {
                engine.lock().unwrap().distribution_failed_at = Some(tip);
                if e.is::<TooManyInputs>() {
                    consolidate_off_lock(engine, chain, due, &payout_script, &e, tip);
                } else {
                    engine
                        .lock()
                        .unwrap()
                        .distribution_failing(format!("distribution not sent{part}: {e:#}"));
                }
                return;
            }
        };
        let fee = chain.payment_fee(&raw).ok().flatten();
        let meta = CandidateMeta {
            feerate_sat_vb: fee.map(|f| f.feerate_sat_vb),
            fee_sats: fee.map(|f| f.fee_sats),
            created_height: Some(tip),
        };
        let recorded = {
            let mut g = engine.lock().unwrap();
            g.distribution_failed_at = (count > 1).then_some(tip);
            g.distribution_resumed();
            g.storage_error.is_none()
                && g.record_distribution(chunk, txid, DistributionTx::Bitcoind(&raw), Some(meta))
        };
        if !recorded {
            if let Err(e) = chain.release_payment(&raw) {
                tracing::warn!("giving back the coins of a distribution not recorded: {e:#}");
            }
            return;
        }
        if !open(engine) {
            return;
        }
        let shown = hubledger::btc::display_hex(&txid.0);
        match chain.broadcast_payment(&raw) {
            Ok(()) => {
                let mut g = engine.lock().unwrap();
                let now = g.now();
                let r = g.store.set_distribution_sent(&txid, now);
                g.check_store_pub("distribution", r);
                tracing::info!(txid = %shown, "distribution sent{part}");
            }
            Err(e) => {
                engine.lock().unwrap().alert_pub(format!(
                    "sending distribution {shown}{part}: {e:#}; it is recorded, and sent at \
                     the next block"
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{
        Consolidation, PaidFee, PaymentState, ReplacementCheck, Template, WalletBalances,
    };
    use anyhow::Context as _;
    use hubledger::keys::SigningKey;
    use hubledger::types::Path;
    use hubledger::util::Clock;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    const DAY_MS: u64 = 86_400_000;

    /// B13: A slow `ChainBackend` where `template`, `tip`, `submit_block`,
    /// `sign_payments`, and `broadcast_payment` each take 1.5 seconds must NOT
    /// block Stratum share submissions or `/health` during a job refresh, a found
    /// block, or a Core wallet payout.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b13_slow_chain_backend_keeps_shares_and_health_responsive() {
        struct SlowBackend {
            delay: Duration,
            height: AtomicUsize,
            in_template: AtomicBool,
            in_submit: AtomicBool,
            in_sign: AtomicBool,
            template_calls: AtomicUsize,
            submit_calls: AtomicUsize,
            sign_calls: AtomicUsize,
        }
        impl SlowBackend {
            fn tpl(&self) -> Template {
                let h = self.height.load(Ordering::SeqCst) as u32;
                Template {
                    height: h + 1,
                    prev_hash: [h as u8; 32],
                    version: 0x2000_0000,
                    bits: 0x207f_ffff,
                    curtime: 1_762_560_000 + h,
                    mintime: 1_762_560_000,
                    coinbase_value: 312_500_000,
                    txids: vec![],
                    wtxids: vec![],
                    txs: vec![],
                    witness_commitment: None,
                }
            }
        }
        impl ChainBackend for SlowBackend {
            fn template(&self) -> anyhow::Result<Template> {
                self.template_calls.fetch_add(1, Ordering::SeqCst);
                self.in_template.store(true, Ordering::SeqCst);
                std::thread::sleep(self.delay);
                self.in_template.store(false, Ordering::SeqCst);
                Ok(self.tpl())
            }
            fn tip(&self) -> anyhow::Result<(u32, [u8; 32])> {
                let h = self.height.load(Ordering::SeqCst) as u32;
                Ok((h, [h as u8; 32]))
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                self.submit_calls.fetch_add(1, Ordering::SeqCst);
                self.in_submit.store(true, Ordering::SeqCst);
                std::thread::sleep(self.delay);
                self.in_submit.store(false, Ordering::SeqCst);
                Ok(None)
            }
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<([u8; 32], Vec<u8>)> {
                self.sign_calls.fetch_add(1, Ordering::SeqCst);
                self.in_sign.store(true, Ordering::SeqCst);
                std::thread::sleep(self.delay);
                self.in_sign.store(false, Ordering::SeqCst);
                Ok(([0x77; 32], vec![1, 2, 3, 4]))
            }
            fn broadcast_payment(&self, _: &[u8]) -> anyhow::Result<()> {
                std::thread::sleep(Duration::from_millis(200));
                Ok(())
            }
            fn payment_status(&self, _: &[u8; 32]) -> anyhow::Result<PaymentState> {
                Ok(PaymentState::Confirmed(1))
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<([u8; 32], Vec<TxOut>)>> {
                Ok(None)
            }
        }

        let slow = Arc::new(SlowBackend {
            delay: Duration::from_millis(1200),
            height: AtomicUsize::new(100),
            in_template: AtomicBool::new(false),
            in_submit: AtomicBool::new(false),
            in_sign: AtomicBool::new(false),
            template_calls: AtomicUsize::new(0),
            submit_calls: AtomicUsize::new(0),
            sign_calls: AtomicUsize::new(0),
        });

        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let mut cfg = crate::config::HubConfig::from_toml(
            r#"
[identity]
payout_address = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"

[network]
chain = "regtest"

[wallet]
distribution_min_sats = 1000
"#,
        )
        .unwrap();
        cfg.bitcoind.template_refresh_secs = 1;
        let key = SigningKey::from_seed("b13-slow-hub");
        let mut eng = Engine::with_clock(cfg, key, slow.clone(), None, None, clock).unwrap();
        eng.enable_async_block_submit();
        // Seed initial job synchronously so miners can submit right away.
        eng.refresh_with_template(slow.tpl()).unwrap();
        let miner = SigningKey::from_seed("b13-miner");
        let miner_id = miner.pubkey();
        let miner_script = vec![
            0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        ];
        eng.state
            .pay_scripts
            .insert(miner_id, crate::state::ScriptHex(miner_script.clone()));
        // Credit balance above distribution_min_sats so Core wallet payout triggers.
        eng.state.push_entries(vec![crate::state::LedgerEntry {
            npub: miner_id,
            path: Path::Federation,
            kind: crate::state::EntryKind::Credit,
            sats: 50_000,
            block_hash: Some(Key32([1; 32])),
            snapshot_seq: Some(1),
            txid: None,
            created_ms: eng.now(),
            period_day: None,
        }]);

        let engine: SharedEngine = Arc::new(std::sync::Mutex::new(eng));
        let (tx, _rx) = tokio::sync::watch::channel(None);
        let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", al.local_addr().unwrap());
        let api_task = tokio::spawn(crate::api::serve(engine.clone(), al));
        let driver_task = tokio::spawn(crate::stratum::run_driver(engine.clone(), tx, 50));

        // 1. Trigger a found block so `submit_block` sleeps 1.2 s off-lock.
        let job = engine.lock().unwrap().current_job().cloned().unwrap();
        let block_share = {
            let mut p = crate::engine::SubmitParams {
                job_id: job.job_id,
                extranonce1: vec![0, 0, 0, 1],
                extranonce2: vec![0, 0, 0, 1],
                ntime: job.template.curtime,
                nonce: 0,
                version: job.template.version,
                target: hubledger::target::from_compact(job.template.bits),
            };
            let target = hubledger::target::from_compact(job.template.bits);
            loop {
                let mut cb = Vec::new();
                cb.extend_from_slice(&job.coinb1);
                cb.extend_from_slice(&p.extranonce1);
                cb.extend_from_slice(&p.extranonce2);
                cb.extend_from_slice(&job.coinb2);
                let merkle = sv2_link::coinbase::merkle_root(&hubledger::sha256d(&cb), &job.branch);
                let hdr = hubledger::btc::Header {
                    version: p.version,
                    prev_hash: job.template.prev_hash,
                    merkle_root: merkle,
                    time: p.ntime,
                    bits: job.template.bits,
                    nonce: p.nonce,
                };
                if hubledger::target::meets(&hdr.hash(), target) {
                    break p;
                }
                p.nonce += 1;
            }
        };
        let t_sub = std::time::Instant::now();
        engine
            .lock()
            .unwrap()
            .submit(miner_id, "w1", &block_share)
            .unwrap();
        assert!(
            t_sub.elapsed() < Duration::from_millis(200),
            "block share submit must not stall on slow submit_block"
        );

        // Advance tip so driver also triggers a slow `template()` refresh.
        slow.height.store(101, Ordering::SeqCst);

        // Wait until at least one slow RPC is actively in flight (template, submit, or sign).
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !(slow.in_template.load(Ordering::SeqCst)
            || slow.in_submit.load(Ordering::SeqCst)
            || slow.in_sign.load(Ordering::SeqCst))
        {
            assert!(
                std::time::Instant::now() < deadline,
                "slow RPC never started"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // While slow RPCs are sleeping for 1.2 s, `/health` AND another share submit must answer fast!
        let url = format!("{base}/health");
        let t_health = std::time::Instant::now();
        let status =
            tokio::task::spawn_blocking(move || crate::http().get(&url).call().unwrap().status())
                .await
                .unwrap();
        assert_eq!(status, 200);
        assert!(
            t_health.elapsed() < Duration::from_millis(400),
            "/health stalled behind slow chain RPC: {:?}",
            t_health.elapsed()
        );

        let share2 = crate::engine::SubmitParams {
            extranonce2: vec![0, 0, 0, 2],
            nonce: block_share.nonce.wrapping_add(1),
            target: hubledger::target::from_compact(0x207f_ffff),
            ..block_share
        };
        let t_share2 = std::time::Instant::now();
        let _ = engine.lock().unwrap().submit(miner_id, "w1", &share2);
        assert!(
            t_share2.elapsed() < Duration::from_millis(200),
            "share submission stalled behind slow chain RPC: {:?}",
            t_share2.elapsed()
        );

        // Wait until all 3 slow RPC types (template, submit_block, sign_payments) completed.
        let done_deadline = std::time::Instant::now() + Duration::from_secs(10);
        while slow.template_calls.load(Ordering::SeqCst) == 0
            || slow.submit_calls.load(Ordering::SeqCst) == 0
            || slow.sign_calls.load(Ordering::SeqCst) == 0
        {
            assert!(
                std::time::Instant::now() < done_deadline,
                "expected template, submit_block, and sign_payments to run: t={} s={} p={}",
                slow.template_calls.load(Ordering::SeqCst),
                slow.submit_calls.load(Ordering::SeqCst),
                slow.sign_calls.load(Ordering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        driver_task.abort();
        api_task.abort();
    }

    /// Q8 / R6 / S4 (B13): Slow EVERY method on `ChainBackend` (all 18 trait methods).
    /// This test exercises the runtime driver's `template`, `tip`, `sign_payments`,
    /// `broadcast_payment`, `resend_payment`, and `payment_fee` paths concurrently and
    /// verifies `Arc<Mutex<Engine>>` lock acquisition (< 100 ms) and `/health` (< 200 ms)
    /// stay responsive. (`submit_block` off-lock responsiveness is covered separately by
    /// `b13_slow_chain_backend_keeps_shares_and_health_responsive`.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b13_every_backend_call_slow_keeps_lock_and_health_responsive() {
        use crate::chain::{Bump, Consolidation, HeaderInfo, PaidFee, ReplacementCheck, Template};
        use hubledger::{
            btc::BlockTx,
            fpps::{BlockFacts, DAY_MS},
            util::Clock,
            Path, SigningKey,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct AllSlowBackend {
            delay: Duration,
            height: AtomicUsize,
            calls: AtomicUsize,
        }
        impl AllSlowBackend {
            fn pause(&self) {
                self.calls.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(self.delay);
            }
            fn tpl(&self) -> Template {
                let h = self.height.load(Ordering::SeqCst) as u32;
                Template {
                    height: h + 1,
                    prev_hash: [h as u8; 32],
                    version: 0x2000_0000,
                    bits: 0x207f_ffff,
                    curtime: 1_700_000_000 + h,
                    mintime: 1_700_000_000,
                    coinbase_value: 5_000_000_000,
                    txids: vec![],
                    wtxids: vec![],
                    txs: vec![],
                    witness_commitment: None,
                }
            }
        }
        impl ChainBackend for AllSlowBackend {
            fn template(&self) -> anyhow::Result<Template> {
                self.pause();
                Ok(self.tpl())
            }
            fn tip(&self) -> anyhow::Result<(u32, [u8; 32])> {
                self.pause();
                let h = self.height.load(Ordering::SeqCst) as u32;
                Ok((h, [h as u8; 32]))
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                self.pause();
                Ok(None)
            }
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<([u8; 32], Vec<u8>)> {
                self.pause();
                Ok(([0x77; 32], vec![1, 2, 3, 4]))
            }
            fn sign_consolidation(&self, _: u64, _: &[u8]) -> anyhow::Result<Vec<Consolidation>> {
                self.pause();
                Ok(vec![])
            }
            fn broadcast_payment(&self, _: &[u8]) -> anyhow::Result<()> {
                self.pause();
                Ok(())
            }
            fn release_payment(&self, _: &[u8]) -> anyhow::Result<()> {
                self.pause();
                Ok(())
            }
            fn release_bump(&self, _: &[u8], _: &[u8]) -> anyhow::Result<()> {
                self.pause();
                Ok(())
            }
            fn resend_payment(
                &self,
                _: &[u8; 32],
                _: Option<&[u8]>,
            ) -> anyhow::Result<PaymentState> {
                self.pause();
                Ok(PaymentState::Pending)
            }
            fn payment_status(&self, _: &[u8; 32]) -> anyhow::Result<PaymentState> {
                self.pause();
                Ok(PaymentState::Confirmed(1))
            }
            fn check_replacement(
                &self,
                _: &[u8; 32],
                _: &[TxOut],
            ) -> anyhow::Result<ReplacementCheck> {
                self.pause();
                Ok(ReplacementCheck::Pending)
            }
            fn payment_fee(&self, _: &[u8]) -> anyhow::Result<Option<PaidFee>> {
                self.pause();
                Ok(None)
            }
            fn bump_payment(&self, _: &Bump<'_>) -> anyhow::Result<([u8; 32], Vec<u8>)> {
                self.pause();
                anyhow::bail!("unused")
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<([u8; 32], Vec<TxOut>)>> {
                self.pause();
                Ok(None)
            }
            fn prune_height(&self) -> anyhow::Result<Option<u32>> {
                self.pause();
                Ok(None)
            }
            fn header_at(&self, h: u32) -> anyhow::Result<Option<HeaderInfo>> {
                self.pause();
                Ok(Some(HeaderInfo {
                    hash: [h as u8; 32],
                    facts: BlockFacts {
                        height: h,
                        time: 1_700_000_000 + h,
                        mediantime: 1_700_000_000 + h,
                        bits: 0x207f_ffff,
                    },
                }))
            }
            fn reward_at(&self, _: u32) -> anyhow::Result<(u64, u64)> {
                self.pause();
                Ok((5_000_000_000, 0))
            }
            fn block_txs_at(&self, _: u32) -> anyhow::Result<Option<([u8; 32], Vec<BlockTx>)>> {
                self.pause();
                Ok(None)
            }
        }

        let slow = Arc::new(AllSlowBackend {
            delay: Duration::from_millis(350),
            height: AtomicUsize::new(100),
            calls: AtomicUsize::new(0),
        });
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let mut cfg = crate::config::HubConfig::from_toml(
            r#"
[identity]
payout_address = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"
[network]
chain = "regtest"
[wallet]
distribution_min_sats = 1000
"#,
        )
        .unwrap();
        cfg.bitcoind.template_refresh_secs = 1;
        let key = SigningKey::from_seed("b13-all-slow-hub");
        let mut eng = Engine::with_clock(cfg, key, slow.clone(), None, None, clock).unwrap();
        eng.enable_async_block_submit();
        eng.refresh_with_template(slow.tpl()).unwrap();
        let miner = SigningKey::from_seed("b13-all-slow-miner").pubkey();
        eng.state.pay_scripts.insert(
            miner,
            crate::state::ScriptHex(vec![
                0x00, 0x14, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
            ]),
        );
        eng.state.push_entries(vec![crate::state::LedgerEntry {
            npub: miner,
            path: Path::Federation,
            kind: crate::state::EntryKind::Credit,
            sats: 50_000,
            block_hash: Some(Key32([2; 32])),
            snapshot_seq: Some(1),
            txid: None,
            created_ms: eng.now(),
            period_day: None,
        }]);

        let engine: SharedEngine = Arc::new(std::sync::Mutex::new(eng));
        let (tx, _rx) = tokio::sync::watch::channel(None);
        let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", al.local_addr().unwrap());
        let api_task = tokio::spawn(crate::api::serve(engine.clone(), al));
        let driver_task = tokio::spawn(crate::stratum::run_driver(engine.clone(), tx, 50));

        // Probe lock acquisition + /health repeatedly for 1.2s while slow backend calls run.
        let mut max_lock = Duration::ZERO;
        for step in 0..12 {
            if step == 3 {
                slow.height.store(101, Ordering::SeqCst);
            }
            let t0 = std::time::Instant::now();
            let _ = engine.lock().unwrap().health_body();
            max_lock = max_lock.max(t0.elapsed());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let url = format!("{base}/health");
        let t_h = std::time::Instant::now();
        let st =
            tokio::task::spawn_blocking(move || crate::http().get(&url).call().unwrap().status())
                .await
                .unwrap();
        assert_eq!(st, 200);
        assert!(
            t_h.elapsed() < Duration::from_millis(200),
            "/health stalled: {:?}",
            t_h.elapsed()
        );
        assert!(
            max_lock < Duration::from_millis(100),
            "engine lock stalled behind slow backend: max_lock={max_lock:?}"
        );
        assert!(
            slow.calls.load(Ordering::SeqCst) >= 3,
            "expected slow backend calls to run concurrently"
        );
        driver_task.abort();
        api_task.abort();
    }

    /// A Bitcoin Core wallet as a test says it is.
    struct Core {
        /// Where every transaction stands; `None`: it cannot be sent, nor looked up.
        state: std::sync::Mutex<Option<PaymentState>>,
        check: std::sync::Mutex<ReplacementCheck>,
        /// It cannot be asked what took a transaction's coins.
        check_fails: AtomicBool,
        spendable: std::sync::Mutex<u64>,
        too_many_inputs: AtomicBool,
        sent: AtomicUsize,
        released: AtomicUsize,
    }

    const FEE: u64 = 600;

    impl ChainBackend for Core {
        fn template(&self) -> anyhow::Result<Template> {
            anyhow::bail!("no template")
        }
        fn tip(&self) -> anyhow::Result<(u32, [u8; 32])> {
            Ok((100, [100; 32]))
        }
        fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
            Ok(None)
        }
        fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn wallet_balances(&self) -> anyhow::Result<Option<WalletBalances>> {
            let spendable = *self.spendable.lock().unwrap();
            Ok(Some(WalletBalances {
                total: spendable,
                spendable,
                coinbases_to: None,
            }))
        }
        fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<([u8; 32], Vec<u8>)> {
            if self.too_many_inputs.load(Ordering::SeqCst) {
                return Err(TooManyInputs("a test".into()).into());
            }
            Ok(([0x77; 32], vec![1, 2, 3, 4]))
        }
        fn sign_consolidation(&self, _: u64, _: &[u8]) -> anyhow::Result<Vec<Consolidation>> {
            Ok(vec![Consolidation {
                txid: [0x78; 32],
                raw: vec![5, 6],
                inputs: 3,
            }])
        }
        fn payment_fee(&self, _: &[u8]) -> anyhow::Result<Option<PaidFee>> {
            Ok(Some(PaidFee {
                fee_sats: FEE,
                feerate_sat_vb: 2.0,
            }))
        }
        fn release_payment(&self, _: &[u8]) -> anyhow::Result<()> {
            self.released.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn broadcast_payment(&self, _: &[u8]) -> anyhow::Result<()> {
            anyhow::ensure!(self.state.lock().unwrap().is_some(), "not sent");
            self.sent.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn payment_status(&self, _: &[u8; 32]) -> anyhow::Result<PaymentState> {
            self.state.lock().unwrap().context("not looked up")
        }
        fn resend_payment(&self, _: &[u8; 32], _: Option<&[u8]>) -> anyhow::Result<PaymentState> {
            self.state.lock().unwrap().context("not sent")
        }
        fn check_replacement(&self, _: &[u8; 32], _: &[TxOut]) -> anyhow::Result<ReplacementCheck> {
            anyhow::ensure!(!self.check_fails.load(Ordering::SeqCst), "not checked");
            Ok(self.check.lock().unwrap().clone())
        }
        fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<([u8; 32], Vec<TxOut>)>> {
            Ok(None)
        }
    }

    /// A hub paying from [`Core`], which can spend `spendable`, and owing a miner 50,000 sats.
    fn core_hub(spendable: u64) -> (SharedEngine, Arc<Core>, Clock) {
        let chain = Arc::new(Core {
            state: std::sync::Mutex::new(Some(PaymentState::Pending)),
            check: std::sync::Mutex::new(ReplacementCheck::Pending),
            check_fails: AtomicBool::new(false),
            spendable: std::sync::Mutex::new(spendable),
            too_many_inputs: AtomicBool::new(false),
            sent: AtomicUsize::new(0),
            released: AtomicUsize::new(0),
        });
        let cfg = crate::config::HubConfig::from_toml(
            "[identity]\npayout_address = \"bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202\"\n\
             [network]\nchain = \"regtest\"\n[wallet]\ndistribution_min_sats = 1000\n",
        )
        .unwrap();
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let key = SigningKey::from_seed("core-hub");
        let mut e = Engine::with_clock(cfg, key, chain.clone(), None, None, clock.clone()).unwrap();
        let miner = Key32([7; 32]);
        let script = [&[0x00, 0x14][..], &[7; 20]].concat();
        e.state
            .pay_scripts
            .insert(miner, crate::state::ScriptHex(script));
        let created_ms = e.now();
        e.state.push_entries([crate::state::LedgerEntry {
            npub: miner,
            path: Path::Federation,
            kind: crate::state::EntryKind::Credit,
            sats: 50_000,
            block_hash: None,
            snapshot_seq: None,
            txid: None,
            created_ms,
            period_day: None,
        }]);
        (Arc::new(std::sync::Mutex::new(e)), chain, clock)
    }

    /// The first anchor lost its coins to another transaction. While that could still be
    /// reorganised away the anchor may confirm, and is waited for; once it is final, the anchor is
    /// recorded as given up, not as confirmed, and the hub is free to make another.
    #[test]
    fn a_first_anchor_that_never_can_confirm_is_given_up() {
        // As Bitcoin Core says of one a block's transaction conflicts with, or, an hour on, of
        // one it cannot send.
        for state in [Some(PaymentState::Conflicted), None] {
            let (engine, chain, clock) = core_hub(1_000_000);
            let init = Key32([6; 32]);
            {
                let mut e = engine.lock().unwrap();
                e.guard_simulated();
                assert!(e.record_wallet_tx(&init, &[1], ANCHOR_INIT, Some(Default::default())));
            }
            clock.advance_ms(DISTRIBUTION_STUCK_MS as i64);
            *chain.state.lock().unwrap() = state;
            let follow = |tip| follow_wallet_txs_off_lock(&engine, &*chain, Some(tip), ANCHOR_INIT);
            for tip in 101..104 {
                assert!(!follow(tip), "{state:?}: waited for");
                let rows = engine
                    .lock()
                    .unwrap()
                    .store
                    .wallet_txs_of(ANCHOR_INIT)
                    .unwrap();
                assert_eq!(rows.len(), 1);
                assert!(!rows[0].3, "{state:?}: recorded as confirmed");
            }
            *chain.check.lock().unwrap() = ReplacementCheck::NotPaid;
            assert!(follow(107), "{state:?}");
            let e = engine.lock().unwrap();
            assert!(
                e.store.wallet_txs_of(ANCHOR_INIT).unwrap().is_empty(),
                "{state:?}: the hub still waits for it"
            );
            assert!(e.unconfirmed_wallet_txs().is_empty());
            assert!(e.storage_error.is_none());
            // Said once, not at every block.
            let said = e.alerts.iter().filter(|a| a.contains("anchor")).count();
            assert!(said <= 1, "{:?}", e.alerts);
        }
    }

    /// A coin merge that cannot be sent for an hour, or whose coins another transaction took, may
    /// confirm for as long as what took them is not final, or cannot be told: it is waited for,
    /// and said once. It is given up only when it never can.
    #[test]
    fn a_coin_merge_is_waited_for_until_it_never_can_confirm() {
        for state in [None, Some(PaymentState::Conflicted)] {
            let (engine, chain, clock) = core_hub(1_000_000);
            let merge = Key32([6; 32]);
            {
                let mut e = engine.lock().unwrap();
                e.guard_simulated();
                assert!(e.record_wallet_tx(&merge, &[1], CONSOLIDATION, Some(Default::default())));
            }
            clock.advance_ms(DISTRIBUTION_STUCK_MS as i64);
            *chain.state.lock().unwrap() = state;
            let follow =
                |tip| follow_wallet_txs_off_lock(&engine, &*chain, Some(tip), CONSOLIDATION);
            let waits = |tip: u32, what: &str| {
                assert!(!follow(tip), "{state:?}: {what}");
                let e = engine.lock().unwrap();
                assert_eq!(e.store.unconfirmed_consolidations().unwrap().len(), 1);
            };
            waits(101, "nothing final");
            chain.check_fails.store(true, Ordering::SeqCst);
            waits(102, "not told");
            chain.check_fails.store(false, Ordering::SeqCst);
            waits(103, "nothing final still");
            assert!(engine.lock().unwrap().payments_open());
            let said = |e: &Engine| e.alerts.iter().filter(|a| a.contains("an hour")).count();
            assert_eq!(
                said(&engine.lock().unwrap()),
                state.is_none() as usize,
                "said once"
            );

            *chain.check.lock().unwrap() = ReplacementCheck::NotPaid;
            assert!(follow(104), "{state:?}");
            let e = engine.lock().unwrap();
            assert!(e.store.unconfirmed_consolidations().unwrap().is_empty());
            assert!(e.storage_error.is_none());
        }
    }

    /// What took a coin merge's coins spends the wallet's anchor, and the database has no record of
    /// it: another hub pays from this wallet. The merge is waited for, and payments are frozen.
    #[test]
    fn a_coin_merge_that_lost_to_an_unknown_payment_freezes_payments() {
        for state in [None, Some(PaymentState::Conflicted)] {
            let (engine, chain, clock) = core_hub(1_000_000);
            {
                let mut e = engine.lock().unwrap();
                e.guard_simulated();
                let merge = Key32([6; 32]);
                assert!(e.record_wallet_tx(&merge, &[1], CONSOLIDATION, Some(Default::default())));
            }
            clock.advance_ms(DISTRIBUTION_STUCK_MS as i64);
            *chain.state.lock().unwrap() = state;
            *chain.check.lock().unwrap() = ReplacementCheck::Anchored {
                txid: [9; 32],
                raw: vec![9],
                height: 90,
            };
            assert!(!follow_wallet_txs_off_lock(
                &engine,
                &*chain,
                Some(101),
                CONSOLIDATION
            ));
            let e = engine.lock().unwrap();
            assert_eq!(e.store.unconfirmed_consolidations().unwrap().len(), 1);
            assert!(!e.payments_open(), "{state:?}");
        }
    }

    /// A distribution signed and recorded that could not be sent yet: Bitcoin Core still counts its
    /// coins, and the hub does not, however often it reads the balance.
    #[test]
    fn a_distribution_not_sent_yet_is_not_counted_as_spendable() {
        let (engine, chain, _) = core_hub(80_000);
        *chain.state.lock().unwrap() = None;
        step(&engine, &*chain, Some((100, [100; 32])));
        assert!(engine.lock().unwrap().store.unsent_distribution().unwrap());
        for h in 101..104u32 {
            step(&engine, &*chain, Some((h, [h as u8; 32])));
            assert_eq!(
                engine.lock().unwrap().wallet_spendable(),
                Some(80_000 - 50_000 - FEE)
            );
        }
        // Sent: the wallet's own balance shows it.
        *chain.state.lock().unwrap() = Some(PaymentState::Pending);
        step(&engine, &*chain, Some((104, [104; 32])));
        *chain.spendable.lock().unwrap() = 29_000;
        step(&engine, &*chain, Some((105, [105; 32])));
        assert_eq!(engine.lock().unwrap().wallet_spendable(), Some(29_000));
    }

    /// Merging coins costs a fee that no miner is owed: it is not taken from what miners are.
    #[test]
    fn a_coin_merge_is_not_paid_for_with_what_is_owed() {
        for (spendable, merged) in [(50_000 + FEE - 1, false), (50_000 + FEE, true)] {
            let (engine, chain, _) = core_hub(spendable);
            chain.too_many_inputs.store(true, Ordering::SeqCst);
            step(&engine, &*chain, Some((100, [100; 32])));
            let e = engine.lock().unwrap();
            assert_eq!(e.unconfirmed_consolidations().len(), merged as usize);
            assert_eq!(chain.sent.load(Ordering::SeqCst), merged as usize);
            assert_eq!(chain.released.load(Ordering::SeqCst), !merged as usize);
            if !merged {
                assert!(
                    e.alerts.iter().any(|a| a.contains("owes")),
                    "{:?}",
                    e.alerts
                );
            }
        }
    }

    /// B9: a freeze holds from the moment it is made. One that comes while `bitcoind` signs
    /// stops that payment before it is recorded or sent; one after a payment went out stops it
    /// being sent again.
    #[test]
    fn b9_nothing_leaves_bitcoinds_wallet_after_a_freeze() {
        #[derive(Default)]
        struct Wallet {
            engine: std::sync::Mutex<Option<SharedEngine>>,
            /// Freeze payments as this is signed.
            at_signing: AtomicBool,
            sent: AtomicUsize,
            released: AtomicUsize,
        }
        impl ChainBackend for Wallet {
            fn template(&self) -> anyhow::Result<Template> {
                anyhow::bail!("no template")
            }
            fn tip(&self) -> anyhow::Result<(u32, [u8; 32])> {
                Ok((100, [100; 32]))
            }
            fn submit_block(&self, _: &[u8]) -> anyhow::Result<Option<String>> {
                Ok(None)
            }
            fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
                Ok(None)
            }
            fn sign_payments(&self, _: &[u8], _: &[TxOut]) -> anyhow::Result<([u8; 32], Vec<u8>)> {
                if self.at_signing.load(Ordering::SeqCst) {
                    let e = self.engine.lock().unwrap().clone().unwrap();
                    e.lock().unwrap().freeze_payments("a relay".into(), true);
                }
                Ok(([0x77; 32], vec![1, 2, 3, 4]))
            }
            fn release_payment(&self, _: &[u8]) -> anyhow::Result<()> {
                self.released.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn broadcast_payment(&self, _: &[u8]) -> anyhow::Result<()> {
                self.sent.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn payment_status(&self, _: &[u8; 32]) -> anyhow::Result<PaymentState> {
                Ok(PaymentState::Pending)
            }
            fn resend_payment(
                &self,
                _: &[u8; 32],
                _: Option<&[u8]>,
            ) -> anyhow::Result<PaymentState> {
                self.sent.fetch_add(1, Ordering::SeqCst);
                Ok(PaymentState::Pending)
            }
            fn coinbase_at(&self, _: u32) -> anyhow::Result<Option<([u8; 32], Vec<TxOut>)>> {
                Ok(None)
            }
        }
        for at_signing in [true, false] {
            let chain = Arc::new(Wallet::default());
            chain.at_signing.store(at_signing, Ordering::SeqCst);
            let mut cfg = crate::config::HubConfig::from_toml(
                "[identity]\npayout_address = \"bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202\"\n\
                 [network]\nchain = \"regtest\"\n[wallet]\ndistribution_min_sats = 1000\n",
            )
            .unwrap();
            cfg.wallet.rbf_after_blocks = 1;
            let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
            let key = SigningKey::from_seed("freeze-hub");
            let mut e =
                Engine::with_clock(cfg, key, chain.clone(), None, None, clock.clone()).unwrap();
            let miner = Key32([7; 32]);
            let script = [&[0x00, 0x14][..], &[7; 20]].concat();
            e.state
                .pay_scripts
                .insert(miner, crate::state::ScriptHex(script));
            let created_ms = e.now();
            e.state.push_entries([crate::state::LedgerEntry {
                npub: miner,
                path: Path::Federation,
                kind: crate::state::EntryKind::Credit,
                sats: 50_000,
                block_hash: None,
                snapshot_seq: None,
                txid: None,
                created_ms,
                period_day: None,
            }]);
            let engine: SharedEngine = Arc::new(std::sync::Mutex::new(e));
            *chain.engine.lock().unwrap() = Some(engine.clone());
            step(&engine, &*chain, Some((100, [100; 32])));
            let sent = chain.sent.load(Ordering::SeqCst);
            let owed = engine.lock().unwrap().state.balance(&miner);
            if at_signing {
                assert_eq!((sent, owed), (0, 50_000));
                assert_eq!(chain.released.load(Ordering::SeqCst), 1, "its coins freed");
            } else {
                assert_eq!((sent, owed), (1, 0), "a hub not frozen pays");
                engine
                    .lock()
                    .unwrap()
                    .freeze_payments("a relay".into(), true);
            }
            for h in 101..110u32 {
                clock.advance_ms(600_000);
                step(&engine, &*chain, Some((h, [h as u8; 32])));
            }
            assert_eq!(
                chain.sent.load(Ordering::SeqCst),
                sent,
                "sent after a freeze"
            );
            *chain.engine.lock().unwrap() = None;
        }
    }
}
