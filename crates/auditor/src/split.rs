//! Audit rule 10, the split (ADR-006 U3, TDR 06 §5.8). The federation audit
//! runs it, for a miner that declares its split (`[miner] split`, `--split`):
//! it needs both paths' receipts, and the federation audit already reads
//! the upstream ones for rule 5 and the share chain for rules 3, 6 and 7.
//!
//! Per UTC day, from the miner's receipts on both paths (by their signed
//! time, each weighing `share_weight(local_target)` as in rule 2), the
//! upstream share of its work `p = W_up / (W_up + W_fed)` is compared with
//! the target `s`: the declared percent, or for `split=auto` `1 − f_t`
//! recomputed from the share chain (`hubledger::split_auto`, method
//! `hb-auto-2`) under the split parameters of the hub's terms in force
//! (kind 1383). Outside the one-quantum inconclusive band the rule fails when `|p − s| > 2%` on a day with at least
//! 500 receipts, or when, over the newest 30 days, the work's upstream share
//! is more than 0.5% from the work-weighted target with at least 15,000
//! receipts among them. A day is judged once the auditor's clock has passed
//! its end: the day in progress is reported, but neither judged nor counted
//! in the 30 days. Receipts inside the outages the hub's statements
//! list (`/upstream/outages`, the intervals `/upstream/statements` shows)
//! are left out, as the hub's routing leaves them out, and the outages are
//! reported. Only the hub says when an outage happened, so at most the
//! miner's cap of each UTC day's outage time is left out
//! (`[rules] max_outage_secs_per_day`, 6 h by default, TDR 06b §4.9;
//! `hubledger::outage`): receipts in outage time past it count, and a hub
//! that invents outages to move work off its split fails. Days older than
//! the hub's receipt retention are not judged: one path's receipts may be
//! pruned before the other's.

use crate::sources::{SourceError, Sources};
use crate::{str_u64, verified, AuditConfig};
use anyhow::Result;
use hub_api::split::Split;
use hubledger::fpps::{self as hf, TermsVersion};
use hubledger::keyrot::HubKeys;
use hubledger::nostr::Event;
use hubledger::outage;
use hubledger::split_auto::{self as sa, ShareFacts, ShareSource};
use hubledger::target::{share_weight, U256};
use hubledger::types::Receipt;
use hubledger::util::u128_str;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DAY_MS: u64 = 86_400_000;
/// A day fails beyond this many basis points from its target...
pub const DAY_TOLERANCE_BPS: u64 = 200;
/// ...when it holds at least this many receipts.
pub const DAY_MIN_RECEIPTS: u32 = 500;
/// The newest this many days...
pub const PERIOD_DAYS: u64 = 30;
/// ...fail beyond this many basis points from their work-weighted target...
pub const PERIOD_TOLERANCE_BPS: u64 = 50;
/// ...when they hold at least this many receipts (500 a day).
pub const PERIOD_MIN_RECEIPTS: u32 = 15_000;
const ALL_BPS: u64 = 10_000;

/// One UTC day's work on both paths, outside outages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// Share-weight units per path, indexed by `Path::byte`.
    pub work: [u128; 2],
    /// Receipts counted.
    pub receipts: u32,
    /// Receipts left out, inside an outage.
    pub left_out: u32,
}

/// The intervals left out of the listed `outages` under a cap of
/// `cap_secs` a UTC day, and each day's listed outage time (ms); an open
/// outage runs to `until_ms` ([`hubledger::outage`]).
pub fn spans(
    outages: &[Outage],
    cap_secs: u64,
    until_ms: u64,
) -> (Vec<(u64, u64)>, BTreeMap<u64, u64>) {
    let list: Vec<outage::OutageSpan> = outages
        .iter()
        .map(|o| outage::OutageSpan {
            start_ms: o.start_ms,
            end_ms: o.end_ms,
        })
        .collect();
    (
        outage::left_out(&list, cap_secs.saturating_mul(1000), until_ms),
        outage::per_day(&list, until_ms),
    )
}

/// The miner's work per UTC day from its receipts on each path, given as
/// `(unix_ms, local_target)`, leaving out those in `left_out` (sorted,
/// disjoint `[from, to)`, [`spans`]).
pub fn tally(
    federation: &[(u64, u32)],
    upstream: &[(u64, u32)],
    left_out: &[(u64, u64)],
) -> BTreeMap<u64, Tally> {
    let mut out: BTreeMap<u64, Tally> = BTreeMap::new();
    for (i, list) in [federation, upstream].into_iter().enumerate() {
        for &(ms, target) in list {
            let t = out.entry(ms / DAY_MS).or_default();
            if outage::is_left_out(left_out, ms) {
                t.left_out += 1;
                continue;
            }
            t.work[i] = t.work[i].saturating_add(share_weight(target) as u128);
            t.receipts += 1;
        }
    }
    out
}

/// `|W_up · 10^4 − Σ s · W|` against `tolerance_bps · W`: whether work
/// `(w_up, w)` is further than the tolerance from a target whose `s · W` is
/// `target_x_work` (basis points times work).
fn beyond(w_up: u128, w: u128, target_x_work: U256, tolerance_bps: u64) -> bool {
    let have = U256::from(w_up) * U256::from(ALL_BPS);
    let off = if have > target_x_work {
        have - target_x_work
    } else {
        target_x_work - have
    };
    off > U256::from(w) * U256::from(tolerance_bps)
}

// 10_000 * Q_step, without rounding to integral work first.
fn quantum(items: &[(u64, u64)], bps: u16, window: u64) -> U256 {
    let (mut start, mut sum, mut peak) = (0, 0u128, 0);
    for &(ms, w) in items {
        sum += u128::from(w);
        while ms - items[start].0 >= window {
            sum -= u128::from(items[start].1);
            start += 1;
        }
        peak = peak.max(sum);
    }
    U256::from(peak) * U256::from(bps.max(10_000 - bps))
}

fn band(up: u128, w: u128, target: U256, tol: u64, q: U256) -> Option<bool> {
    let got = U256::from(up) * U256::from(ALL_BPS);
    let off = got.max(target) - got.min(target);
    let limit = U256::from(w) * U256::from(tol);
    if off <= limit {
        Some(false)
    } else if off <= limit + q {
        None
    } else {
        Some(true)
    }
}

#[test]
fn quantum_is_inconclusive_only_outside_the_exact_limit() {
    let q = quantum(&[(0, 10), (999, 10), (1000, 10)], 5000, 1000);
    assert_eq!(q, U256::from(100_000));
    let target = U256::from(5_000_000);
    assert_eq!(band(520, 1000, target, 200, q), Some(false));
    assert_eq!(band(521, 1000, target, 200, q), None);
    assert_eq!(band(470, 1000, target, 200, q), None);
    assert_eq!(band(469, 1000, target, 200, q), Some(true));
    assert_eq!(band(505, 1000, target, 50, q), Some(false));
    assert_eq!(band(515, 1000, target, 50, q), None);
    assert_eq!(band(516, 1000, target, 50, q), Some(true));
}

/// A day's verdict against `s_bps`: `None` with fewer than 500 receipts,
/// else whether it fails.
pub fn day_fails(t: &Tally, s_bps: u16) -> Option<bool> {
    if t.receipts < DAY_MIN_RECEIPTS {
        return None;
    }
    let w = t.work[0].saturating_add(t.work[1]);
    Some(beyond(
        t.work[1],
        w,
        U256::from(w) * U256::from(s_bps),
        DAY_TOLERANCE_BPS,
    ))
}

/// The period's verdict over days with their targets: `None` with fewer
/// than 15,000 receipts, else whether their upstream share is beyond 0.5%
/// of the work-weighted target.
pub fn period_fails(days: &[(Tally, u16)]) -> Option<bool> {
    let n: u32 = days.iter().map(|(t, _)| t.receipts).sum();
    if n < PERIOD_MIN_RECEIPTS {
        return None;
    }
    let (mut w_up, mut w, mut target) = (0u128, 0u128, U256::zero());
    for (t, s) in days {
        let day = t.work[0].saturating_add(t.work[1]);
        w_up = w_up.saturating_add(t.work[1]);
        w = w.saturating_add(day);
        target += U256::from(day) * U256::from(*s);
    }
    Some(beyond(w_up, w, target, PERIOD_TOLERANCE_BPS))
}

/// A share of `work` upstream, in basis points (rounded down): display.
fn bps_of(w_up: u128, w: u128) -> Option<u16> {
    (w > 0).then(|| ((U256::from(w_up) * U256::from(ALL_BPS)) / U256::from(w)).low_u64() as u16)
}

/// An outage interval as the hub listed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outage {
    pub start_ms: u64,
    pub end_ms: Option<u64>,
    pub reason: String,
}

/// One day as rule 10 saw it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitDay {
    pub day: u64,
    pub receipts: u32,
    /// Receipts inside outages, left out.
    pub left_out: u32,
    /// The outage time the hub listed on the day, and how much of it was
    /// left out (at most the cap), seconds.
    #[serde(default)]
    pub outage_secs: u64,
    #[serde(default)]
    pub left_out_secs: u64,
    #[serde(with = "u128_str")]
    pub work_federation: u128,
    #[serde(with = "u128_str")]
    pub work_upstream: u128,
    /// The upstream share of the work, basis points.
    pub upstream_bps: Option<u16>,
    /// The target `s`, basis points; `None` when there is none to judge by.
    pub target_bps: Option<u16>,
    /// For `split=auto`, the day's `f_t` recomputed from the share chain.
    pub f_bps: Option<u16>,
    /// `None`: not judged (not over, too few receipts, no target, past
    /// retention).
    pub fails: Option<bool>,
}

/// What rule 10 checked, for the report.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SplitReport {
    /// The declared split: `auto` or the upstream percent.
    pub declared: String,
    pub days: Vec<SplitDay>,
    /// The outages the hub listed, whose receipts were left out.
    pub outages: Vec<Outage>,
    /// The most outage time a day left out (`max_outage_secs_per_day`).
    #[serde(default)]
    pub max_outage_secs_per_day: u64,
    /// The 30-day check.
    pub period: Option<PeriodCheck>,
    /// Why days were not judged.
    pub notes: Vec<String>,
}

/// The newest 30 days with a target, together.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeriodCheck {
    pub first_day: u64,
    pub last_day: u64,
    pub receipts: u32,
    /// The work's upstream share, basis points.
    pub upstream_bps: Option<u16>,
    /// The work-weighted target, basis points.
    pub target_bps: Option<u16>,
    /// `None`: too few receipts to judge.
    pub fails: Option<bool>,
}

/// The share chain through the auditor's sources, cached per run.
struct SrcShares<'a> {
    src: &'a dyn Sources,
    tip: Option<Option<u32>>,
    cache: BTreeMap<u32, ShareFacts>,
}

fn err(e: SourceError) -> String {
    e.to_string()
}

impl ShareSource for SrcShares<'_> {
    fn share_tip(&mut self) -> Result<Option<u32>, String> {
        if let Some(t) = self.tip {
            return Ok(t);
        }
        let t = self.src.share_tip().map_err(err)?;
        self.tip = Some(t);
        Ok(t)
    }

    fn shares(&mut self, from: u32, to: u32) -> Result<Vec<ShareFacts>, String> {
        if (from..=to).all(|h| self.cache.contains_key(&h)) {
            return Ok((from..=to).map(|h| self.cache[&h]).collect());
        }
        let got = self.src.share_facts(from, to).map_err(err)?;
        for s in &got {
            self.cache.insert(s.height, *s);
        }
        Ok(got)
    }
}

/// The hub's terms chain, as rule 8 reads it (`None` without terms).
fn terms(
    cfg: &AuditConfig,
    keys: &HubKeys,
    src: &dyn Sources,
) -> Result<Option<Vec<TermsVersion>>> {
    let body = match src.hub_get("/upstream/terms", None) {
        Ok(env) => verified(env, &cfg.hub_npub)?,
        Err(SourceError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let events: Vec<Event> = body["terms"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| serde_json::from_value(t["event"].clone()).ok())
        .collect();
    let (dated, _) = crate::dated_terms(&events);
    Ok(Some(
        hf::check_terms_chain_on(&keys.all(), dated, &cfg.chain).0,
    ))
}

/// The outages the hub lists; none for a hub without an SV2 pool.
fn outages(cfg: &AuditConfig, src: &dyn Sources) -> Result<Vec<Outage>> {
    let body = match src.hub_get("/upstream/outages?from=0", None) {
        Ok(env) => verified(env, &cfg.hub_npub)?,
        Err(SourceError::NotFound(_)) => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };
    Ok(body["outages"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|o| Outage {
            start_ms: str_u64(o, "start_ms"),
            end_ms: o["end_ms"].as_u64(),
            reason: o["reason"].as_str().unwrap_or("").to_string(),
        })
        .collect())
}

/// What rule 10 found: the failures and the report.
pub(crate) struct Checked {
    pub failures: Vec<String>,
    /// Days (or the period) judged.
    pub judged: usize,
    pub uncertain: bool,
    pub report: SplitReport,
}

/// Rule 10 for the miner's receipts on both paths (upstream includes both
/// Arrangement 1 `Receipt`s and Arrangement 2 `AccountReceipt`s, given as
/// `(unix_ms, local_target)`). When `account_outages` is `Some(acct)` (an
/// Arrangement 2 miner), ONLY those per-account outages are left out under the
/// single daily `max_outage_secs_per_day` cap—hub Arrangement 1
/// `/upstream/outages` are skipped (`M2`). When `None`, `/upstream/outages`
/// applies. `retention_days` is the longest receipt retention the hub has
/// published, as the audit holds it to.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check(
    cfg: &AuditConfig,
    keys: &HubKeys,
    src: &dyn Sources,
    retention_days: u64,
    refresh_secs: u64,
    declared: Split,
    federation: &[Receipt],
    upstream: &[(u64, u32)],
    account_outages: Option<&[Outage]>,
) -> Result<Checked> {
    let outages = match account_outages {
        Some(acct) => acct.to_vec(),
        None => outages(cfg, src)?,
    };
    // Days past the hub's receipt retention are not judged. The receipts are dated
    // no more than a day past this auditor's clock (rule 2), so none moves it on.
    let newest_ms = federation
        .iter()
        .map(|r| r.unix_ms)
        .chain(upstream.iter().map(|&(ms, _)| ms))
        .max()
        .unwrap_or(0);
    let now_ms = cfg.clock.now_ms().max(newest_ms);
    let cap_secs = cfg
        .max_outage_secs_per_day
        .unwrap_or(outage::MAX_OUTAGE_SECS_PER_DAY);
    let (left, outage_ms) = spans(&outages, cap_secs, now_ms.saturating_add(1));
    let fed_items: Vec<(u64, u32)> = federation
        .iter()
        .map(|r| (r.unix_ms, r.local_target))
        .collect();
    let days = tally(&fed_items, upstream, &left);
    let mut items = BTreeMap::<u64, Vec<(u64, u64)>>::new();
    for &(ms, target) in fed_items.iter().chain(upstream) {
        if !outage::is_left_out(&left, ms) {
            items
                .entry(ms / DAY_MS)
                .or_default()
                .push((ms, share_weight(target)));
        }
    }
    let mut quanta = BTreeMap::new();
    let mut uncertain = false;
    let left_ms = outage::per_day(
        &left
            .iter()
            .map(|&(s, e)| outage::OutageSpan {
                start_ms: s,
                end_ms: Some(e),
            })
            .collect::<Vec<_>>(),
        now_ms,
    );
    let mut report = SplitReport {
        declared: declared.label(),
        outages,
        max_outage_secs_per_day: cap_secs,
        ..Default::default()
    };
    let mut failures = Vec::new();
    let mut judged = 0usize;
    let now_day = now_ms / DAY_MS;
    // A day is judged once this auditor's clock has passed its end, never by a
    // receipt's date: until then the rest of the day could bring its split back.
    let today = cfg.clock.now_ms() / DAY_MS;
    let retention = retention_days.max(1);
    let oldest = now_day.saturating_sub(retention - 1);
    // `split=auto`: the terms and the share chain.
    let versions = match declared {
        Split::Auto => terms(cfg, keys, src)?,
        Split::Fixed(_) => None,
    };
    if declared == Split::Auto && versions.is_none() {
        report
            .notes
            .push("split=auto, but the hub publishes no upstream terms: no target".into());
    }
    let mut shares = SrcShares {
        src,
        tip: None,
        cache: BTreeMap::new(),
    };
    let mut with_target: Vec<(u64, Tally, u16)> = Vec::new();
    for (&day, t) in &days {
        let mut before_terms = false;
        let (target, f) = if day < oldest {
            report.notes.push(format!(
                "{}: older than the hub's {retention}-day receipt retention, not judged",
                label(day)
            ));
            (None, None)
        } else {
            match (declared, &versions) {
                (Split::Fixed(b), _) => (Some(b), None),
                (Split::Auto, None) => (None, None),
                (Split::Auto, Some(vs)) => match sa::params_for_day(vs, day) {
                    None => {
                        before_terms = true;
                        report.notes.push(format!(
                            "{}: no terms in force publish split parameters",
                            label(day)
                        ));
                        (None, None)
                    }
                    Some((_, p)) => match sa::compute_v2(&mut shares, day, &p) {
                        Ok(Some(v)) => (Some(v.upstream_bps), Some(v.f_bps)),
                        Ok(None) => {
                            report.notes.push(format!(
                                "{}: day t-2 lacked a finality witness at midnight",
                                label(day)
                            ));
                            (None, None)
                        }
                        Err(e) => {
                            report.notes.push(format!(
                                "{}: the share chain could not be read: {e}",
                                label(day)
                            ));
                            (None, None)
                        }
                    },
                },
            }
        };
        let w = t.work[0].saturating_add(t.work[1]);
        let over = day < today;
        if !over {
            report
                .notes
                .push(format!("{}: not over yet, not judged", label(day)));
        }
        if over
            && day >= oldest
            && t.receipts >= DAY_MIN_RECEIPTS
            && !before_terms
            && target.is_none()
        {
            uncertain = true;
        }
        let fails = target.filter(|_| over).and_then(|s| {
            let rows = items.entry(day).or_default();
            rows.sort_unstable();
            let q = quantum(rows, s, refresh_secs.clamp(1, 300) * 1000);
            quanta.insert(day, q);
            if t.receipts < DAY_MIN_RECEIPTS {
                return None;
            }
            let verdict = band(
                t.work[1],
                w,
                U256::from(w) * U256::from(s),
                DAY_TOLERANCE_BPS,
                q,
            );
            if verdict.is_none() {
                uncertain = true;
                report.notes.push(format!(
                    "{}: within the routing quantum (10000 Q_step = {q}), not judged",
                    label(day)
                ));
            }
            verdict
        });
        if let Some(s) = target.filter(|_| over) {
            with_target.push((day, *t, s));
        }
        let outage_secs = outage_ms.get(&day).copied().unwrap_or(0) / 1000;
        let left_out_secs = left_ms.get(&day).copied().unwrap_or(0) / 1000;
        if let Some(f) = fails {
            judged += 1;
            if f {
                failures.push(format!(
                    "{}: {} bps of the miner's work went upstream ({} receipts{}), its split is {} bps{}",
                    label(day),
                    bps_of(t.work[1], w).unwrap_or(0),
                    t.receipts,
                    if t.left_out > 0 {
                        format!(", {} in outages left out", t.left_out)
                    } else {
                        String::new()
                    },
                    target.unwrap_or(0),
                    if outage_secs > cap_secs {
                        format!(
                            "; the hub listed {outage_secs} s of outage that day, \
                             {left_out_secs} s left out (max_outage_secs_per_day {cap_secs})"
                        )
                    } else {
                        String::new()
                    }
                ));
            }
        }
        report.days.push(SplitDay {
            day,
            receipts: t.receipts,
            left_out: t.left_out,
            outage_secs,
            left_out_secs,
            work_federation: t.work[0],
            work_upstream: t.work[1],
            upstream_bps: bps_of(t.work[1], w),
            target_bps: target,
            f_bps: f,
            fails,
        });
    }
    // The newest 30 days with a target.
    if let Some(&(last, _, _)) = with_target.last() {
        let first = last.saturating_sub(PERIOD_DAYS - 1);
        let window: Vec<(Tally, u16)> = with_target
            .iter()
            .filter(|(d, _, _)| *d >= first)
            .map(|(_, t, s)| (*t, *s))
            .collect();
        let n: u32 = window.iter().map(|(t, _)| t.receipts).sum();
        let (mut w_up, mut w, mut tw) = (0u128, 0u128, U256::zero());
        for (t, s) in &window {
            let d = t.work[0].saturating_add(t.work[1]);
            w_up = w_up.saturating_add(t.work[1]);
            w = w.saturating_add(d);
            tw += U256::from(d) * U256::from(*s);
        }
        let target = (w > 0).then(|| (tw / U256::from(w)).low_u64() as u16);
        let fails = if n >= PERIOD_MIN_RECEIPTS {
            let q = quanta
                .range(first..=last)
                .fold(U256::zero(), |acc, (_, v)| acc + *v);
            let verdict = band(w_up, w, tw, PERIOD_TOLERANCE_BPS, q);
            if verdict.is_none() {
                uncertain = true;
                report
                    .notes
                    .push("30-day split within summed routing quanta, not judged".into());
            }
            verdict
        } else {
            None
        };
        if let Some(f) = fails {
            judged += 1;
            if f {
                failures.push(format!(
                    "{} to {}: {} bps of the miner's work went upstream ({n} receipts), its split averages {} bps",
                    label(first),
                    label(last),
                    bps_of(w_up, w).unwrap_or(0),
                    target.unwrap_or(0)
                ));
            }
        }
        report.period = Some(PeriodCheck {
            first_day: first,
            last_day: last,
            receipts: n,
            upstream_bps: bps_of(w_up, w),
            target_bps: target,
            fails,
        });
    }
    Ok(Checked {
        failures,
        uncertain,
        judged,
        report,
    })
}

fn label(day: u64) -> String {
    crate::day_label(day)
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: u64 = 20_400;
    /// Difficulty 1: one share weighs 2^16.
    const T1: u32 = 0x1d00_ffff;

    fn at(day: u64, i: u64) -> u64 {
        day * DAY_MS + 1_000 + i * 60_000
    }

    #[test]
    fn days_by_path_with_outages_left_out() {
        let fed: Vec<(u64, u32)> = (0..6).map(|i| (at(D, i), T1)).collect();
        let up: Vec<(u64, u32)> = (0..4)
            .map(|i| (at(D, i), T1))
            .chain([(at(D + 1, 0), T1)])
            .collect();
        // An outage over the first two minutes of D, and one still open.
        let outages = [
            Outage {
                start_ms: at(D, 0),
                end_ms: Some(at(D, 2)),
                reason: "a".into(),
            },
            Outage {
                start_ms: at(D + 1, 0),
                end_ms: None,
                reason: "b".into(),
            },
        ];
        let (left, per_day) = spans(&outages, 21_600, at(D + 1, 5));
        assert_eq!(per_day[&D], 120_000);
        assert_eq!(
            left,
            vec![(at(D, 0), at(D, 2)), (at(D + 1, 0), at(D + 1, 5))]
        );
        let t = tally(&fed, &up, &left);
        assert_eq!(t[&D].work, [4 << 16, 2 << 16]);
        assert_eq!((t[&D].receipts, t[&D].left_out), (6, 4));
        assert_eq!((t[&(D + 1)].receipts, t[&(D + 1)].left_out), (0, 1));
    }

    /// TDR 06b §4.9: at most the miner's cap of a day's listed outage time
    /// is left out, the earliest; receipts in outage time past it count, so
    /// a split=100 miner moved to the federation for ten hours fails the
    /// day under the 6 h default, and passes under a 12 h cap.
    #[test]
    fn the_cap_counts_outage_time_past_six_hours() {
        let h = 3_600_000;
        let start = D * DAY_MS + h;
        let outages = [Outage {
            start_ms: start,
            end_ms: Some(start + 10 * h),
            reason: "link lost: down".into(),
        }];
        // 600 federation receipts over the outage, 600 upstream outside it.
        let fed: Vec<(u64, u32)> = (0..600).map(|i| (start + i * 60_000, T1)).collect();
        let up: Vec<(u64, u32)> = (0..600)
            .map(|i| (start + 10 * h + 1_000 + i * 10_000, T1))
            .collect();
        let (left, per_day) = spans(&outages, 21_600, D * DAY_MS + DAY_MS);
        assert_eq!(per_day[&D], 10 * h);
        assert_eq!(left, vec![(start, start + 6 * h)]);
        let t = tally(&fed, &up, &left);
        assert_eq!((t[&D].receipts, t[&D].left_out), (840, 360));
        assert_eq!(day_fails(&t[&D], 10_000), Some(true));
        let (left, _) = spans(&outages, 43_200, D * DAY_MS + DAY_MS);
        let t = tally(&fed, &up, &left);
        assert_eq!((t[&D].receipts, t[&D].left_out), (600, 600));
        assert_eq!(day_fails(&t[&D], 10_000), Some(false));
    }

    /// One outage from the epoch to the end of time costs the auditor a
    /// piece a day up to its clock, not 2^64 ms of days.
    #[test]
    fn a_hostile_outage_list_is_held_to_the_clock() {
        let outages = [Outage {
            start_ms: 0,
            end_ms: Some(u64::MAX),
            reason: "forever".into(),
        }];
        let (left, per_day) = spans(&outages, 21_600, D * DAY_MS + 5);
        assert_eq!(per_day.len() as u64, D + 1);
        assert_eq!(left.len() as u64, D + 1);
        assert_eq!(left.last(), Some(&(D * DAY_MS, D * DAY_MS + 5)));
    }

    #[test]
    fn a_day_against_its_target() {
        let day = |up: u128, fed: u128, n: u32| Tally {
            work: [fed, up],
            receipts: n,
            left_out: 0,
        };
        // 50% exactly, and at the 2% bounds: 52% passes, 52.01% fails.
        assert_eq!(day_fails(&day(5_000, 5_000, 500), 5_000), Some(false));
        assert_eq!(day_fails(&day(5_200, 4_800, 500), 5_000), Some(false));
        assert_eq!(day_fails(&day(5_201, 4_799, 500), 5_000), Some(true));
        assert_eq!(day_fails(&day(4_800, 5_200, 500), 5_000), Some(false));
        assert_eq!(day_fails(&day(4_799, 5_201, 500), 5_000), Some(true));
        // Too few receipts to judge.
        assert_eq!(day_fails(&day(0, 10_000, 499), 5_000), None);
        // 3 points more federation than declared (the skew_split cheat).
        assert_eq!(day_fails(&day(4_700, 5_300, 2_000), 5_000), Some(true));
        // Single-path splits, and work past 2^64.
        assert_eq!(day_fails(&day(0, u128::MAX / 2, 900), 0), Some(false));
        assert_eq!(day_fails(&day(1, u128::MAX / 2, 900), 10_000), Some(true));
    }

    #[test]
    fn thirty_days_against_their_weighted_target() {
        let day = |up: u128, fed: u128| Tally {
            work: [fed, up],
            receipts: 600,
            left_out: 0,
        };
        // Each day within 2%, all of them 1% high: the period fails.
        let high: Vec<(Tally, u16)> = (0..30).map(|_| (day(5_100, 4_900), 5_000)).collect();
        assert!(high.iter().all(|(t, s)| day_fails(t, *s) == Some(false)));
        assert_eq!(period_fails(&high), Some(true));
        // Off both ways, balanced: the period passes. Targets weigh by work.
        let mixed: Vec<(Tally, u16)> = (0..30)
            .map(|i| {
                if i % 2 == 0 {
                    (day(5_100, 4_900), 5_000)
                } else {
                    (day(2_900, 7_100), 3_000)
                }
            })
            .collect();
        assert_eq!(period_fails(&mixed), Some(false));
        // At 0.5% it passes; too few receipts are not judged.
        let edge: Vec<(Tally, u16)> = (0..30).map(|_| (day(5_050, 4_950), 5_000)).collect();
        assert_eq!(period_fails(&edge), Some(false));
        assert_eq!(period_fails(&high[..24]), None);
    }
}
