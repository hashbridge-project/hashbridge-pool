//! Deterministic, integer-only score-based PPLNS (Phase plan 1.2).
//!
//! `D_fp` is the global multiplier in Q64.64, starting at 2^64 (1.0). For each legacy share or v2 work quantum: `D_fp = (D_fp * alpha_fp) >> 64`, then (if `D_fp < 2^threshold`) a
//! rescale, then the credit `(w << 64) / D_fp` is added to the miner's stored score.
//! Rescale: every stored score `= (score * D_fp) >> 64`, total recomputed as the
//! sum, `D_fp = 2^64`, `scale_gen += 1`; the factor published is the old `D_fp`.
//! Real score = `(stored * D_fp) >> 64`.

use crate::util::{u128_str, Key32};
use primitive_types::U256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const ONE_FP: u128 = 1u128 << 64;

/// Difficulty 1024 in the receipt target's units (2^16 per diff 1).
pub const Q_WORK: u128 = 1024 << 16;
/// Work-based window of 2^26 quanta (2^68 hashes with Q_WORK).
pub const DEFAULT_ALPHA_V2_FP: u128 = ONE_FP - (1 << 38);

pub fn valid_work_terms(q: u128, alpha: u128) -> bool {
    (1 << 16..=1 << 40).contains(&q) && (ONE_FP / 2..=ONE_FP - (1 << 24)).contains(&alpha)
}

pub const MAX_STEPS: u64 = (1 << 20) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkClock {
    #[serde(with = "u128_str")]
    pub q_work: u128,
    #[serde(with = "u128_str")]
    pub alpha_fp: u128,
    #[serde(with = "u128_str")]
    pub work_carry: u128,
    #[serde(with = "u128_str")]
    pub cum_work_quanta: u128,
}
impl WorkClock {
    pub fn valid(&self) -> bool {
        self.work_carry < self.q_work && (1..ONE_FP).contains(&self.alpha_fp)
    }
    pub fn total(&self) -> U256 {
        U256::from(self.cum_work_quanta) * U256::from(self.q_work) + U256::from(self.work_carry)
    }
    pub fn advance(&mut self, w: u128) -> Option<u64> {
        if !self.valid() {
            return None;
        }
        let sum = U256::from(self.work_carry) + U256::from(w);
        let q = U256::from(self.q_work);
        let steps = sum / q;
        if steps > U256::from(MAX_STEPS) {
            return None;
        }
        self.cum_work_quanta = self.cum_work_quanta.checked_add(steps.low_u128())?;
        self.work_carry = (sum % q).low_u128();
        Some(steps.low_u64())
    }
}

/// Apply powers from least to most significant bit. Rounding is consensus-visible.
pub fn decay(mut d: u128, mut alpha: u128, mut steps: u64) -> u128 {
    while steps != 0 {
        if steps & 1 != 0 {
            d = mul_q64(d, alpha);
        }
        steps >>= 1;
        alpha = mul_q64(alpha, alpha);
    }
    d.max(1)
}

/// Find the first threshold crossing, including a crossing on the last step.
pub fn crossing(d: u128, alpha: u128, threshold: u32, steps: u64) -> Option<u64> {
    let below = |n| decay(d, alpha, n) < (1u128 << threshold);
    if !below(steps) {
        return None;
    }
    let (mut lo, mut hi) = (1, steps);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if below(mid) {
            hi = mid
        } else {
            lo = mid + 1
        }
    }
    Some(lo)
}

/// Legacy v1 alpha: 1 - 2^-16 (window of ~65,536 local shares).
pub const DEFAULT_ALPHA_FP: u128 = 18_446_462_598_732_840_960;

/// `(a * b) >> 64` without overflow. Saturates at u128::MAX.
pub fn mul_q64(a: u128, b: u128) -> u128 {
    let p = (U256::from(a) * U256::from(b)) >> 64;
    if p > U256::from(u128::MAX) {
        u128::MAX
    } else {
        p.as_u128()
    }
}

pub fn credit_for(weight: u64, d_fp: u128) -> u128 {
    assert!(d_fp > 0, "D_fp must stay positive");
    ((weight as u128) << 64) / d_fp
}

/// alpha_fp for a decay window of `n` shares, `floor(2^64 * (1 - 1/n))`. Exact integer
/// approximation of `exp(-1/n)` to first order; the hub publishes the value it uses.
pub fn alpha_for_window(n: u64) -> u128 {
    assert!(n > 1);
    ONE_FP - ONE_FP / n as u128
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RescaleEvent {
    pub scale_gen_old: u16,
    pub scale_gen_new: u16,
    #[serde(with = "u128_str")]
    pub factor_fp: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreditOutcome {
    pub credit: u128,
    pub stored_after: u128,
    pub total_after: u128,
    pub d_fp_after: u128,
    pub scale_gen: u16,
    pub rescale: Option<RescaleEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreLedger {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<WorkClock>,
    #[serde(with = "u128_str")]
    pub alpha_fp: u128,
    pub rescale_log2_threshold: u32,
    #[serde(with = "u128_str")]
    pub d_fp: u128,
    pub scale_gen: u16,
    pub scores: BTreeMap<Key32, StoredScore>,
    #[serde(with = "u128_str")]
    pub total_stored: u128,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredScore(#[serde(with = "u128_str")] pub u128);

impl ScoreLedger {
    pub fn new(alpha_fp: u128, rescale_log2_threshold: u32) -> Self {
        assert!(alpha_fp > 0 && alpha_fp < ONE_FP, "alpha must be in (0, 1)");
        assert!(rescale_log2_threshold < 64, "threshold must be below 2^64");
        Self {
            clock: None,
            alpha_fp,
            rescale_log2_threshold,
            d_fp: ONE_FP,
            scale_gen: 0,
            scores: BTreeMap::new(),
            total_stored: 0,
        }
    }

    pub fn with_work_clock(mut self, q_work: u128) -> Self {
        assert_ne!(q_work, 0);
        self.clock = Some(WorkClock {
            q_work,
            alpha_fp: self.alpha_fp,
            work_carry: 0,
            cum_work_quanta: 0,
        });
        self
    }

    /// One receipt can publish one rescale. Bound jobs to at most a full
    /// generation so a crossing leaves less than one generation outstanding.
    pub fn max_weight(&self) -> u128 {
        self.clock.map_or(u128::MAX, |c| {
            c.q_work.saturating_mul(u128::from(
                crossing(ONE_FP, c.alpha_fp, self.rescale_log2_threshold, MAX_STEPS)
                    .unwrap_or(MAX_STEPS),
            ))
        })
    }

    pub fn stored(&self, miner: &Key32) -> u128 {
        self.scores.get(miner).map(|s| s.0).unwrap_or(0)
    }

    pub fn real(&self, miner: &Key32) -> u128 {
        mul_q64(self.stored(miner), self.d_fp)
    }

    /// Credit one accepted share of `weight` to `miner`.
    pub fn credit(&mut self, miner: Key32, weight: u64) -> CreditOutcome {
        let steps = match &mut self.clock {
            None => 1,
            Some(clock) => clock
                .advance(u128::from(weight))
                .expect("admitted share weight"),
        };
        let rescale = if let Some(n) =
            crossing(self.d_fp, self.alpha_fp, self.rescale_log2_threshold, steps)
        {
            self.d_fp = decay(self.d_fp, self.alpha_fp, n);
            let event = self.rescale();
            self.d_fp = decay(ONE_FP, self.alpha_fp, steps - n);
            assert!(
                self.d_fp >= 1u128 << self.rescale_log2_threshold,
                "share exceeds one generation"
            );
            Some(event)
        } else {
            self.d_fp = decay(self.d_fp, self.alpha_fp, steps);
            None
        };
        // Stored units are inverse-D normalized. The corresponding real
        // score is mul_q64(stored, D), including after a rescale.
        let credit = credit_for(weight, self.d_fp);
        let entry = self.scores.entry(miner).or_default();
        entry.0 = entry.0.saturating_add(credit);
        self.total_stored = self.total_stored.saturating_add(credit);
        CreditOutcome {
            credit,
            stored_after: entry.0,
            total_after: self.total_stored,
            d_fp_after: self.d_fp,
            scale_gen: self.scale_gen,
            rescale,
        }
    }

    /// What `credit` would produce, without mutating the ledger.
    pub fn preview(&self, miner: Key32, weight: u64) -> CreditOutcome {
        self.clone().credit(miner, weight)
    }

    pub fn rescale(&mut self) -> RescaleEvent {
        let factor = self.d_fp;
        let mut total = 0u128;
        for s in self.scores.values_mut() {
            s.0 = mul_q64(s.0, factor);
            total = total.saturating_add(s.0);
        }
        self.scores.retain(|_, s| s.0 > 0);
        self.total_stored = total;
        self.d_fp = ONE_FP;
        let old = self.scale_gen;
        self.scale_gen = self.scale_gen.wrapping_add(1);
        RescaleEvent {
            scale_gen_old: old,
            scale_gen_new: self.scale_gen,
            factor_fp: factor,
        }
    }
}

/// Apply a rescale factor to a stored score from before the rescale (auditor side).
pub fn apply_rescale(score: u128, factor_fp: u128) -> u128 {
    mul_q64(score, factor_fp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(n: u8) -> Key32 {
        Key32([n; 32])
    }

    #[test]
    fn work_clock_carries_across_shares_and_splits_at_the_first_crossing() {
        let mut ledger = ScoreLedger::new(ONE_FP / 2, 62).with_work_clock(10);
        ledger.credit(k(1), 9);
        assert_eq!(ledger.d_fp, ONE_FP);
        ledger.credit(k(1), 12);
        assert_eq!(ledger.d_fp, ONE_FP / 4);
        let o = ledger.credit(k(2), 20);
        assert_eq!(o.rescale.unwrap().factor_fp, ONE_FP / 8);
        assert_eq!(o.d_fp_after, ONE_FP / 2);
        let mut c = ledger.clock.unwrap();
        assert_eq!((c.cum_work_quanta, c.work_carry), (4, 1));
        let before = c;
        assert_eq!(c.advance((1 << 20) * 10), None);
        assert_eq!(c, before);
    }

    #[test]
    fn first_credit() {
        let mut l = ScoreLedger::new(DEFAULT_ALPHA_FP, 32);
        let o = l.credit(k(1), 100);
        assert_eq!(o.d_fp_after, mul_q64(ONE_FP, DEFAULT_ALPHA_FP));
        assert_eq!(o.credit, (100u128 << 64) / o.d_fp_after);
        assert_eq!(o.stored_after, o.credit);
        assert_eq!(o.total_after, o.credit);
    }

    #[test]
    fn total_equals_sum_through_rescales() {
        let alpha = (97u128 << 64) / 100;
        let mut l = ScoreLedger::new(alpha, 32);
        let mut rescales = 0;
        for i in 0..2000u64 {
            let o = l.credit(k((i % 5) as u8), 1 + (i * 7919) % 1000);
            if o.rescale.is_some() {
                rescales += 1;
            }
            let sum: u128 = l.scores.values().map(|s| s.0).sum();
            assert_eq!(sum, l.total_stored);
        }
        assert!(rescales >= 2, "expected rescales, got {rescales}");
    }

    #[test]
    fn real_score_decays() {
        let mut l = ScoreLedger::new(alpha_for_window(10), 32);
        l.credit(k(1), 1000);
        let r0 = l.real(&k(1));
        for _ in 0..50 {
            l.credit(k(2), 1000);
        }
        assert!(l.real(&k(1)) < r0 / 100);
    }
}
