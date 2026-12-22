//! Independent checks on work between two signed v2 snapshot headers.
use super::{HashMap, SnapshotHeader, U256};
use hubledger::scoring::{mul_q64, WorkClock, ONE_FP};

#[derive(Clone, Copy)]
pub(super) struct Terms {
    pub q: u128,
    pub alpha: u128,
    pub threshold: u32,
}

// An n-step product has n multiplications when reused squares are unfolded.
// Each floor loses <1 ulp and all other factors are <=1. Thus the true D
// lies between the ideal product minus n and the ideal product. Evaluate
// outward with integer rounding. Squaring the prefix then appending a bit
// makes each envelope monotone in n, independent of share boundaries.
fn power(d: u128, alpha: u128, n: u128, up: bool) -> u128 {
    let mul = |x: u128, y: u128| {
        let floor = mul_q64(x, y);
        floor + u128::from(up && (x.wrapping_mul(y) as u64) != 0)
    };
    let mut p = ONE_FP;
    for i in (0..128 - n.leading_zeros()).rev() {
        p = mul(p, p);
        if n & (1u128 << i) != 0 {
            p = mul(p, alpha);
        }
    }
    mul(d, p)
}

fn fits(d: u128, end: u128, alpha: u128, n: u128) -> bool {
    match n {
        0 => d == end,
        1 => mul_q64(d, alpha).max(1) == end,
        _ => {
            end <= d
                && power(d, alpha, n, false).saturating_sub(n) <= end
                && end <= power(d, alpha, n, true)
        }
    }
}

fn first(mut lo: u128, mut hi: u128, ok: impl Fn(u128) -> bool) -> u128 {
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if ok(mid) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

// Invert the envelopes for each generation, since a signed rescale
// publishes its factor but not the exact position of its crossing.
fn segment(
    d: u128,
    end: u128,
    alpha: u128,
    max: u128,
    threshold: Option<u128>,
) -> Result<(u128, u128), &'static str> {
    let low = first(u128::from(threshold.is_some()), max, |n| {
        power(d, alpha, n, false).saturating_sub(n) <= end
    });
    let too_far = |n| {
        power(d, alpha, n, true) < end
            || threshold.is_some_and(|t| n > 0 && power(d, alpha, n - 1, true) < t)
    };
    let high = if too_far(max) {
        first(0, max, too_far).saturating_sub(1)
    } else {
        max
    };
    if low > high || too_far(low) || power(d, alpha, low, false).saturating_sub(low) > end {
        return Err("work clock decay outside rounding bound");
    }
    Ok((low, high))
}

/// Stored score bounds are independent of the asserted work clock.
/// After a rescale the largest possible credit multiplier D is one.
pub(super) fn score_bounds(
    a: &SnapshotHeader,
    b: &SnapshotHeader,
    base: u128,
    v2: bool,
) -> (U256, U256) {
    let delta = U256::from(b.total_stored.saturating_sub(base));
    let upper = if a.scale_gen == b.scale_gen {
        a.d_at_snapshot
    } else {
        ONE_FP
    };
    // V2 compares an integral clock count to the exact lower bound.
    // Keep v1's historical per-interval floor for its estimated range.
    let rounding = if v2 { ONE_FP - 1 } else { 0 };
    (
        (delta * U256::from(b.d_at_snapshot) + U256::from(rounding)) >> 64,
        (delta * U256::from(upper)) >> 64,
    )
}

impl Terms {
    pub fn clock(self, h: &SnapshotHeader) -> Result<WorkClock, &'static str> {
        h.clock
            .filter(|c| {
                h.version == hubledger::SNAPSHOT_V2
                    && c.valid()
                    && c.q_work == self.q
                    && c.alpha_fp == self.alpha
                    && (1u128 << self.threshold..=ONE_FP).contains(&h.d_at_snapshot)
            })
            .ok_or("snapshot does not match pinned v2 work clock terms")
    }

    pub fn checked(
        self,
        a: &SnapshotHeader,
        b: &SnapshotHeader,
        factors: &HashMap<u16, u128>,
    ) -> Result<Option<(U256, U256)>, &'static str> {
        let (x, y) = (self.clock(a)?, self.clock(b)?);
        let work = y
            .total()
            .checked_sub(x.total())
            .ok_or("work clock regression")?;
        let n = y.cum_work_quanta - x.cum_work_quanta;
        let (d, end) = (a.d_at_snapshot, b.d_at_snapshot);
        let mut base = a.total_stored;
        let mut minimum_base = base;
        let hi = if b.scale_gen == a.scale_gen {
            if !fits(d, end, self.alpha, n) {
                return Err("work clock decay outside rounding bound");
            }
            if b.total_stored < a.total_stored {
                return Err("stored score regression");
            }
            U256::MAX
        } else {
            if b.scale_gen < a.scale_gen || n == 0 {
                return Err("invalid work clock generation");
            }
            let mut start = d;
            let (mut min, mut max) = (0u128, 0u128);
            let threshold = 1u128 << self.threshold;
            for g in a.scale_gen + 1..=b.scale_gen {
                let Some(&factor) = factors.get(&g) else {
                    return Ok(None);
                };
                if factor == 0 || factor >= threshold {
                    return Err("invalid work clock rescale factor");
                }
                let (l, h) = segment(start, factor, self.alpha, n, Some(threshold))?;
                min = min.checked_add(l).ok_or("work clock generation overflow")?;
                max = max.saturating_add(h);
                base = mul_q64(base, factor);
                minimum_base = mul_q64(minimum_base, factor).saturating_sub(a.leaf_count.into());
                start = ONE_FP;
            }
            let (l, h) = segment(start, end, self.alpha, n, None)?;
            if min > n || l > n - min || max.saturating_add(h) < n {
                return Err("work clock quanta incompatible with rescale decay");
            }
            // Every share from the final crossing onward adds at least its
            // raw weight to the final stored total. Earlier work is bounded
            // by the latest possible crossing, less the initial carry and
            // at least one unit from the share that crossed. This allows
            // per-miner flooring (even miners disappearing) at each reset.
            let before =
                U256::from(max.min(n - l)) * U256::from(self.q) - U256::from(x.work_carry + 1);
            before
                + U256::from(
                    b.total_stored
                        .checked_sub(minimum_base)
                        .ok_or("work clock score regression at rescale")?,
                )
        };
        let (score_lo, score_hi) = score_bounds(a, b, base, true);
        // The pinned carry and cumulative count specify an exact interval.
        // A clock can narrow the score bracket, never extend either end.
        let (clock_lo, clock_hi) = (work, work.min(hi));
        let lo = score_lo.max(clock_lo);
        let hi = score_hi.min(clock_hi);
        if lo > hi {
            return Err("work clock outside score-derived bracket");
        }
        Ok(Some((lo, hi)))
    }
}
