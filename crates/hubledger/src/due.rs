//! Per-miner split of one hub-share's payout (`V_s`) — the arithmetic audit rule 5
//! checks. Shared by the hub's distribution code and the auditor.
//!
//! `gross_i = floor(V_s * score_i * (10000 - b_i) / (total * (10000 - c)))`
//!
//! where `b_i` is the miner's donation rate and `c` a rate the coinbase already
//! took. Since ADR-004 no coinbase takes a donation, so callers pass `c = 0`: the
//! miner's proportional share is `floor(V_s * score_i / total)`, its own rate
//! comes off that, and the hub pays the difference to the project. With `c` the
//! floor of the weighted average of the `b_i`, `sum(gross_i) <= V_s` still holds.
//! The hub fee is then `fee_i = floor(gross_i * fee_bps / 10000)` and the miner is
//! due `gross_i - fee_i`.

use primitive_types::U256;
use serde::{Deserialize, Serialize};

pub const BPS: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Due {
    pub gross: u64,
    pub fee: u64,
    pub net: u64,
}

pub fn miner_due(
    v_s: u64,
    score: u128,
    total: u128,
    miner_bps: u16,
    committed_bps: u16,
    fee_bps: u16,
) -> Due {
    let miner_bps = (miner_bps as u64).min(BPS);
    let committed_bps = committed_bps as u64;
    if total == 0 || committed_bps >= BPS || score == 0 {
        return Due {
            gross: 0,
            fee: 0,
            net: 0,
        };
    }
    let num = U256::from(v_s) * U256::from(score) * U256::from(BPS - miner_bps);
    let den = U256::from(total) * U256::from(BPS - committed_bps);
    let g = num / den;
    let gross = if g > U256::from(u64::MAX) {
        u64::MAX
    } else {
        g.low_u64()
    };
    let fee = ((gross as u128 * (fee_bps as u128).min(BPS as u128)) / BPS as u128) as u64;
    Due {
        gross,
        fee,
        net: gross - fee,
    }
}

/// Score-weighted average donation rate of a snapshot, rounded down.
pub fn weighted_donation_bps<I: IntoIterator<Item = (u128, u16)>>(entries: I) -> u16 {
    let mut num = U256::zero();
    let mut den = U256::zero();
    for (score, bps) in entries {
        num += U256::from(score) * U256::from(bps.min(BPS as u16));
        den += U256::from(score);
    }
    if den.is_zero() {
        return 0;
    }
    (num / den).low_u64() as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sum_never_exceeds_payout() {
        let scores = [(1_000u128, 100u16), (3_333, 0), (12_345, 250), (7, 10_000)];
        let total: u128 = scores.iter().map(|s| s.0).sum();
        let c = weighted_donation_bps(scores.iter().copied());
        for v in [1u64, 999, 312_500_000, 1_000_000_007] {
            let sum: u64 = scores
                .iter()
                .map(|(s, b)| miner_due(v, *s, total, *b, c, 0).gross)
                .sum();
            assert!(sum <= v, "v={v} sum={sum}");
        }
    }

    #[test]
    fn uniform_rate_is_exact() {
        let d = miner_due(1_000_000, 1, 4, 100, 100, 200);
        assert_eq!(d.gross, 250_000);
        assert_eq!(d.fee, 5_000);
        assert_eq!(d.net, 245_000);
    }
}
