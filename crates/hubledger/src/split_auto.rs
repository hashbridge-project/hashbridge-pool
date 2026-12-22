//! `split=auto` (TDR 06 §5.4, build step 6; ADR-006 §5.2): the federation
//! fraction `f_t` a hub routes its auto workers by on UTC day `t`, computed
//! from the share chain alone so an auditor recomputes it (audit rule 10,
//! U3). Method `hb-auto-1`, the same in the hub, the auditor and
//! `tools/pyledger`:
//!
//! ```text
//! shares(t−1) = main-chain shares whose own time is in day t−1, among the
//!               heights the range rule below gives
//! kept        = those whose Bitcoin target is within 4× of the day's median
//!               Bitcoin target (either way)
//! r_i   = floor( T_b,i · 2^64 / T_s,i )                    Q64; T_b the share's Bitcoin
//!                                                           target, T_s its share target
//! m     = floor( Σ r_i / n )                               the Q64 mean over the kept
//! raw   = floor( 2,592,000 · m · 10^4 / (share_interval_s · target_blocks_per_month · 2^64) )
//! f_bps = clamp( raw, floor_bps, 10^4 ); a day with no shares takes floor_bps
//! s     = 10^4 − f_bps                                     auto's upstream fraction
//! ```
//!
//! `raw` is `E_t / target` in basis points, `E_t = (2,592,000 / share_interval_s) · m / 2^64`
//! the federation's expected blocks per 30 days, with a single floor at the
//! end. All in 512-bit integers: a share's ratio may exceed 2^256.
//!
//! **The day's shares.** Each main-chain share has its own `time`, which
//! P2Poolv2's consensus requires to exceed the median of its 11 ancestors'
//! times, so the share chain's median time past (`MTP(h)`, the median of the
//! times of heights `h − 10 ..= h`) never falls. Shares are dated by that
//! time, and the median time past bounds the heights, as `hb-fpps-1` does
//! with Bitcoin's: day `d`'s shares are those dated in `[d · 86400, (d + 1) ·
//! 86400)` among the heights from the first whose `MTP` is at least `start −
//! 7200` to the first (`hi`) whose `MTP` is at least `end`. Every share above
//! `hi` has a time above `MTP(hi) ≥ end`, so none of them is dated in the
//! day. The day is **final** once the share chain's tip is [`FINAL_DEPTH`]
//! shares above `hi`, the depth the hub's node read API re-reads for
//! reorganisations. A share dated in the day but below the range is counted
//! in no day, the same for everyone.
//!
//! **Unchecked Bitcoin bits.** Nothing checks a share's Bitcoin header
//! against the Bitcoin chain, so one cheap share carrying a regtest's bits
//! would drive the mean, and `f`, to 1 for a day for every hub. A share whose
//! Bitcoin target is more than [`BTC_TARGET_SPAN`] (4) times above or below
//! the median Bitcoin target of the day's dated shares (sorted, the upper
//! middle one, as [`median`] takes it) is left out of the mean and counted
//! in `left_out`. Bitcoin's retarget moves the target by at most 4× (mainnet,
//! testnet4 and signet), so an honest day's shares are never left out; on a
//! regtest devnet every share carries the same bits and all are kept. A lab
//! chain that retargets several times in one day can lose its extremes, the
//! same for the hub and the auditor.
//!
//! **One value per day.** Day `t` uses day `t − 1`'s shares and the split
//! parameters of the upstream terms (kind 1383) in force at day `t`'s start,
//! or, on the day version 1 took effect, version 1's ([`params_for_day`]).

use crate::fpps::TermsVersion;
use crate::target::from_compact;
pub use primitive_types::U512;
use serde::{Deserialize, Serialize};

/// The method these functions implement.
pub const METHOD: &str = "hb-auto-1";
pub const METHOD_V2: &str = "hb-auto-2";
pub const DAY_S: u64 = 86_400;
pub const DAY_MS: u64 = 86_400_000;
/// The period `E` counts blocks over: 30 days.
pub const PERIOD_S: u64 = 2_592_000;
/// P2Poolv2's median-time-past window (`MTP_WINDOW`).
pub const MTP_WINDOW: u32 = 11;
/// How far before a day's start the search for its shares begins, in the
/// share chain's median time past.
pub const PAST_SLACK_S: u64 = 7_200;
/// Shares above the range's top before a day is final.
pub const FINAL_DEPTH: u32 = 10;
/// How far a share's Bitcoin target may sit above or below its day's median
/// before the mean leaves it out: Bitcoin's retarget clamp.
pub const BTC_TARGET_SPAN: u64 = 4;
pub const ALL_BPS: u16 = 10_000;

/// What `f_t` is computed with (TDR 06 §5.4), as the terms publish them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoParams {
    /// The share chain's target spacing, seconds.
    pub share_interval_s: u32,
    /// The federation block rate an auto miner wants before it mines only
    /// the federation.
    pub target_blocks_per_month: u32,
    /// The least federation fraction, basis points.
    pub floor_bps: u16,
}

impl AutoParams {
    /// Why these parameters cannot be used, if they cannot.
    pub fn problem(&self) -> Option<&'static str> {
        if self.share_interval_s == 0 {
            Some("share_interval_s is 0")
        } else if self.target_blocks_per_month == 0 {
            Some("target_blocks_per_month is 0")
        } else if self.floor_bps > ALL_BPS {
            Some("floor_bps is above 10000")
        } else {
            None
        }
    }
}

/// The split terms (kind-1383 content's `split`): what `x` means on a split
/// port (`default`, `"auto"` or an upstream percent) and the auto parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitTerms {
    pub default: String,
    pub share_interval_s: u32,
    pub target_blocks_per_month: u32,
    pub floor_bps: u16,
}

impl SplitTerms {
    pub fn params(&self) -> AutoParams {
        AutoParams {
            share_interval_s: self.share_interval_s,
            target_blocks_per_month: self.target_blocks_per_month,
            floor_bps: self.floor_bps,
        }
    }

    /// Why these terms are malformed, if they are.
    pub fn problem(&self) -> Option<&'static str> {
        let default_ok = self.default == "auto"
            || self
                .default
                .parse::<u8>()
                .is_ok_and(|p| p <= 100 && p.to_string() == self.default);
        if !default_ok {
            return Some("default is neither auto nor a percent");
        }
        self.params().problem()
    }
}

/// The split parameters day `day` uses: those of the terms version in force
/// at the day's start, or on the day version 1 took effect, version 1's.
/// `None` when that version publishes none (a version from before step 6).
pub fn params_for_day(versions: &[TermsVersion], day: u64) -> Option<(u32, AutoParams)> {
    let v = crate::fpps::in_force(versions, day * DAY_MS).or_else(|| {
        versions
            .first()
            .filter(|v| v.terms.effective_from / DAY_S == day)
    })?;
    let s = v.terms.split.as_ref()?;
    s.problem().is_none().then(|| (v.terms.seq, s.params()))
}

/// What `f_t` reads of one main-chain share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareFacts {
    pub height: u32,
    /// The share's own time, which the share chain's consensus orders: the
    /// date it counts on.
    pub time: u32,
    /// Its share chain target, compact.
    pub bits: u32,
    /// Its Bitcoin header's target, compact.
    pub btc_bits: u32,
}

/// The share chain's main chain, as the method reads it: a HashBridge node's
/// read API (`/share_headers`), or a list.
pub trait ShareSource {
    /// The main chain's tip height; `None` before its first share.
    fn share_tip(&mut self) -> Result<Option<u32>, String>;
    /// Main-chain shares at heights `from ..= to` (`to` at most the tip),
    /// ascending.
    fn shares(&mut self, from: u32, to: u32) -> Result<Vec<ShareFacts>, String>;
}

/// The median of up to [`MTP_WINDOW`] share times (sorted, the middle one,
/// the upper of two): P2Poolv2's and Bitcoin Core's rule.
pub fn median(times: &[u32]) -> u32 {
    let mut w = times.to_vec();
    w.sort_unstable();
    w[w.len() / 2]
}

/// The share chain's median time past at `height`: the median of the times
/// of heights `height − 10 ..= height`.
pub fn mtp_at(src: &mut dyn ShareSource, height: u32) -> Result<u32, String> {
    let from = height.saturating_sub(MTP_WINDOW - 1);
    let s = src.shares(from, height)?;
    if s.len() as u32 != height - from + 1 {
        return Err(format!(
            "the share chain gave {} shares for {from}..={height}",
            s.len()
        ));
    }
    Ok(median(&s.iter().map(|x| x.time).collect::<Vec<_>>()))
}

/// The lowest height whose median time past is at least `t`; `None` while
/// the tip's is below it.
pub fn first_mtp_at_least(
    src: &mut dyn ShareSource,
    tip: u32,
    t: u64,
) -> Result<Option<u32>, String> {
    if (mtp_at(src, tip)? as u64) < t {
        return Ok(None);
    }
    let (mut lo, mut hi) = (0u32, tip);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if mtp_at(src, mid)? as u64 >= t {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok(Some(lo))
}

/// A day's shares by the range rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayShares {
    pub day: u64,
    /// The heights searched, `lo ..= hi`.
    pub lo: u32,
    pub hi: u32,
    /// Those dated in the day, ascending.
    pub shares: Vec<ShareFacts>,
}

/// Day `day`'s shares; `None` while the day is not final (or the share
/// chain has no share yet).
pub fn day_shares(src: &mut dyn ShareSource, day: u64) -> Result<Option<DayShares>, String> {
    let (start, end) = (day * DAY_S, (day + 1) * DAY_S);
    let Some(tip) = src.share_tip()? else {
        return Ok(None);
    };
    let Some(hi) = first_mtp_at_least(src, tip, end)? else {
        return Ok(None);
    };
    if tip < hi.saturating_add(FINAL_DEPTH) {
        return Ok(None);
    }
    let lo = first_mtp_at_least(src, tip, start.saturating_sub(PAST_SLACK_S))?
        .unwrap_or(hi)
        .min(hi);
    let all = src.shares(lo, hi)?;
    if all.len() as u32 != hi - lo + 1 {
        return Err(format!(
            "the share chain gave {} shares for {lo}..={hi}",
            all.len()
        ));
    }
    let shares = all
        .into_iter()
        .filter(|s| (start..end).contains(&(s.time as u64)))
        .collect();
    Ok(Some(DayShares {
        day,
        lo,
        hi,
        shares,
    }))
}

/// A share's ratio `floor(T_b · 2^64 / T_s)`: the chance (Q64) that it is a
/// block. A zero share target counts as 1.
pub fn ratio_q64(btc_bits: u32, share_bits: u32) -> U512 {
    let tb = U512::from(from_compact(btc_bits));
    let ts = U512::from(from_compact(share_bits)).max(U512::one());
    (tb << 64) / ts
}

/// The shares whose Bitcoin target is within [`BTC_TARGET_SPAN`] times of
/// the median Bitcoin target of `shares` (the upper middle one), either way
/// (exactly 4× is kept), and how many are left out. The median share is
/// always kept, so a day with shares keeps at least one.
pub fn kept_shares(shares: &[ShareFacts]) -> (Vec<ShareFacts>, u32) {
    if shares.is_empty() {
        return (vec![], 0);
    }
    let mut targets: Vec<_> = shares.iter().map(|s| from_compact(s.btc_bits)).collect();
    targets.sort_unstable();
    let m = U512::from(targets[targets.len() / 2]);
    let span = U512::from(BTC_TARGET_SPAN);
    let kept: Vec<ShareFacts> = shares
        .iter()
        .filter(|s| {
            let t = U512::from(from_compact(s.btc_bits));
            t <= m * span && t * span >= m
        })
        .copied()
        .collect();
    let left_out = (shares.len() - kept.len()) as u32;
    (kept, left_out)
}

/// The Q64 mean of the shares' ratios, `None` for no shares.
pub fn mean_q64(shares: &[ShareFacts]) -> Option<U512> {
    if shares.is_empty() {
        return None;
    }
    let sum = shares
        .iter()
        .fold(U512::zero(), |a, s| a + ratio_q64(s.btc_bits, s.bits));
    Some(sum / U512::from(shares.len() as u64))
}

/// `floor(2,592,000 · mean · 10^4 / (share_interval_s · target · 2^64))`,
/// unclamped and saturated at `u64::MAX`: `E / target` in basis points.
pub fn raw_bps(p: &AutoParams, mean: U512) -> u64 {
    let num = U512::from(PERIOD_S) * mean * U512::from(ALL_BPS as u64);
    let den = (U512::from(p.share_interval_s.max(1))
        * U512::from(p.target_blocks_per_month.max(1)))
        << 64;
    let v = num / den;
    if v > U512::from(u64::MAX) {
        u64::MAX
    } else {
        v.low_u64()
    }
}

/// `E` in thousandths of a block per 30 days, saturated: for display.
pub fn expected_milli(p: &AutoParams, mean: U512) -> u64 {
    let v = (U512::from(PERIOD_S) * mean * U512::from(1_000u64))
        / (U512::from(p.share_interval_s.max(1)) << 64);
    if v > U512::from(u64::MAX) {
        u64::MAX
    } else {
        v.low_u64()
    }
}

/// `f` in basis points from the mean (`None`: no shares, the floor).
pub fn f_bps(p: &AutoParams, mean: Option<U512>) -> u16 {
    match mean {
        None => p.floor_bps.min(ALL_BPS),
        Some(m) => raw_bps(p, m).clamp(p.floor_bps.min(ALL_BPS) as u64, ALL_BPS as u64) as u16,
    }
}

/// A share dated in the day, as `/split/auto` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRef {
    pub height: u32,
    pub time: u32,
}

/// Day `t`'s value with its inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoDay {
    /// The day it routes (days since the epoch).
    pub day: u64,
    /// The day whose shares it counts, `day − 1`.
    pub from_day: u64,
    pub params: AutoParams,
    /// The heights searched for them.
    pub lo: u32,
    pub hi: u32,
    /// The shares dated in the day kept in the mean.
    pub shares: u32,
    /// The shares dated in the day left out: Bitcoin targets more than 4×
    /// from the day's median.
    pub left_out: u32,
    /// The first and last shares dated in the day.
    pub first: Option<ShareRef>,
    pub last: Option<ShareRef>,
    /// The Q64 mean of the kept shares' ratios, decimal; `None` without shares.
    pub mean_q64: Option<String>,
    /// `E`, thousandths of a block per 30 days; `None` without shares.
    pub expected_milli: Option<u64>,
    pub f_bps: u16,
    pub upstream_bps: u16,
}

/// Day `day`'s value from day `day − 1`'s shares ([`day_shares`]).
pub fn auto_day(day: u64, p: &AutoParams, prev: &DayShares) -> AutoDay {
    let (kept, left_out) = kept_shares(&prev.shares);
    let mean = mean_q64(&kept);
    let f = f_bps(p, mean);
    let r = |s: &ShareFacts| ShareRef {
        height: s.height,
        time: s.time,
    };
    AutoDay {
        day,
        from_day: prev.day,
        params: *p,
        lo: prev.lo,
        hi: prev.hi,
        shares: kept.len() as u32,
        left_out,
        first: prev.shares.first().map(r),
        last: prev.shares.last().map(r),
        mean_q64: mean.map(|m| m.to_string()),
        expected_milli: mean.map(|m| expected_milli(p, m)),
        f_bps: f,
        upstream_bps: ALL_BPS - f,
    }
}

/// V2 uses the second preceding day. The finality witness must predate
/// midnight, even when an auditor sees a much later tip.
pub fn compute_v2(
    src: &mut dyn ShareSource,
    day: u64,
    p: &AutoParams,
) -> Result<Option<AutoDay>, String> {
    if day < 2 {
        return Ok(Some(auto_day(
            day,
            p,
            &DayShares {
                day: 0,
                lo: 0,
                hi: 0,
                shares: vec![],
            },
        )));
    }
    let Some(prev) = day_shares(src, day - 2)? else {
        return Ok(None);
    };
    let witness = prev.hi.checked_add(FINAL_DEPTH).ok_or("height overflow")?;
    if u64::from(mtp_at(src, witness)?) >= day.saturating_mul(DAY_S) {
        return Ok(None);
    }
    Ok(Some(auto_day(day, p, &prev)))
}

/// Day `day`'s value, read from `src`; `None` while day `day − 1` is not final.
pub fn compute(
    src: &mut dyn ShareSource,
    day: u64,
    p: &AutoParams,
) -> Result<Option<AutoDay>, String> {
    if day == 0 {
        return Err("day 0 has no day before it".into());
    }
    Ok(day_shares(src, day - 1)?.map(|prev| auto_day(day, p, &prev)))
}

// ---------------------------------------------------------------- a share chain in memory

/// A main chain as a list, index = height (fixtures and tests).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemShares {
    pub shares: Vec<ShareFacts>,
}

impl MemShares {
    /// Shares at these `(time, bits, btc_bits)`, heights from 0.
    pub fn from_list(list: &[(u32, u32, u32)]) -> Self {
        Self {
            shares: list
                .iter()
                .enumerate()
                .map(|(h, &(time, bits, btc_bits))| ShareFacts {
                    height: h as u32,
                    time,
                    bits,
                    btc_bits,
                })
                .collect(),
        }
    }

    /// The share chain's median time past at each height.
    pub fn mtps(&self) -> Vec<u32> {
        let times: Vec<u32> = self.shares.iter().map(|s| s.time).collect();
        (0..times.len())
            .map(|h| median(&times[(h + 1).saturating_sub(MTP_WINDOW as usize)..=h]))
            .collect()
    }
}

impl ShareSource for MemShares {
    fn share_tip(&mut self) -> Result<Option<u32>, String> {
        Ok(self.shares.len().checked_sub(1).map(|h| h as u32))
    }
    fn shares(&mut self, from: u32, to: u32) -> Result<Vec<ShareFacts>, String> {
        if to as usize >= self.shares.len() || from > to {
            return Err(format!("no shares {from}..={to}"));
        }
        Ok(self.shares[from as usize..=to as usize].to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::{target_from_difficulty, to_compact};

    const D: u64 = 20_400;
    const P: AutoParams = AutoParams {
        share_interval_s: 10,
        target_blocks_per_month: 10,
        floor_bps: 1_000,
    };

    fn bits(d: f64) -> u32 {
        to_compact(target_from_difficulty(d))
    }

    /// ADR-006 §5.2's figures: a 1 ZH/s network, 10-second shares, target
    /// 10 a month: the floor at 100 PH/s, about 43% at 1 EH/s, all
    /// federation from about 2.3 EH/s.
    #[test]
    fn adr_006_figures() {
        let btc = bits(1e21 * 600.0 / 4_294_967_296.0);
        let at = |ehs: f64| {
            let share = bits(ehs * 1e18 * 10.0 / 4_294_967_296.0);
            let s = ShareFacts {
                height: 0,
                time: 0,
                bits: share,
                btc_bits: btc,
            };
            f_bps(&P, mean_q64(&[s]))
        };
        assert_eq!(at(0.1), 1_000, "the floor");
        let f = at(1.0);
        assert!((4_300..=4_340).contains(&f), "{f}");
        assert!(at(2.2) < ALL_BPS && at(2.4) == ALL_BPS);
    }

    #[test]
    fn integer_rounding() {
        // A ratio of exactly 2^-8 at 10 s and target 10: E = 259200 / 256
        // = 1012.5 blocks, f clamps at 1; target 2025 gives exactly 5000 bps.
        let one = ShareFacts {
            height: 0,
            time: 0,
            bits: 0x2100_ffff,
            btc_bits: 0x2000_ffff,
        };
        assert_eq!(ratio_q64(one.btc_bits, one.bits), U512::one() << 56);
        let m = mean_q64(&[one]).unwrap();
        assert_eq!(f_bps(&P, Some(m)), ALL_BPS);
        let p = AutoParams {
            target_blocks_per_month: 2_025,
            ..P
        };
        assert_eq!(raw_bps(&p, m), 5_000);
        assert_eq!(raw_bps(&p, m - 1), 4_999, "one below the boundary floors");
        assert_eq!(expected_milli(&p, m), 1_012_500);
        // The mean floors: ratios 1 and 2 average to 1.
        let a = ShareFacts {
            bits: 0x0300_0002,
            btc_bits: 0x0300_0002,
            ..one
        };
        let b = ShareFacts {
            bits: 0x0300_0001,
            btc_bits: 0x0300_0002,
            ..one
        };
        assert_eq!(
            mean_q64(&[a, b, a]).unwrap(),
            (U512::from(4u8) << 64) / U512::from(3u8)
        );
        // No shares: the floor. A zero share target counts as 1.
        assert_eq!(f_bps(&P, None), 1_000);
        assert_eq!(ratio_q64(0x0300_0001, 0), U512::one() << 64);
        // Huge ratios do not overflow.
        assert_eq!(
            f_bps(
                &P,
                mean_q64(&[ShareFacts {
                    bits: 0x0300_0001,
                    btc_bits: 0x2100_ffff,
                    ..one
                }])
            ),
            ALL_BPS
        );
        assert!(P.problem().is_none());
        assert!(AutoParams {
            floor_bps: 10_001,
            ..P
        }
        .problem()
        .is_some());
    }

    /// A share chain over four days, a share a minute with times on the
    /// minute.
    fn chain() -> MemShares {
        let mut list = Vec::new();
        let (share, btc) = (bits(2e9), bits(1.4e14));
        let mut t = (D - 1) * DAY_S + 30_000;
        while t < (D + 2) * DAY_S + 1_800 {
            list.push((t as u32, share, btc));
            t += 60;
        }
        MemShares::from_list(&list)
    }

    /// By a linear scan, as `tools/pyledger` does.
    fn by_scan(c: &MemShares, day: u64) -> (u32, u32, usize) {
        let m = c.mtps();
        let (start, end) = (day * DAY_S, (day + 1) * DAY_S);
        let hi = m.iter().position(|x| *x as u64 >= end).unwrap() as u32;
        let lo = m
            .iter()
            .position(|x| *x as u64 + PAST_SLACK_S >= start)
            .unwrap() as u32;
        let n = (lo..=hi)
            .filter(|h| (start..end).contains(&(c.shares[*h as usize].time as u64)))
            .count();
        (lo, hi, n)
    }

    #[test]
    fn the_days_shares_and_finality() {
        let mut c = chain();
        for d in [D - 1, D, D + 1] {
            let got = day_shares(&mut c, d).unwrap().unwrap();
            let (lo, hi, n) = by_scan(&c, d);
            assert_eq!((got.lo, got.hi, got.shares.len()), (lo, hi, n), "day {d}");
        }
        // A full day of a share a minute: 1,440 shares, and none above the
        // range's top is dated in it.
        let day = day_shares(&mut c, D).unwrap().unwrap();
        assert_eq!(day.shares.len(), 1_440);
        assert!(c.shares[day.hi as usize + 1..]
            .iter()
            .all(|s| s.time as u64 >= (D + 1) * DAY_S));
        // The last day is not final: its end is not passed.
        assert_eq!(day_shares(&mut c, D + 2).unwrap(), None);
        // Final only FINAL_DEPTH shares above the range's top.
        let (_, hi, _) = by_scan(&c, D + 1);
        let mut short = MemShares {
            shares: c.shares[..(hi + FINAL_DEPTH) as usize].to_vec(),
        };
        assert_eq!(day_shares(&mut short, D + 1).unwrap(), None);
        short.shares.push(c.shares[(hi + FINAL_DEPTH) as usize]);
        assert!(day_shares(&mut short, D + 1).unwrap().is_some());
        // A day before the chain: no shares, final.
        let before = day_shares(&mut c, D - 3).unwrap().unwrap();
        assert!(before.shares.is_empty());
        let v = compute(&mut c, D - 2, &P).unwrap().unwrap();
        assert_eq!(
            (v.f_bps, v.shares, v.left_out, v.mean_q64.clone()),
            (1_000, 0, 0, None)
        );
        // Day D + 1 routes by day D's shares.
        let v = compute(&mut c, D + 1, &P).unwrap().unwrap();
        assert_eq!((v.from_day, v.shares, v.left_out), (D, 1_440, 0));
        assert!(v.f_bps > 1_000 && v.f_bps < ALL_BPS, "{}", v.f_bps);
        assert_eq!(v.upstream_bps, ALL_BPS - v.f_bps);
        assert_eq!(v.first.unwrap().time as u64, D * DAY_S);
        assert_eq!(v.last.unwrap().time as u64, (D + 1) * DAY_S - 60);
        // An empty chain: nothing is final.
        assert_eq!(day_shares(&mut MemShares::default(), D).unwrap(), None);
    }

    /// A share with a regtest's Bitcoin bits among honest ones is left out;
    /// a day of regtest shares keeps them all; exactly 4× either way is kept,
    /// just past it is not; the median is the upper middle one.
    #[test]
    fn shares_with_far_bitcoin_targets_are_left_out() {
        let at = |btc_bits: u32| ShareFacts {
            height: 0,
            time: 0,
            bits: bits(2e9),
            btc_bits,
        };
        let honest = bits(1.4e14);
        let mut day = vec![at(honest); 9];
        day.push(at(0x207f_ffff));
        let (kept, out) = kept_shares(&day);
        assert_eq!((kept.len(), out), (9, 1));
        assert_eq!(mean_q64(&kept), mean_q64(&day[..9]));
        assert!(f_bps(&P, mean_q64(&kept)) < ALL_BPS);
        assert_eq!(f_bps(&P, mean_q64(&day)), ALL_BPS, "what it was before");
        // Regtest: all the same bits, all kept.
        let regtest = vec![at(0x207f_ffff); 5];
        assert_eq!(kept_shares(&regtest).1, 0);
        // Base target 0x030000 << 8·21; 4× is 0x0c0000, a quarter 0x00c000.
        let (base, four, quarter) = (0x1803_0000, 0x180c_0000, 0x1800_c000);
        assert_eq!(from_compact(four), from_compact(base) * 4);
        assert_eq!(from_compact(quarter) * 4, from_compact(base));
        let mut edge = vec![at(base); 5];
        edge.extend([at(four), at(quarter)]);
        assert_eq!(kept_shares(&edge).1, 0, "exactly 4x either way is kept");
        edge.extend([at(0x180c_0001), at(0x1800_bfff)]);
        let (kept, out) = kept_shares(&edge);
        assert_eq!(out, 2, "just past 4x either way is left out");
        assert!(!kept
            .iter()
            .any(|s| s.btc_bits == 0x180c_0001 || s.btc_bits == 0x1800_bfff));
        // Two targets, two shares each: the median is the upper one, so the
        // lower two (16x below) are left out.
        let even = [
            at(0x1803_0000),
            at(0x1803_0000),
            at(0x1703_0000),
            at(0x1703_0000),
        ];
        let (kept, out) = kept_shares(&even);
        assert_eq!((out, kept[0].btc_bits), (2, 0x1803_0000));
        assert_eq!(kept_shares(&[]), (vec![], 0));
    }

    #[test]
    fn terms_choose_the_days_parameters() {
        use crate::fpps::{PoolTerms, Terms, METHOD as FPPS};
        use crate::keys::SigningKey;
        let k = SigningKey::from_seed("auto-terms");
        let split = |target: u32| SplitTerms {
            default: "auto".into(),
            share_interval_s: 10,
            target_blocks_per_month: target,
            floor_bps: 1_000,
        };
        let terms = |seq: u32, prev: Option<String>, eff: u64, s: Option<SplitTerms>| Terms {
            seq,
            prev,
            effective_from: eff,
            pools: vec![PoolTerms {
                name: "p".into(),
                mining_url: "p:1".into(),
                jds_url: "p:2".into(),
                authority_pubkey: "a".into(),
                user_identity: "h".into(),
                scheme: "fpps".into(),
                pool_fee_bps: 0,
                protocol: None,
            }],
            arrangements: vec![1],
            hub_fee_bps: 0,
            donation_bps: 0,
            settle_days: 1,
            fpps_method: FPPS.into(),
            payout_address: "x".into(),
            split: s,
        };
        let t1 = D * DAY_S + 5_000;
        let v1 = terms(1, None, t1, Some(split(10))).to_event(&k, t1, "regtest");
        let t2 = (D + 1) * DAY_S + 100 + 86_400;
        let v2 =
            terms(2, Some(v1.id.clone()), t2, Some(split(20))).to_event(&k, t2 - 86_400, "regtest");
        let (vs, problems) = crate::fpps::check_terms_chain(&k.pubkey(), &[v1, v2]);
        assert!(problems.is_empty(), "{problems:?}");
        let target =
            |day| params_for_day(&vs, day).map(|(seq, p)| (seq, p.target_blocks_per_month));
        assert_eq!(target(D - 1), None, "before the terms");
        assert_eq!(target(D), Some((1, 10)), "the first day takes version 1");
        assert_eq!(
            target(D + 2),
            Some((1, 10)),
            "version 2 is in force from mid-day"
        );
        assert_eq!(target(D + 3), Some((2, 20)));
        // A version without split terms gives none.
        let v = terms(1, None, t1, None).to_event(&k, t1, "regtest");
        let (vs, _) = crate::fpps::check_terms_chain(&k.pubkey(), &[v]);
        assert_eq!(params_for_day(&vs, D + 1), None);
        assert!(SplitTerms {
            default: "101".into(),
            ..split(1)
        }
        .problem()
        .is_some());
        assert!(SplitTerms {
            default: "07".into(),
            ..split(1)
        }
        .problem()
        .is_some());
        assert!(SplitTerms {
            default: "70".into(),
            ..split(1)
        }
        .problem()
        .is_none());
    }
}
