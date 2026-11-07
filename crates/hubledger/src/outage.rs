//! The upstream outage time audit rule 10 leaves out, and the hub's split
//! routing with it (TDR 06 §5.8, TDR 06b §4.9). A hub lists its outages
//! (`/upstream/outages`); during one its miners' work may go to the
//! federation whatever their split, so rule 10 does not count it. Only the
//! hub says when an outage happened, so at most `cap` of each UTC day's
//! outage time is left out: the day's outage intervals, merged, earliest
//! first. Outage time past the cap counts as ordinary work. The auditor's
//! cap is the miner's (`[rules] max_outage_secs_per_day`); the hub's routing
//! balance uses the default, so an honest hub's day still passes.
//!
//! The cap counts all the outage time the hub lists, solo window included:
//! `routed_ms` is the hub's own word, so an outage it never marked routed
//! is capped like any other.

use std::collections::BTreeMap;

/// The default cap: 6 h of each UTC day's outage time.
pub const MAX_OUTAGE_SECS_PER_DAY: u64 = 21_600;
pub const DAY_MS: u64 = 86_400_000;

/// An outage as the hub lists it: `[start_ms, end_ms)`, `end_ms` `None` while
/// open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutageSpan {
    pub start_ms: u64,
    pub end_ms: Option<u64>,
}

/// The outages as disjoint, sorted `[from, to)` intervals, held to
/// `until_ms`: an open one ends there, and so does one listed past it (the
/// hub's dates are its word); one that does not end after its start is empty.
fn merged(outages: &[OutageSpan], until_ms: u64) -> Vec<(u64, u64)> {
    let mut spans: Vec<(u64, u64)> = outages
        .iter()
        .map(|o| (o.start_ms, o.end_ms.unwrap_or(until_ms).min(until_ms)))
        .filter(|(s, e)| e > s)
        .collect();
    spans.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(spans.len());
    for (s, e) in spans {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// `[s, e)` cut at UTC midnights, in order.
fn by_day(s: u64, e: u64) -> impl Iterator<Item = (u64, u64, u64)> {
    let mut at = s;
    std::iter::from_fn(move || {
        if at >= e {
            return None;
        }
        let day = at / DAY_MS;
        let end = e.min((day + 1).saturating_mul(DAY_MS));
        let piece = (day, at, end);
        // The last day of the u64 range has no midnight after it.
        at = if end > at { end } else { e };
        Some(piece)
    })
}

/// The intervals left out, `[from, to)`, sorted and disjoint: the outages
/// merged, cut at UTC midnights, and kept earliest first up to
/// `cap_ms_per_day` of each day. An open outage runs to `until_ms`.
pub fn left_out(outages: &[OutageSpan], cap_ms_per_day: u64, until_ms: u64) -> Vec<(u64, u64)> {
    let mut used: BTreeMap<u64, u64> = BTreeMap::new();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (s, e) in merged(outages, until_ms) {
        for (day, a, b) in by_day(s, e) {
            let u = used.entry(day).or_default();
            let take = (b - a).min(cap_ms_per_day.saturating_sub(*u));
            if take == 0 {
                continue;
            }
            *u += take;
            match out.last_mut() {
                Some(last) if last.1 == a => last.1 = a + take,
                _ => out.push((a, a + take)),
            }
        }
    }
    out
}

/// Each UTC day's outage time, ms, the outages merged (days since the epoch).
pub fn per_day(outages: &[OutageSpan], until_ms: u64) -> BTreeMap<u64, u64> {
    let mut out: BTreeMap<u64, u64> = BTreeMap::new();
    for (s, e) in merged(outages, until_ms) {
        for (day, a, b) in by_day(s, e) {
            *out.entry(day).or_default() += b - a;
        }
    }
    out
}

/// Whether `t_ms` is inside one of `intervals` ([`left_out`]'s).
pub fn is_left_out(intervals: &[(u64, u64)], t_ms: u64) -> bool {
    let i = intervals.partition_point(|&(s, _)| s <= t_ms);
    i > 0 && t_ms < intervals[i - 1].1
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: u64 = 3_600_000;

    fn o(s: u64, e: Option<u64>) -> OutageSpan {
        OutageSpan {
            start_ms: s,
            end_ms: e,
        }
    }

    #[test]
    fn a_short_outage_is_left_out_whole() {
        let d = 20_000 * DAY_MS;
        assert_eq!(
            left_out(&[o(d + H, Some(d + 2 * H))], 6 * H, d + DAY_MS),
            vec![(d + H, d + 2 * H)]
        );
    }

    #[test]
    fn the_cap_keeps_the_earliest_six_hours_of_a_day() {
        let d = 20_000 * DAY_MS;
        let l = left_out(
            &[o(d + H, Some(d + 5 * H)), o(d + 6 * H, Some(d + 10 * H))],
            6 * H,
            d + DAY_MS,
        );
        assert_eq!(l, vec![(d + H, d + 5 * H), (d + 6 * H, d + 8 * H)]);
    }

    #[test]
    fn many_short_outages_share_one_cap() {
        let d = 20_000 * DAY_MS;
        let os: Vec<_> = (0..100)
            .map(|i| o(d + i * 12 * 60_000, Some(d + i * 12 * 60_000 + 600_000)))
            .collect();
        let total: u64 = left_out(&os, 6 * H, d + DAY_MS)
            .iter()
            .map(|(a, b)| b - a)
            .sum();
        assert_eq!(total, 6 * H);
    }

    #[test]
    fn an_outage_across_midnight_counts_on_each_day() {
        let d = 20_000 * DAY_MS;
        let os = [o(d + 20 * H, Some(d + DAY_MS + 8 * H))];
        assert_eq!(
            left_out(&os, 6 * H, d + 2 * DAY_MS),
            vec![(d + 20 * H, d + DAY_MS + 6 * H)]
        );
        assert_eq!(
            per_day(&os, u64::MAX),
            BTreeMap::from([(20_000, 4 * H), (20_001, 8 * H)])
        );
    }

    #[test]
    fn an_open_outage_runs_to_now_and_overlaps_merge() {
        let d = 20_000 * DAY_MS;
        let l = left_out(
            &[
                o(d + H, None),
                o(d + 2 * H, Some(d + 3 * H)),
                o(d + 9 * H, Some(d + 8 * H)),
            ],
            6 * H,
            d + 4 * H,
        );
        assert_eq!(l, vec![(d + H, d + 4 * H)]);
        assert!(is_left_out(&l, d + H) && is_left_out(&l, d + 4 * H - 1));
        assert!(!is_left_out(&l, d + 4 * H) && !is_left_out(&l, d + H - 1));
    }

    /// A hub's list is the hub's word: an outage dated to the end of time is
    /// held to `until_ms`, the clock, so the work is a few pieces a day for
    /// the days that have passed, not one per day to 2^64 ms.
    #[test]
    fn a_hostile_span_is_held_to_the_clock() {
        let os = [o(0, Some(u64::MAX)), o(u64::MAX - 5, None)];
        let l = left_out(&os, 6 * H, 3 * DAY_MS);
        assert_eq!(
            l,
            vec![
                (0, 6 * H),
                (DAY_MS, DAY_MS + 6 * H),
                (2 * DAY_MS, 2 * DAY_MS + 6 * H)
            ]
        );
        assert_eq!(per_day(&os, 3 * DAY_MS).len(), 3);
    }

    #[test]
    fn the_end_of_the_u64_range_does_not_loop() {
        let l = left_out(&[o(u64::MAX - 10, None)], 6 * H, u64::MAX);
        assert_eq!(l, vec![(u64::MAX - 10, u64::MAX)]);
    }
}
