//! The payout rule over interned scripts (TDR 05 §3; ADR-0007 §1 and §5).
//!
//! The same result as [`crate::payee::fold_exactly`], the rule written out plainly, to the
//! byte: the tests here hold the two together. This one is built for a full window of full
//! lists. It rests on three facts:
//!
//! - A fold moves weight and never changes its total, so a payee's floor amount never
//!   changes, and one pass over the window finds every payee under the dust limit.
//! - Only the last payee in address order gets more than its floor, so the order of the
//!   addresses matters for one script at a time.
//! - After the first pass no more than `max_outputs` foldable payees are left.

use crate::intern::{AddressOrder, Interner, LastAddress, ScriptId};
use crate::payee::{self, part_of, Limits, Payee, Weights};
use crate::payout::{self, share_weight, uncle_weight, Cut, PayoutError, PayoutResult};
use primitive_types::U256;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

/// A share's weight, the fallback it names, and its list.
#[derive(Debug, Clone, Copy)]
pub struct Credit<'a> {
    pub weight: u128,
    pub fallback: ScriptId,
    pub payees: &'a [(ScriptId, u32)],
}

/// Step 1 for one share and the uncles it includes, each its difficulty, fallback and list.
pub fn credit<'a>(
    credits: &mut Vec<Credit<'a>>,
    share: (u128, ScriptId, &'a [(ScriptId, u32)]),
    uncles: impl Iterator<Item = (u128, ScriptId, &'a [(ScriptId, u32)])> + Clone,
) {
    credits.push(Credit {
        weight: share_weight(share.0, uncles.clone().map(|u| u.0)),
        fallback: share.1,
        payees: share.2,
    });
    credits.extend(uncles.map(|(d, fallback, payees)| Credit {
        weight: uncle_weight(d),
        fallback,
        payees,
    }));
}

/// What the fold and the output cap did to a window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FoldStats {
    /// Scripts the window gave any weight, and the weight.
    pub scripts: u64,
    pub weight: u128,
    /// Payees folded into the fallbacks they came through.
    pub folded_scripts: u64,
    pub folded_weight: u128,
    /// Fallbacks dropped past `max_outputs`, whose weight the others share.
    pub dropped_scripts: u64,
    pub dropped_weight: u128,
}

/// Threads for a large window: the four vCPUs a hub is sized for (ADR-0007 §5).
const THREADS: usize = 4;
/// Fewer items than this are worked through on the caller's own.
const SMALL: usize = if cfg!(test) { 16 } else { 1 << 16 };

/// How many items each of a few threads takes of `n`.
fn part_len(n: usize) -> usize {
    let threads = match n < SMALL {
        true => 1,
        false => std::thread::available_parallelism().map_or(1, |t| t.get().min(THREADS)),
    };
    n.div_ceil(threads).max(1)
}

/// Run `work` for each of `parts` on a thread of its own, the answers in their order.
fn on_threads<P: Send, T: Send>(
    parts: impl ExactSizeIterator<Item = P>,
    work: impl Fn(P) -> T + Sync,
) -> Vec<T> {
    if parts.len() <= 1 {
        return parts.map(work).collect();
    }
    std::thread::scope(|s| {
        let work = &work;
        let running: Vec<_> = parts.map(|p| s.spawn(move || work(p))).collect();
        running
            .into_iter()
            .map(|t| t.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    })
}

/// Run `work` over `items` in parts, on a few threads if there are many.
pub(crate) fn in_parts<I: Sync, T: Send>(items: &[I], work: impl Fn(&[I]) -> T + Sync) -> Vec<T> {
    on_threads(items.chunks(part_len(items.len())), work)
}

const SEEN: u8 = 1;
/// Some share's fallback: never folds.
const FALLBACK: u8 = 2;
const FOLDED: u8 = 4;
const DROPPED: u8 = 8;
const TOUCHED: u8 = 16;

/// A window's weights by script, before any fold.
pub struct Weighed<'a> {
    scripts: &'a Interner,
    credits: &'a [Credit<'a>],
    total: Vec<u128>,
    flags: Vec<u8>,
}

impl<'a> Weighed<'a> {
    pub fn new(scripts: &'a Interner, credits: &'a [Credit<'a>]) -> Self {
        let mut total = vec![0u128; scripts.len()];
        let mut flags = vec![0u8; scripts.len()];
        // Each thread reads every list and sums the scripts of its own range.
        let len = part_len(scripts.len());
        let ranges = total.chunks_mut(len).zip(flags.chunks_mut(len)).enumerate();
        on_threads(ranges, |(n, (total, flags))| {
            let start = n * len;
            // Out of the range, below it too, is past the end.
            let place = |id: ScriptId| id.index().wrapping_sub(start);
            for c in credits {
                for &(id, part) in c.payees {
                    if let Some(t) = total.get_mut(place(id)) {
                        *t = t.saturating_add(part_of(c.weight, part));
                        flags[place(id)] |= SEEN;
                    }
                }
                if let Some(t) = total.get_mut(place(c.fallback)) {
                    let given = c.payees.iter().map(|(_, part)| part_of(c.weight, *part));
                    let rest = given.fold(c.weight, u128::saturating_sub);
                    *t = t.saturating_add(rest);
                    flags[place(c.fallback)] |= SEEN | FALLBACK;
                }
            }
        });
        Self {
            scripts,
            credits,
            total,
            flags,
        }
    }

    pub fn scripts(&self) -> &'a Interner {
        self.scripts
    }

    /// Whether a share of the window names the script, whatever weight that gave it.
    pub fn names(&self, id: ScriptId) -> bool {
        self.flags[id.index()] & SEEN != 0
    }

    /// Pay `total_sats` over the window.
    pub fn pay(
        self,
        total_sats: u64,
        donation: Option<&Cut>,
        fee: Option<&Cut>,
        chain: &str,
        limits: &Limits,
    ) -> Result<Paid<'a>, PayoutError> {
        self.pay_by(total_sats, donation, fee, chain, limits, false)
    }

    /// [`Self::pay`], by the rule written out if `exactly`.
    fn pay_by(
        self,
        total_sats: u64,
        donation: Option<&Cut>,
        fee: Option<&Cut>,
        chain: &str,
        limits: &Limits,
        exactly: bool,
    ) -> Result<Paid<'a>, PayoutError> {
        let remaining_sats = payout::after_cuts(total_sats, donation, fee)?;
        let order = self.scripts.order(chain);
        let mut all = Scan::default();
        let len = part_len(self.total.len());
        let ranges = self
            .total
            .chunks(len)
            .zip(self.flags.chunks(len))
            .enumerate();
        let scans = on_threads(ranges, |(n, (total, flags))| {
            let mut scan = Scan::default();
            for (i, (w, flags)) in total.iter().zip(flags).enumerate() {
                if *w > 0 {
                    scan.add(&order, ScriptId((n * len + i) as u32), *w, *flags);
                }
            }
            scan
        });
        for scan in scans {
            all.merge(&order, scan);
        }
        if let Some(s) = all.unnamed {
            return Err(PayoutError::NoAddress(hex::encode(s)));
        }
        let mut paid = Paid {
            scripts: self.scripts,
            credits: self.credits,
            total: self.total,
            flags: self.flags,
            result: PayoutResult::default(),
            stats: FoldStats {
                scripts: all.scripts,
                weight: all.weight,
                ..FoldStats::default()
            },
        };
        // Saturated sums do not add up, and the shortcuts here need them to.
        if exactly || paid.stats.weight == u128::MAX {
            paid.pay_exactly(total_sats, donation, fee, chain, limits)?;
            return Ok(paid);
        }
        if paid.stats.weight > 0 {
            Fold {
                chain,
                limits,
                remaining_sats,
                rate: Rate::new(remaining_sats, paid.stats.weight),
                floors: 0,
                active: paid.stats.scripts as usize,
                last: Last {
                    fallback: all.fallback.id(),
                    payee: all.payee.id(),
                    payees: None,
                },
                p: &mut paid,
            }
            .run()?;
        }
        let left: BTreeMap<Vec<u8>, u128> = paid
            .total
            .iter()
            .enumerate()
            .filter(|(_, w)| **w > 0)
            .map(|(i, w)| (paid.scripts.script(ScriptId(i as u32)).to_vec(), *w))
            .collect();
        paid.result = payout::pay(&left, total_sats, donation, fee, chain)?;
        Ok(paid)
    }
}

/// What one look at every script with weight finds.
#[derive(Default)]
struct Scan<'a> {
    scripts: u64,
    weight: u128,
    /// The first script in byte order that has no address.
    unnamed: Option<&'a [u8]>,
    fallback: LastAddress,
    payee: LastAddress,
}

impl<'a> Scan<'a> {
    fn add(&mut self, order: &AddressOrder<'a>, id: ScriptId, w: u128, flags: u8) {
        self.scripts += 1;
        self.weight = self.weight.saturating_add(w);
        if !order.scripts().has_address(id) {
            let s = order.scripts().script(id);
            self.unnamed = Some(self.unnamed.map_or(s, |u| u.min(s)));
        }
        match flags & FALLBACK {
            0 => self.payee.offer(order, id),
            _ => self.fallback.offer(order, id),
        }
    }

    fn merge(&mut self, order: &AddressOrder<'a>, other: Self) {
        self.scripts += other.scripts;
        self.weight = self.weight.saturating_add(other.weight);
        self.unnamed = self.unnamed.into_iter().chain(other.unnamed).min();
        if let Some(id) = other.fallback.id() {
            self.fallback.offer(order, id);
        }
        if let Some(id) = other.payee.id() {
            self.payee.offer(order, id);
        }
    }
}

/// A window paid.
pub struct Paid<'a> {
    scripts: &'a Interner,
    credits: &'a [Credit<'a>],
    /// By script, after the fold and the cap.
    total: Vec<u128>,
    flags: Vec<u8>,
    pub result: PayoutResult,
    pub stats: FoldStats,
}

impl Paid<'_> {
    pub fn weight(&self, id: ScriptId) -> u128 {
        self.total[id.index()]
    }

    /// Whether the cap dropped this fallback.
    pub fn dropped(&self, id: ScriptId) -> bool {
        self.flags[id.index()] & DROPPED != 0
    }

    /// The sats the coinbase pays through `hub`: its own output, and of each other output
    /// the part whose weight came through the hub's shares.
    ///
    /// Nothing for a hub whose fallback the cap dropped (B1). Its miners' weight went to
    /// the outputs that are left, so it has nothing to pay them from. One of those outputs
    /// can still be a script its lists name, another hub's fallback; the coinbase has paid
    /// that one, and to count it here would have the hub credit its other miners with a
    /// part of it.
    pub fn through(&self, hub: ScriptId) -> u64 {
        if self.dropped(hub) {
            return 0;
        }
        let mut sats = 0u64;
        // By script: the output, and the weight of it that came through the hub.
        let mut others: HashMap<ScriptId, (u64, u128)> = HashMap::new();
        for o in &self.result.outputs[self.result.cut_outputs..] {
            match self.scripts.get(&o.script) {
                Some(id) if id == hub => sats = sats.saturating_add(o.value),
                Some(id) => {
                    others.insert(id, (o.value, 0));
                }
                None => {}
            }
        }
        for c in self.credits.iter().filter(|c| c.fallback == hub) {
            for (id, part) in c.payees {
                // Folded, dropped or without weight: no output.
                if self.total[id.index()] == 0 {
                    continue;
                }
                if let Some((_, via)) = others.get_mut(id) {
                    *via = via.saturating_add(part_of(c.weight, *part));
                }
            }
        }
        for (id, (value, via)) in others {
            let x = U256::from(value) * U256::from(via) / U256::from(self.weight(id));
            sats = sats.saturating_add(x.low_u64());
        }
        sats
    }

    /// The rule written out, for weights that saturated.
    fn pay_exactly(
        &mut self,
        total_sats: u64,
        donation: Option<&Cut>,
        fee: Option<&Cut>,
        chain: &str,
        limits: &Limits,
    ) -> Result<(), PayoutError> {
        let mut w = Weights::default();
        for c in self.credits {
            let list: Vec<Payee> = c
                .payees
                .iter()
                .map(|(id, part)| Payee {
                    script: self.scripts.script(*id).to_vec(),
                    part: *part,
                })
                .collect();
            w.split(c.weight, self.scripts.script(c.fallback), &list);
        }
        let (result, after) = payee::fold_exactly(w, total_sats, donation, fee, chain, limits)?;
        for i in 0..self.total.len() {
            let script = self.scripts.script(ScriptId(i as u32));
            let left = after.total.get(script).copied().unwrap_or(0);
            let before = std::mem::replace(&mut self.total[i], left);
            if let Some(w) = after.dropped.get(script) {
                self.flags[i] |= DROPPED;
                self.stats.dropped_scripts += 1;
                self.stats.dropped_weight = self.stats.dropped_weight.saturating_add(*w);
            } else if before > 0 && left == 0 {
                self.flags[i] |= FOLDED;
                self.stats.folded_scripts += 1;
                self.stats.folded_weight = self.stats.folded_weight.saturating_add(before);
            }
        }
        self.result = result;
        Ok(())
    }
}

/// `remaining_sats / W`, to take a floor amount with.
#[derive(Clone, Copy)]
struct Rate {
    sats: u128,
    weight: u128,
    /// Sats a unit of weight, in units of 2^-64 and rounded down.
    short: u128,
}

impl Rate {
    fn new(sats: u64, weight: u128) -> Self {
        Self {
            sats: sats.into(),
            weight,
            short: ((U256::from(sats) << 64) / U256::from(weight)).low_u128(),
        }
    }

    /// `floor(sats · w / W)`, for a `w` no more than `W`.
    fn floor(&self, w: u128) -> u64 {
        // Below 2^64 a weight times the rounded rate is less than one sat short, and no
        // division is needed: this runs for each of millions of scripts.
        if self.weight >> 64 == 0 {
            let q = (w * self.short) >> 64;
            return (q + u128::from((q + 1) * self.weight <= self.sats * w)) as u64;
        }
        (U256::from(self.sats) * U256::from(w) / U256::from(self.weight)).low_u64()
    }
}

/// Which script with weight has the last address: a fallback, which keeps its weight until
/// the cap, or a payee.
struct Last {
    fallback: Option<ScriptId>,
    payee: Option<ScriptId>,
    /// The payees still foldable after the first pass, first address first. Those that fold
    /// are popped once they are the last.
    payees: Option<Vec<ScriptId>>,
}

/// The first pass over some of the scripts.
#[derive(Default)]
struct FirstPass {
    /// Every floor amount, and those of the payees folded.
    floors: u64,
    folded_floors: u64,
    folded: u64,
    folded_weight: u128,
    /// The payees that are not dust.
    queue: Vec<(u64, ScriptId)>,
}

struct Fold<'p, 'a> {
    p: &'p mut Paid<'a>,
    chain: &'p str,
    limits: &'p Limits,
    remaining_sats: u64,
    rate: Rate,
    /// The floor amounts of every script with weight, summed.
    floors: u64,
    /// How many scripts have weight.
    active: usize,
    last: Last,
}

impl Fold<'_, '_> {
    fn floor(&self, w: u128) -> u64 {
        self.rate.floor(w)
    }

    fn is(&self, id: ScriptId, flag: u8) -> bool {
        self.p.flags[id.index()] & flag != 0
    }

    fn weight(&self, id: ScriptId) -> u128 {
        self.p.total[id.index()]
    }

    /// Ascending by amount, then script: the order payees fold in.
    fn first(&self, a: &(u64, ScriptId), b: &(u64, ScriptId)) -> Ordering {
        let script = |id| self.p.scripts.script(id);
        a.0.cmp(&b.0).then_with(|| script(a.1).cmp(script(b.1)))
    }

    fn ids(&self) -> impl Iterator<Item = ScriptId> {
        (0..self.p.total.len() as u32).map(ScriptId)
    }

    fn find_last(&mut self) -> ScriptId {
        let scripts = self.p.scripts;
        let order = scripts.order(self.chain);
        if self.last.payee.is_some_and(|id| self.weight(id) == 0) {
            let mut left = self.last.payees.take().unwrap_or_else(|| {
                let payee = |id: &ScriptId| self.weight(*id) > 0 && !self.is(*id, FALLBACK);
                let mut ids: Vec<ScriptId> = self.ids().filter(payee).collect();
                ids.sort_unstable_by(|a, b| order.cmp(*a, *b));
                ids
            });
            while left.last().is_some_and(|id| self.weight(*id) == 0) {
                left.pop();
            }
            self.last.payee = left.last().copied();
            self.last.payees = Some(left);
        }
        let last = [self.last.fallback, self.last.payee];
        order
            .last(last.into_iter().flatten())
            .expect("a fold leaves its weight to a fallback")
    }

    /// Give a fallback a folded payee's weight. `touched` lists those given any, whose
    /// floors are out of `floors` until [`Self::settle`].
    fn give(&mut self, id: ScriptId, x: u128, touched: &mut Vec<ScriptId>) {
        if x == 0 {
            return;
        }
        let i = id.index();
        if self.p.flags[i] & TOUCHED == 0 {
            self.p.flags[i] |= TOUCHED;
            touched.push(id);
            match self.p.total[i] {
                0 => self.active += 1,
                w => self.floors -= self.floor(w),
            }
        }
        self.p.total[i] += x;
    }

    fn settle(&mut self, touched: Vec<ScriptId>) {
        for id in &touched {
            self.p.flags[id.index()] &= !TOUCHED;
            self.floors += self.floor(self.weight(*id));
        }
        let scripts = self.p.scripts;
        let fallbacks = touched.into_iter().chain(self.last.fallback);
        self.last.fallback = scripts.order(self.chain).last(fallbacks);
    }

    /// Take a payee out. Its weight still has to be given on.
    fn fold(&mut self, id: ScriptId, floor: u64) {
        let i = id.index();
        self.p.flags[i] |= FOLDED;
        self.p.stats.folded_scripts += 1;
        self.p.stats.folded_weight += self.p.total[i];
        self.p.total[i] = 0;
        self.floors -= floor;
        self.active -= 1;
    }

    /// A fold can give a fallback with no address its first weight. The first such script
    /// in byte order is named, as in a window that starts with one.
    fn check_named(&self, touched: &[ScriptId]) -> Result<(), PayoutError> {
        touched
            .iter()
            .filter(|id| !self.p.scripts.has_address(**id))
            .map(|id| self.p.scripts.script(*id))
            .min()
            .map_or(Ok(()), |s| Err(PayoutError::NoAddress(hex::encode(s))))
    }

    fn run(mut self) -> Result<(), PayoutError> {
        let dust = self.limits.dust_sats;
        let max = self.limits.max_outputs;

        // Every payee but the last keeps its floor amount for good, so those under the
        // dust limit all fold in the first pass. Nothing folds in a window without payees.
        let first_last = self.find_last();
        let mut queue: Vec<(u64, ScriptId)> = Vec::new();
        let mut spare = self.remaining_sats;
        let rate = self.rate;
        let len = part_len(self.p.total.len());
        let total = self.p.total.chunks_mut(len);
        let ranges = total.zip(self.p.flags.chunks_mut(len)).enumerate();
        let firsts = on_threads(ranges, |(n, (total, flags))| {
            let mut first = FirstPass::default();
            for (i, (w, flags)) in total.iter_mut().zip(flags).enumerate() {
                if *w == 0 {
                    continue;
                }
                let id = ScriptId((n * len + i) as u32);
                let f = rate.floor(*w);
                first.floors += f;
                if *flags & FALLBACK != 0 || id == first_last {
                    continue;
                }
                if f >= dust {
                    first.queue.push((f, id));
                    continue;
                }
                *flags |= FOLDED;
                first.folded += 1;
                first.folded_floors += f;
                first.folded_weight += std::mem::take(w);
            }
            first
        });
        for first in firsts {
            spare -= first.floors;
            self.floors += first.floors - first.folded_floors;
            self.active -= first.folded as usize;
            self.p.stats.folded_scripts += first.folded;
            self.p.stats.folded_weight += first.folded_weight;
            queue.extend(first.queue);
        }
        let any_dust = self.p.stats.folded_scripts > 0;

        // The payees left, last first, so the next to fold is popped. Those that were the last
        // payee, whose amount was more than their floor, are in `passed`.
        queue.sort_unstable_by(|a, b| self.first(b, a));
        let mut passed: Vec<(u64, ScriptId)> = Vec::new();
        let mut last = first_last;
        let mut first_pass = true;
        // What each payee still foldable after the first pass got from each share, and the
        // share's fallback.
        let mut via: Option<HashMap<ScriptId, Vec<(ScriptId, u128)>>> = None;
        loop {
            if let Some(i) = queue.iter().position(|q| q.1 == last) {
                passed.push(queue.remove(i));
            }
            let mut last_payee = match self.is(last, FALLBACK) {
                true => None,
                false => {
                    let f = self.floor(self.weight(last));
                    Some((f.saturating_add(spare), f))
                }
            };
            let mut folded: Vec<(u64, ScriptId)> = Vec::new();
            loop {
                let waiting = passed
                    .iter()
                    .enumerate()
                    .filter(|(_, p)| p.1 != last)
                    .min_by(|a, b| self.first(a.1, b.1))
                    .map(|(i, p)| (i, *p));
                let next = match (queue.last(), waiting) {
                    (Some(q), Some((_, p))) if self.first(q, &p).is_lt() => Some((*q, None)),
                    (_, Some((i, p))) => Some((p, Some(i))),
                    (Some(q), None) => Some((*q, None)),
                    (None, None) => None,
                };
                let boosted = last_payee.map(|(amount, _)| (amount, last));
                let (amount, from) = match (next, boosted) {
                    (Some((n, _)), Some(b)) if self.first(&b, &n).is_lt() => (b.0, None),
                    (Some((n, i)), _) => (n.0, Some((n, i))),
                    (None, Some(b)) => (b.0, None),
                    (None, None) => break,
                };
                if amount >= dust && self.active <= max {
                    break;
                }
                match from {
                    None => {
                        let (_, floor) = last_payee.take().expect("the last payee was next");
                        passed.retain(|p| p.1 != last);
                        folded.push((amount, last));
                        self.fold(last, floor);
                    }
                    Some(((floor, id), waited)) => {
                        match waited {
                            Some(i) => drop(passed.swap_remove(i)),
                            None => drop(queue.pop()),
                        }
                        folded.push((floor, id));
                        self.fold(id, floor);
                    }
                }
            }
            if folded.is_empty() && !(first_pass && any_dust) {
                break;
            }
            // The last payee stays a payee when it was not folded.
            if let Some((_, floor)) = last_payee {
                if !passed.iter().any(|p| p.1 == last) {
                    passed.push((floor, last));
                }
            }

            let mut touched = Vec::new();
            if first_pass {
                let from_folded = |c: &Credit| -> u128 {
                    let folded = c.payees.iter().filter(|(id, _)| self.is(*id, FOLDED));
                    folded.map(|(_, part)| part_of(c.weight, *part)).sum()
                };
                let given = in_parts(self.p.credits, |credits| -> Vec<u128> {
                    credits.iter().map(from_folded).collect()
                });
                for (c, x) in self.p.credits.iter().zip(given.concat()) {
                    self.give(c.fallback, x, &mut touched);
                }
            } else {
                let via = match &mut via {
                    Some(via) => via,
                    None => via.insert(self.payees_via(&queue, &passed, &folded)),
                };
                for (_, id) in &folded {
                    for (fallback, x) in via.remove(id).unwrap_or_default() {
                        self.give(fallback, x, &mut touched);
                    }
                }
            }
            self.check_named(&touched)?;
            self.settle(touched);
            first_pass = false;
            last = self.find_last();
            spare = self.remaining_sats.saturating_sub(self.floors);
        }
        self.cap(last, spare);
        Ok(())
    }

    /// The weight each of these payees got from each share, and the share's fallback.
    fn payees_via(
        &self,
        queue: &[(u64, ScriptId)],
        passed: &[(u64, ScriptId)],
        folded: &[(u64, ScriptId)],
    ) -> HashMap<ScriptId, Vec<(ScriptId, u128)>> {
        const NONE: u32 = u32::MAX;
        let ids: Vec<ScriptId> = [queue, passed, folded]
            .concat()
            .iter()
            .map(|p| p.1)
            .collect();
        let mut place = vec![NONE; self.p.total.len()];
        for (n, id) in ids.iter().enumerate() {
            place[id.index()] = n as u32;
        }
        let mut via = vec![Vec::new(); ids.len()];
        for c in self.p.credits {
            for (id, part) in c.payees {
                let n = place[id.index()];
                if n != NONE {
                    via[n as usize].push((c.fallback, part_of(c.weight, *part)));
                }
            }
        }
        ids.into_iter().zip(via).collect()
    }

    /// The output cap (B1). With no payee left to fold, the smallest outputs past
    /// `max_outputs` are dropped, and the rest share their weight.
    fn cap(&mut self, last: ScriptId, spare: u64) {
        let excess = self.active.saturating_sub(self.limits.max_outputs);
        if excess == 0 {
            return;
        }
        let mut outputs: Vec<(u64, ScriptId)> = self
            .ids()
            .filter(|id| self.weight(*id) > 0)
            .map(|id| (self.floor(self.weight(id)), id))
            .collect();
        for o in outputs.iter_mut().filter(|o| o.1 == last) {
            o.0 = o.0.saturating_add(spare);
        }
        if excess < outputs.len() {
            outputs.select_nth_unstable_by(excess, |a, b| self.first(a, b));
        }
        for (_, id) in outputs.into_iter().take(excess) {
            let i = id.index();
            self.p.flags[i] |= DROPPED;
            self.p.stats.dropped_scripts += 1;
            self.p.stats.dropped_weight += self.p.total[i];
            self.p.total[i] = 0;
        }
        self.active -= excess;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payout::XorShift;

    struct Share {
        weight: u128,
        fallback: ScriptId,
        payees: Vec<(ScriptId, u32)>,
    }

    /// Both ways to pay a window agree on every output, on what folded and dropped, and on
    /// what went through each fallback.
    fn compare(
        scripts: &Interner,
        shares: &[Share],
        total_sats: u64,
        chain: &str,
        limits: &Limits,
        what: &str,
    ) -> Option<FoldStats> {
        let credits: Vec<Credit> = shares
            .iter()
            .map(|s| Credit {
                weight: s.weight,
                fallback: s.fallback,
                payees: &s.payees,
            })
            .collect();
        let pay = |exactly| {
            Weighed::new(scripts, &credits).pay_by(total_sats, None, None, chain, limits, exactly)
        };
        let (fast, plain) = match (pay(false), pay(true)) {
            (Ok(a), Ok(b)) => (a, b),
            (a, b) => {
                assert_eq!(
                    a.map(|p| p.result).err(),
                    b.map(|p| p.result).err(),
                    "{what}"
                );
                return None;
            }
        };
        assert_eq!(fast.result, plain.result, "{what}");
        assert_eq!(fast.total, plain.total, "{what}");
        assert_eq!(fast.stats, plain.stats, "{what}");
        assert_eq!(fast.flags, plain.flags, "{what}");
        assert!(fast.result.outputs.len() <= limits.max_outputs, "{what}");
        for s in 0..scripts.len() as u32 {
            let id = ScriptId(s);
            assert_eq!(fast.through(id), plain.through(id), "{what}");
            assert!(!fast.dropped(id) || fast.through(id) == 0, "{what}");
        }
        Some(fast.stats)
    }

    fn random_window(rng: &mut XorShift, scripts: &mut Interner) -> Vec<Share> {
        let n_hubs = 1 + rng.below(12);
        let n_miners = 1 + rng.below(60);
        let script = |rng: &mut XorShift, n: u64| {
            // Now and then a script with no address, or alike in its first bytes.
            let h = hubledger::sha256(&n.to_le_bytes());
            match rng.below(400) {
                0 => vec![0x6a, 1, n as u8],
                1..=40 => [&[0x00, 0x14][..], &[0; 19], &[n as u8]].concat(),
                41..=80 => [&[0x52, 2][..], &h[..2]].concat(),
                81..=120 => [&[0x76, 0xa9, 0x14][..], &h[..20], &[0x88, 0xac]].concat(),
                121..=160 => [&[0xa9, 0x14][..], &h[..20], &[0x87]].concat(),
                161..=250 => [&[0x51, 0x20][..], &h].concat(),
                _ => [&[0x00, 0x14][..], &h[..20]].concat(),
            }
        };
        let mut name = |rng: &mut XorShift, from: u64, n: u64| -> Vec<ScriptId> {
            (from..from + n)
                .map(|i| scripts.intern(&script(rng, i)))
                .collect()
        };
        let hubs = name(rng, 0, n_hubs);
        let mut miners = name(rng, 1_000, n_miners);
        // Some lists name another hub.
        miners.extend(hubs.iter().take(rng.below(4) as usize));
        let even = rng.below(2) == 0;
        (0..1 + rng.below(80))
            .map(|_| {
                let mut listed: Vec<ScriptId> = (0..rng.below(8))
                    .map(|_| miners[rng.below(miners.len() as u64) as usize])
                    .collect();
                listed.sort();
                listed.dedup();
                let n = listed.len() as u64;
                let whole = rng.below(2) == 0;
                let payees = listed
                    .into_iter()
                    .map(|id| match whole {
                        // Nothing left for the fallback until a payee folds into it.
                        true => (id, ((1u64 << 32) / n).min(u32::MAX.into()) as u32),
                        false => (id, 1 + rng.below((1 << 32) / (n + 1)) as u32),
                    })
                    .collect();
                Share {
                    weight: match rng.below(6) {
                        _ if even => 1 << 20,
                        0 => u128::from(rng.below(10)),
                        1 => u128::from(rng.next_u64()) << 20,
                        _ => 1_000_000 + u128::from(rng.below(1 << 20)),
                    },
                    fallback: hubs[rng.below(hubs.len() as u64) as usize],
                    payees,
                }
            })
            .collect()
    }

    #[test]
    fn a_window_pays_as_the_rule_written_out_does() {
        let mut rng = XorShift(0x4842_5738);
        let (mut folded, mut dropped, mut refused) = (0, 0, 0);
        for i in 0..8_000 {
            let mut scripts = Interner::default();
            let shares = random_window(&mut rng, &mut scripts);
            let limits = Limits {
                max_outputs: 1 + rng.below(30) as usize,
                dust_sats: match rng.below(3) {
                    0 => 0,
                    1 => 546,
                    _ => rng.below(200_000),
                },
                ..Limits::TEST
            };
            let total_sats = match rng.below(4) {
                0 => rng.below(1_000),
                _ => 1_000_000 + rng.below(5_000_000),
            };
            let chain = ["mainnet", "testnet4", "regtest"][rng.below(3) as usize];
            let what = format!("window {i} on {chain}");
            match compare(&scripts, &shares, total_sats, chain, &limits, &what) {
                Some(s) => {
                    folded += usize::from(s.folded_scripts > 0);
                    dropped += usize::from(s.dropped_scripts > 0);
                }
                None => refused += 1,
            }
        }
        assert!(folded > 2_000, "{folded}");
        assert!(dropped > 800, "{dropped}");
        assert!(refused > 80, "{refused}");
    }

    /// Weights past what 128 bits hold, which only a share target no chain has could give.
    #[test]
    fn a_window_that_saturates_pays_as_the_rule_written_out_does() {
        let mut rng = XorShift(9);
        for i in 0..300 {
            let mut scripts = Interner::default();
            let mut shares = random_window(&mut rng, &mut scripts);
            for s in shares.iter_mut().take(3) {
                s.weight = u128::MAX - u128::from(rng.below(5));
            }
            let limits = Limits {
                max_outputs: 1 + rng.below(30) as usize,
                ..Limits::TEST
            };
            let what = format!("window {i}");
            compare(&scripts, &shares, 5_000_000, "regtest", &limits, &what);
        }
    }
}
