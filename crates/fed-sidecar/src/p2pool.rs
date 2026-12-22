//! ADR-005 step 3: which of a hub's sharechain shares a P2Poolv2 block paid, and
//! how much each got.
//!
//! A P2Poolv2 coinbase pays the window of the share that found the block, by the
//! ADR-004 weights ([`crate::payout`]). The hub is one payee, so its output is the
//! sum over every hub share in that window. This module rebuilds the window from
//! the node's share headers, checks it against the coinbase payee by payee, and
//! splits the hub's output across its shares by the same weights.
//!
//! **The window** (v0.16.2 `PplnsWindow::get_distribution_from_start_hash`): walk
//! parent links from the anchor, the paying share's parent, skip the shares not
//! yet mature for the paying share, and pay the next `window_shares`. With the
//! paying share at height `p`, the skip is
//! `min(maturity_skip - 1, p - maturity_skip)` (saturating), so a young chain
//! skips nothing. A walk that reaches height 0 ends there.
//!
//! **The split** gives each hub share `floor(V · w / W)` in Bitcoin header hash
//! order and the last one the remainder, as [`crate::payout::compute`] does for
//! payees. A main-chain share weighs `10·d` plus `1·d_u` per uncle it includes;
//! an uncle weighs `9·d_u`.
//!
//! **Payee lists** (TDR 05): each share's weight is split by its list, the
//! coinbase is checked with the dust fold and output cap, and `V` is what the
//! coinbase paid through the hub: its own output plus, of each listed script's
//! output, the part of that script's weight that came through the hub's shares.
//! For each hub share the attribution also names the scripts of its list that
//! the coinbase paid, which the hub's ledger does not credit again (§4).
//!
//! No I/O: the caller fills a [`ShareIndex`] from the node's API.

use crate::fold::{self, FoldStats, Weighed};
use crate::intern::{Interner, ScriptId};
use crate::payee::{Limits, Payee};
use crate::payout::{share_weight, uncle_weight, PayoutError, Uncle, WindowShare};
use hubledger::btc::TxOut;
use hubledger::target::p2pool_difficulty;
use hubledger::Key32;
use primitive_types::U256;
use std::collections::{BTreeMap, HashMap, HashSet};

/// P2Poolv2 v0.16.2 `COINBASE_MATURITY` (non-sim build): shares this close to the
/// paying share are not paid yet.
pub const COINBASE_MATURITY: u32 = 6048;
/// P2Poolv2 v0.16.2 `PPLNS_WINDOW_SHARES` (non-sim build).
pub const WINDOW_SHARES: u32 = 120_960;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowParams {
    pub maturity_skip: u32,
    pub window_shares: u32,
}

impl Default for WindowParams {
    fn default() -> Self {
        Self {
            maturity_skip: COINBASE_MATURITY,
            window_shares: WINDOW_SHARES,
        }
    }
}

impl WindowParams {
    /// How far below a paying share its window reaches.
    pub fn depth(&self) -> u32 {
        self.maturity_skip + self.window_shares
    }

    /// How many of the newest shares a running index keeps ([`ShareIndex::trim`]): a
    /// window's depth, and a quarter of one more (3.7 days of the real one) for blocks that
    /// wait for maturity or are decided again.
    pub fn kept(&self) -> u32 {
        self.depth() + self.slack()
    }

    fn slack(&self) -> u32 {
        (self.depth() / 4).max(MIN_SLACK)
    }
}

/// Trimming costs a walk over the index, so it waits for at least half of this many shares.
const MIN_SLACK: u32 = 1_000;

/// One sharechain share as the node's API reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeShare {
    /// Share block hash, internal byte order.
    pub hash: Key32,
    pub prev: Key32,
    pub height: u32,
    /// Share target, compact.
    pub bits: u32,
    /// Script of `miner_bitcoin_address`, the payee (the list's fallback). Empty
    /// when the node's answer for the share could not be read: an address this
    /// hub cannot decode, or a list breaking the list rules. Every window holding
    /// such a share is refused ([`AttributionError::Unreadable`]), and no other.
    pub payee: Vec<u8>,
    /// The share's payee list (TDR 05), empty for a share without one.
    pub payees: Vec<Payee>,
    pub uncles: Vec<Key32>,
    /// Hash of the share's Bitcoin header: the block hash when it met the
    /// network target, and the hub-share hash when a hub mined it.
    pub btc_hash: Key32,
    /// Its Bitcoin header's time, or 0 where the node's answer gives none (uncles).
    pub time: u32,
}

/// How far above itself an uncle can be named (the node allows three): a margin over
/// that, only to bound a walk up the chain.
const UNCLE_REACH: u32 = 8;

/// A share in a [`ShareIndex`], its scripts interned there.
#[derive(Debug)]
pub struct IndexedShare {
    pub share: NodeShare,
    payee: ScriptId,
    /// The list's scripts and parts.
    payees: Box<[(ScriptId, u32)]>,
}

/// Shares by hash and by Bitcoin header hash.
#[derive(Debug, Default)]
pub struct ShareIndex {
    shares: HashMap<Key32, IndexedShare>,
    /// Every script the shares name.
    scripts: Interner,
    by_btc: HashMap<Key32, Key32>,
    /// The confirmed chain as the node last gave it. A running hub still holds shares
    /// that have left the chain, which an auditor starting later never saw, so what the
    /// two must agree on reads this.
    confirmed: BTreeMap<u32, Key32>,
    /// The time of the earliest confirmed share that a reorganisation replaced or took
    /// away, since [`Self::take_reorg`] last asked.
    reorg_from: Option<u32>,
}

impl ShareIndex {
    pub fn insert(&mut self, s: NodeShare) {
        self.by_btc.insert(s.btc_hash, s.hash);
        let payee = self.scripts.intern(&s.payee);
        let payees = s.payees.iter();
        let payees = payees
            .map(|p| (self.scripts.intern(&p.script), p.part))
            .collect();
        let held = IndexedShare {
            payee,
            payees,
            share: s,
        };
        self.shares.insert(held.share.hash, held);
    }

    pub fn get(&self, hash: &Key32) -> Option<&NodeShare> {
        self.shares.get(hash).map(|s| &s.share)
    }

    /// A share the node reports confirmed at its height, in place of any there before.
    pub fn insert_confirmed(&mut self, s: NodeShare) {
        if let Some(old) = self.confirmed.insert(s.height, s.hash) {
            if old != s.hash {
                let gone = self.get(&old).map_or(s.time, |o| o.time.min(s.time));
                self.note_reorg(gone);
            }
        }
        self.insert(s);
    }

    /// The chain is now this high: anything confirmed above it has left.
    pub fn truncate_confirmed(&mut self, tip: u32) {
        let gone = self.confirmed.split_off(&(tip + 1));
        if let Some(time) = gone
            .values()
            .filter_map(|h| self.get(h))
            .map(|s| s.time)
            .min()
        {
            self.note_reorg(time);
        }
    }

    fn note_reorg(&mut self, time: u32) {
        self.reorg_from = Some(self.reorg_from.map_or(time, |t| t.min(time)));
    }

    /// Whether the share is on the confirmed chain as the node last gave it.
    pub fn is_confirmed(&self, hash: &Key32) -> bool {
        self.get(hash)
            .is_some_and(|s| self.confirmed.get(&s.height) == Some(hash))
    }

    /// Forget what no window to come needs, so that an index that runs for months holds no
    /// more than one that has just started: shares deeper than [`WindowParams::kept`] below
    /// the tip, or below `wanted` if that is lower, those that left the chain with them, and
    /// the scripts only they named. `indexed_from` is the lowest height indexed, and follows.
    /// Shares below it can be read from the node again.
    pub fn trim(&mut self, indexed_from: &mut u32, p: WindowParams, wanted: Option<u32>) -> bool {
        let Some((&tip, _)) = self.confirmed.last_key_value() else {
            return false;
        };
        let floor = tip.saturating_sub(p.kept());
        let floor = wanted.map_or(floor, |w| w.min(floor));
        if floor < indexed_from.saturating_add(p.slack() / 2) {
            return false;
        }
        self.forget_below(floor);
        *indexed_from = floor;
        true
    }

    fn forget_below(&mut self, height: u32) {
        self.confirmed = self.confirmed.split_off(&height);
        // An uncle can be lower than the share that names it.
        let named: HashSet<Key32> = self
            .confirmed_shares()
            .flat_map(|s| s.uncles.iter().copied())
            .collect();
        self.shares
            .retain(|hash, s| s.share.height >= height || named.contains(hash));
        let shares = &self.shares;
        self.by_btc.retain(|_, hash| shares.contains_key(hash));

        let mut live = vec![false; self.scripts.len()];
        for s in self.shares.values() {
            live[s.payee.index()] = true;
            for (id, _) in &s.payees {
                live[id.index()] = true;
            }
        }
        let now = self.scripts.compact(&live);
        let now = |id: ScriptId| now[id.index()].expect("a script a share names is kept");
        for s in self.shares.values_mut() {
            s.payee = now(s.payee);
            for (id, _) in &mut s.payees {
                *id = now(*id);
            }
        }
    }

    /// The time from which the chain changed under what was read before, if it did since
    /// the last call: blocks found after it may pay another window than they did.
    pub fn take_reorg(&mut self) -> Option<u32> {
        self.reorg_from.take()
    }

    fn confirmed_shares(&self) -> impl DoubleEndedIterator<Item = &NodeShare> {
        self.confirmed.values().filter_map(|h| self.get(h))
    }

    /// The height of the highest confirmed share no newer than `time`.
    pub fn height_at_time(&self, time: u32) -> Option<u32> {
        self.confirmed_shares()
            .rev()
            .find(|s| s.time <= time)
            .map(|s| s.height)
    }

    /// Whether the chain has gone far enough past `time` that a block's tip, if the
    /// chain has it, is already indexed.
    pub fn is_past(&self, time: u32) -> bool {
        self.confirmed_shares()
            .next_back()
            .is_some_and(|tip| tip.time > time.saturating_add(TIP_AFTER_S))
    }

    /// [`Self::by_btc_hash`], if the share is on the chain: confirmed, or an uncle of a
    /// share that is.
    pub fn on_chain_by_btc_hash(&self, btc_hash: &Key32) -> Option<&NodeShare> {
        let s = self.by_btc_hash(btc_hash)?;
        let at = |height: u32| self.confirmed.get(&height);
        let confirmed = at(s.height) == Some(&s.hash);
        let uncle = || {
            (s.height + 1..=s.height.saturating_add(UNCLE_REACH))
                .filter_map(at)
                .filter_map(|h| self.get(h))
                .any(|c| c.uncles.contains(&s.hash))
        };
        (confirmed || uncle()).then_some(s)
    }

    /// The share whose Bitcoin header hashes to `btc_hash`.
    pub fn by_btc_hash(&self, btc_hash: &Key32) -> Option<&NodeShare> {
        self.by_btc.get(btc_hash).and_then(|h| self.get(h))
    }

    pub fn len(&self) -> usize {
        self.shares.len()
    }

    pub fn is_empty(&self) -> bool {
        self.shares.is_empty()
    }

    /// How many scripts the index holds, which is what an attribution's arrays are sized by.
    pub fn scripts_len(&self) -> usize {
        self.scripts.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttributionError {
    #[error("share {} is not indexed", .0.short())]
    Missing(Key32),
    #[error("coinbase output values overflow u64")]
    CoinbaseOverflow,
    #[error("coinbase pays {coinbase} sats in total, but window payees account for {window} sats")]
    UnaccountedSats { coinbase: u64, window: u64 },
    #[error("payee {script}: coinbase pays {found:?}, the rebuilt window {expected}")]
    Mismatch {
        script: String,
        expected: u64,
        found: Option<u64>,
    },
    #[error("the coinbase pays the hub, but no hub share is in the window")]
    NotInWindow,
    #[error(
        "share {} is in the window, and the node gave a payee address or list for it \
         this hub cannot read",
        .0.short()
    )]
    Unreadable(Key32),
    #[error(transparent)]
    Payout(#[from] PayoutError),
}

/// What a block paid the hub, split across the hub's shares in its window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribution {
    /// The coinbase output to the hub's script.
    pub hub_sats: u64,
    /// `(Bitcoin header hash of a hub share, sats)`, in hash order; sums to what
    /// the coinbase paid through the hub, `hub_sats` when no list paid anyone.
    pub parts: Vec<(Key32, u64)>,
    /// For each hub share whose list the coinbase paid, those scripts, sorted.
    pub listed_paid: BTreeMap<Key32, Vec<Vec<u8>>>,
    /// What the window's payout folded and dropped, every hub's together. Zeros for a
    /// block no window explains.
    pub fold: FoldStats,
}

/// A share of a window, borrowed from the index, with its uncles and each one's
/// share chain difficulty.
#[derive(Debug, Clone)]
pub struct InWindow<'a> {
    pub share: &'a IndexedShare,
    pub difficulty: u128,
    pub uncles: Vec<(&'a IndexedShare, u128)>,
}

/// The shares the coinbase of `paying` pays, newest first, borrowed from the
/// index: a window is up to 120,960 shares with three uncles each, every one with
/// its list, too much to copy for every block or every tip tried.
pub fn window_of<'a>(
    index: &'a ShareIndex,
    paying: &NodeShare,
    chain: &str,
    p: WindowParams,
) -> Result<Vec<InWindow<'a>>, AttributionError> {
    if paying.height == 0 {
        return Ok(Vec::new());
    }
    let skip = p
        .maturity_skip
        .saturating_sub(1)
        .min(paying.height.saturating_sub(p.maturity_skip));
    let held = |h: &Key32| index.shares.get(h).ok_or(AttributionError::Missing(*h));
    let mut shares = Vec::new();
    let mut seen = 0u32;
    let mut at = paying.prev;
    // A missing parent is reported unless a share above it already refuses the window.
    let mut missing = Ok(());
    while shares.len() < p.window_shares as usize {
        let s = match held(&at) {
            Ok(s) => s,
            Err(e) => {
                missing = Err(e);
                break;
            }
        };
        if seen >= skip {
            shares.push(s);
        }
        seen += 1;
        if s.share.height == 0 {
            break;
        }
        at = s.share.prev;
    }
    let readable = |s: &'a IndexedShare| match s.share.payee.is_empty() {
        true => Err(AttributionError::Unreadable(s.share.hash)),
        false => Ok(s),
    };
    let parts = fold::in_parts(&shares, |shares| -> Result<Vec<_>, AttributionError> {
        // Shares near each other have few distinct targets, most often one.
        let mut last = (0u32, p2pool_difficulty(0, chain));
        let mut difficulty = |bits: u32| {
            if last.0 != bits {
                last = (bits, p2pool_difficulty(bits, chain));
            }
            last.1
        };
        let mut window = Vec::with_capacity(shares.len());
        for s in shares {
            let mut uncles = Vec::with_capacity(s.share.uncles.len());
            for u in &s.share.uncles {
                let us = readable(held(u)?)?;
                uncles.push((us, difficulty(us.share.bits)));
            }
            window.push(InWindow {
                share: readable(s)?,
                difficulty: difficulty(s.share.bits),
                uncles,
            });
        }
        Ok(window)
    });
    let mut out = Vec::with_capacity(shares.len());
    for part in parts {
        out.extend(part?);
    }
    missing.map(|()| out)
}

/// [`window_of`], copied out as the payout rule's [`WindowShare`]s, with each
/// share's Bitcoin header hash and its uncles' hashes.
pub fn window(
    index: &ShareIndex,
    paying: &NodeShare,
    chain: &str,
    p: WindowParams,
) -> Result<Vec<(WindowShare, Key32, Vec<Key32>)>, AttributionError> {
    Ok(window_of(index, paying, chain, p)?
        .into_iter()
        .map(|w| {
            let uncles = w
                .uncles
                .iter()
                .map(|(u, d)| Uncle {
                    payees: u.share.payees.clone(),
                    script: u.share.payee.clone(),
                    difficulty: *d,
                })
                .collect();
            let share = &w.share.share;
            (
                WindowShare {
                    payees: share.payees.clone(),
                    script: share.payee.clone(),
                    difficulty: w.difficulty,
                    uncles,
                },
                share.btc_hash,
                w.uncles.iter().map(|(u, _)| u.share.btc_hash).collect(),
            )
        })
        .collect())
}

/// Split `total` by `weights`: `floor(total · w / W)` each, the last the rest.
/// Zero total weight pays everything to the last entry.
pub fn split_by_weight(total: u64, weights: &[u128]) -> Vec<u64> {
    let sum = weights.iter().fold(0u128, |a, w| a.saturating_add(*w));
    let mut out = Vec::with_capacity(weights.len());
    let mut paid = 0u64;
    for (i, w) in weights.iter().enumerate() {
        let v = if i + 1 == weights.len() {
            // Only a saturated `W` can make the floors sum past `total`.
            total.saturating_sub(paid)
        } else if sum == 0 {
            0
        } else {
            (U256::from(total) * U256::from(*w) / U256::from(sum)).low_u64()
        };
        paid = paid.saturating_add(v);
        out.push(v);
    }
    out
}

/// How far before and after a block's time the share its job was built on can be.
const TIP_BEFORE_S: u32 = 600;
const TIP_AFTER_S: u32 = 60;

/// Attribute a block that is no share in the chain: it met the Bitcoin target but not
/// the share chain's, or its share lost a race and no later share took it as an uncle.
/// Either way it pays the federation's window, whichever hub found it.
///
/// A coinbase is fixed by the tip it was built on, so the tip is found by trying the
/// shares around the block's time, newest first, and the uncles (their time is not
/// given): the first whose window the coinbase pays exactly. Hub and auditor run this
/// over the same shares in the same order, so they agree. `None` means this node's
/// chain does not explain the coinbase: most often a tip that lost a partition.
pub fn attribute_by_tip(
    index: &ShareIndex,
    block_time: u32,
    coinbase: &[TxOut],
    hub_script: &[u8],
    chain: &str,
    p: WindowParams,
) -> Option<Attribution> {
    let earliest = block_time.saturating_sub(TIP_BEFORE_S);
    let latest = block_time.saturating_add(TIP_AFTER_S);
    let mut tips: Vec<&NodeShare> = index
        .confirmed_shares()
        .flat_map(|s| std::iter::once(s).chain(s.uncles.iter().filter_map(|u| index.get(u))))
        .filter(|s| {
            // An uncle has no time of its own: it is as old as the share it extended.
            let time = match s.time {
                0 => index.get(&s.prev).map_or(0, |parent| parent.time),
                t => t,
            };
            time >= earliest && time <= latest
        })
        .collect();
    tips.sort_unstable_by_key(|s| (std::cmp::Reverse(s.height), s.hash.0));
    tips.dedup_by_key(|s| s.hash);
    tips.into_iter().find_map(|tip| {
        let paying = NodeShare {
            hash: Key32::default(),
            prev: tip.hash,
            height: tip.height + 1,
            bits: tip.bits,
            payee: vec![],
            payees: vec![],
            uncles: vec![],
            btc_hash: Key32::default(),
            time: block_time,
        };
        attribute(index, &paying, coinbase, hub_script, chain, p).ok()
    })
}

/// A block the share chain has no share for.
#[derive(Debug, Clone, Copy)]
pub struct NoShareBlock<'a> {
    pub hash: Key32,
    pub time: u32,
    /// The hub found it: it has a hub-share with this header.
    pub own: bool,
    pub coinbase: &'a [TxOut],
}

/// What a block with no share of its own paid the hub. Hub and auditor run this over the
/// same confirmed chain, so they agree on who earned it.
///
/// If a tip on the chain explains the coinbase, its window ([`attribute_by_tip`]). If not,
/// the block was built on a branch that lost, whose shares this chain never had, and no
/// window can be rebuilt. The hub's shares on that branch were mined at about that time, so
/// what the block paid goes to the snapshot nearest them: the block's own if the hub found it
/// (`own`, whose root its coinbase commits), else the snapshot of the hub's latest confirmed
/// share at or before the block's time. Payees the coinbase paid directly are not known then,
/// so nothing is held back for them. `None`: the hub has no such share within a payout depth,
/// and nothing here says whose work it was.
pub fn attribute_no_share(
    index: &ShareIndex,
    block: NoShareBlock,
    hub_script: &[u8],
    chain: &str,
    p: WindowParams,
) -> Option<Attribution> {
    let NoShareBlock {
        hash,
        time: block_time,
        own,
        coinbase,
    } = block;
    if let Some(a) = attribute_by_tip(index, block_time, coinbase, hub_script, chain, p) {
        return Some(a);
    }
    let hub_sats: u64 = coinbase
        .iter()
        .filter(|o| o.script == hub_script)
        .map(|o| o.value)
        .sum();
    let share = match own {
        true => hash,
        false => {
            let top = index.height_at_time(block_time)?;
            let lowest = top.saturating_sub(p.maturity_skip + p.window_shares);
            index
                .confirmed
                .range(lowest..=top)
                .rev()
                .filter_map(|(_, h)| index.get(h))
                .find(|s| s.payee == hub_script && s.time <= block_time)?
                .btc_hash
        }
    };
    Some(Attribution {
        hub_sats,
        parts: vec![(share, hub_sats)],
        listed_paid: BTreeMap::new(),
        fold: FoldStats::default(),
    })
}

/// Attribute the block whose paying share is `paying` and whose coinbase pays
/// `coinbase` to the hub's shares in its window.
///
/// Every window payee's output must equal what the payout rule gives it from
/// the payees' total, and the coinbase may not pay any non-zero amount outside
/// the window (such as a finder's donation or fee cut) or split a window payee
/// across multiple outputs, or attribution fails. Zero-value `OP_RETURN`
/// commitments (witness commitment, `HBR1`) remain allowed.
pub fn attribute(
    index: &ShareIndex,
    paying: &NodeShare,
    coinbase: &[TxOut],
    hub_script: &[u8],
    chain: &str,
    p: WindowParams,
) -> Result<Attribution, AttributionError> {
    let win = window_of(index, paying, chain, p)?;
    let scripts = &index.scripts;
    let mut credits = Vec::with_capacity(win.iter().map(|s| 1 + s.uncles.len()).sum());
    for s in &win {
        let uncles = s.uncles.iter().map(|(u, d)| (*d, u.payee, &u.payees[..]));
        let share = (s.difficulty, s.share.payee, &s.share.payees[..]);
        fold::credit(&mut credits, share, uncles);
    }
    let weighed = Weighed::new(scripts, &credits);

    let coinbase_total = coinbase
        .iter()
        .try_fold(0u64, |a, o| a.checked_add(o.value))
        .ok_or(AttributionError::CoinbaseOverflow)?;
    // What the coinbase pays each script the shares name. Two outputs to one payee are not
    // a P2Poolv2 split, and count for nothing.
    let mut paid_to: HashMap<ScriptId, Option<u64>> = HashMap::new();
    for o in coinbase {
        if let Some(id) = scripts.get(&o.script) {
            let twice = paid_to.contains_key(&id);
            paid_to.insert(id, (!twice).then_some(o.value));
        }
    }
    let paid_to = |id: ScriptId| paid_to.get(&id).copied().flatten();
    // Every candidate payee and every share's fallback is named by the window (including a
    // fallback whose pre-fold remainder is 0 when a list sums to 2^32, which can still
    // receive folded dust or >max_outputs weight). Folded scripts have no output, so on a
    // valid coinbase with no finder cuts or duplicate payee outputs this equals the entire
    // coinbase value.
    let window_total: u64 = coinbase
        .iter()
        .filter_map(|o| scripts.get(&o.script))
        .filter(|id| weighed.names(*id))
        .filter_map(paid_to)
        .sum();
    if window_total != coinbase_total {
        return Err(AttributionError::UnaccountedSats {
            coinbase: coinbase_total,
            window: window_total,
        });
    }
    let hub_sats = coinbase
        .iter()
        .filter(|o| o.script == hub_script)
        .map(|o| o.value)
        .sum();
    let nothing = |fold: FoldStats| Attribution {
        hub_sats,
        parts: vec![],
        listed_paid: BTreeMap::new(),
        fold,
    };
    if win.is_empty() {
        return Ok(nothing(FoldStats::default()));
    }
    // The fold and the cap are the same under every ruleset.
    let limits = Limits::for_chain(chain);
    let paid = weighed.pay(window_total, None, None, chain, &limits)?;
    let mut expected_total = 0u64;
    for o in &paid.result.outputs {
        expected_total = expected_total
            .checked_add(o.value)
            .ok_or(AttributionError::CoinbaseOverflow)?;
        let found = scripts.get(&o.script).and_then(paid_to);
        if found != Some(o.value) {
            return Err(AttributionError::Mismatch {
                script: hex::encode(&o.script),
                expected: o.value,
                found,
            });
        }
    }
    if expected_total != coinbase_total {
        return Err(AttributionError::UnaccountedSats {
            coinbase: coinbase_total,
            window: expected_total,
        });
    }

    // The hub's shares and uncles: whole weight and list.
    let hub = scripts.get(hub_script);
    type Listed<'a> = &'a [(ScriptId, u32)];
    let mut items: BTreeMap<Key32, (u128, Listed)> = BTreeMap::new();
    for s in &win {
        let uncles = s.uncles.iter().map(|(_, d)| *d);
        let share = (s.share, share_weight(s.difficulty, uncles));
        let uncles = s.uncles.iter().map(|(u, d)| (*u, uncle_weight(*d)));
        for (s, weight) in std::iter::once(share).chain(uncles) {
            if Some(s.payee) == hub {
                let e = items.entry(s.share.btc_hash).or_default();
                *e = (e.0.saturating_add(weight), &s.payees);
            }
        }
    }
    let Some(hub) = hub.filter(|_| !items.is_empty()) else {
        return match hub_sats {
            0 => Ok(nothing(paid.stats)),
            _ => Err(AttributionError::NotInWindow),
        };
    };

    // What the coinbase paid through the hub.
    let ws: Vec<u128> = items.values().map(|i| i.0).collect();
    let parts = items
        .keys()
        .copied()
        .zip(split_by_weight(paid.through(hub), &ws))
        .collect();
    let mut listed_paid = BTreeMap::new();
    for (hash, (_, list)) in &items {
        let mut paid: Vec<Vec<u8>> = list
            .iter()
            .filter(|(id, _)| paid_to(*id).is_some())
            .map(|(id, _)| scripts.script(*id).to_vec())
            .collect();
        paid.sort();
        if !paid.is_empty() {
            listed_paid.insert(*hash, paid);
        }
    }
    Ok(Attribution {
        hub_sats,
        parts,
        listed_paid,
        fold: paid.stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{payee, payout};

    const CHAIN: &str = "signet";
    const BITS: u32 = 0x1b38_4bd7;

    fn script(tag: u8) -> Vec<u8> {
        let mut s = vec![0x00, 0x14];
        s.extend_from_slice(&[tag; 20]);
        s
    }

    fn key(tag: &str) -> Key32 {
        Key32(hubledger::sha256(tag.as_bytes()))
    }

    /// A linear chain of `payees.len()` shares from height 0; returns the index
    /// and the shares in height order.
    fn chain(payees: &[u8]) -> (ShareIndex, Vec<NodeShare>) {
        let mut idx = ShareIndex::default();
        let mut v = Vec::new();
        let mut prev = Key32::default();
        for (h, p) in payees.iter().enumerate() {
            let s = NodeShare {
                hash: key(&format!("share {h}")),
                prev,
                height: h as u32,
                bits: BITS,
                payee: script(*p),
                payees: vec![],
                uncles: vec![],
                btc_hash: key(&format!("btc {h}")),
                time: 0,
            };
            prev = s.hash;
            idx.insert(s.clone());
            v.push(s);
        }
        (idx, v)
    }

    fn coinbase_for(win: &[WindowShare], total: u64) -> Vec<TxOut> {
        payout::compute(win, total, None, None, CHAIN)
            .unwrap()
            .outputs
    }

    #[test]
    fn young_chain_pays_every_share_from_the_parent_down() {
        let (idx, v) = chain(&[1, 2, 1, 2, 1]);
        let p = WindowParams {
            maturity_skip: 10,
            window_shares: 100,
        };
        let w = window(&idx, &v[4], CHAIN, p).unwrap();
        let hashes: Vec<Key32> = w.iter().map(|x| x.1).collect();
        assert_eq!(
            hashes,
            vec![v[3].btc_hash, v[2].btc_hash, v[1].btc_hash, v[0].btc_hash]
        );
    }

    #[test]
    fn mature_chain_skips_then_takes_the_window() {
        let (idx, v) = chain(&[1; 30]);
        // Paying height 29: skip min(4, 29 - 5) = 4 shares (28..25), take 6 (24..19).
        let p = WindowParams {
            maturity_skip: 5,
            window_shares: 6,
        };
        let w = window(&idx, &v[29], CHAIN, p).unwrap();
        let hashes: Vec<Key32> = w.iter().map(|x| x.1).collect();
        let want: Vec<Key32> = (19..=24).rev().map(|h| v[h].btc_hash).collect();
        assert_eq!(hashes, want);
        // Paying height 7: skip min(4, 2) = 2 shares (6, 5), then 4..0 (chain start).
        let w = window(&idx, &v[7], CHAIN, p).unwrap();
        let want: Vec<Key32> = (0..=4).rev().map(|h| v[h].btc_hash).collect();
        assert_eq!(w.iter().map(|x| x.1).collect::<Vec<_>>(), want);
    }

    /// A coinbase paying the window of the tip `tip`, by the payout rule.
    fn coinbase_on(idx: &ShareIndex, tip: &NodeShare, p: WindowParams) -> Vec<TxOut> {
        let paying = NodeShare {
            hash: Key32::default(),
            prev: tip.hash,
            height: tip.height + 1,
            bits: BITS,
            payee: vec![],
            payees: vec![],
            uncles: vec![],
            btc_hash: Key32::default(),
            time: 0,
        };
        let shares: Vec<WindowShare> = window(idx, &paying, CHAIN, p)
            .unwrap()
            .into_iter()
            .map(|w| w.0)
            .collect();
        payee::compute(
            &shares,
            5_000_000_000,
            None,
            None,
            CHAIN,
            &Limits::for_chain(CHAIN),
        )
        .unwrap()
        .outputs
    }

    /// A chain whose shares are `time + 10 * height` old.
    fn timed(payees: &[u8], time: u32) -> (ShareIndex, Vec<NodeShare>) {
        let (_, mut v) = chain(payees);
        let mut idx = ShareIndex::default();
        for s in v.iter_mut() {
            s.time = time + 10 * s.height;
            idx.insert_confirmed(s.clone());
        }
        (idx, v)
    }

    #[test]
    fn a_reorganisation_says_from_when_the_chain_changed() {
        let (mut idx, v) = timed(&[1; 10], 1_000);
        assert_eq!(idx.take_reorg(), None, "a first read replaces nothing");
        // The same shares read again, as each sync's overlap does.
        for s in &v[5..] {
            idx.insert_confirmed(s.clone());
        }
        idx.truncate_confirmed(9);
        assert_eq!(idx.take_reorg(), None);
        // Another branch from height 6, two shares shorter: 6 and 7 replaced, 8 and 9 gone.
        for h in 6..8u32 {
            let mut s = v[h as usize].clone();
            s.hash = key(&format!("other {h}"));
            s.time += 3;
            idx.insert_confirmed(s);
        }
        idx.truncate_confirmed(7);
        assert_eq!(
            idx.take_reorg(),
            Some(v[6].time),
            "the earliest share it replaced"
        );
        assert_eq!(idx.take_reorg(), None, "said once");
    }

    /// A running index is no larger than one that has just started: shares deeper than any
    /// window to come go, with those that left the chain and the scripts only they named,
    /// and a block still in reach is attributed as before.
    #[test]
    fn a_running_index_forgets_what_no_window_needs() {
        let p = WindowParams {
            maturity_skip: 5,
            window_shares: 6,
        };
        // Every share pays a script of its own, lists another, and names an uncle one below it.
        let own = |tag: u32, h: u32| {
            let mut s = vec![0x00, 0x14];
            s.extend_from_slice(
                &hubledger::sha256(&[tag.to_le_bytes(), h.to_le_bytes()].concat())[..20],
            );
            s
        };
        let share = |h: u32| NodeShare {
            hash: key(&format!("share {h}")),
            prev: match h {
                0 => Key32::default(),
                _ => key(&format!("share {}", h - 1)),
            },
            height: h,
            bits: BITS,
            payee: own(0, h),
            payees: vec![Payee {
                script: own(1, h),
                part: 1 << 30,
            }],
            uncles: match h {
                0 | 1 => vec![],
                _ => vec![key(&format!("uncle {h}"))],
            },
            btc_hash: key(&format!("btc {h}")),
            time: 1_000 + 10 * h,
        };
        let uncle = |h: u32| NodeShare {
            hash: key(&format!("uncle {h}")),
            height: h - 1,
            payee: own(2, h),
            payees: vec![],
            uncles: vec![],
            btc_hash: key(&format!("uncle btc {h}")),
            ..share(h - 1)
        };
        let add = |idx: &mut ShareIndex, h: u32| {
            idx.insert_confirmed(share(h));
            if h > 1 {
                idx.insert(uncle(h));
            }
        };
        let mut idx = ShareIndex::default();
        let mut from = 0;
        let mut trims = 0;
        for h in 0..6_000 {
            add(&mut idx, h);
            // One that lost its place, as a race leaves behind.
            let mut lost = share(h);
            lost.hash = key(&format!("lost {h}"));
            lost.btc_hash = key(&format!("lost btc {h}"));
            lost.payee = own(3, h);
            idx.insert(lost);
            trims += u32::from(idx.trim(&mut from, p, None));
            let most = (p.kept() + p.slack() / 2 + 2) as usize;
            assert!(
                idx.confirmed.len() <= most,
                "{} at {h}",
                idx.confirmed.len()
            );
            assert!(idx.len() <= 3 * most, "{} at {h}", idx.len());
            assert!(
                idx.scripts_len() <= 4 * most,
                "{} at {h}",
                idx.scripts_len()
            );
        }
        assert!((8..=12).contains(&trims), "{trims}");
        assert_eq!(idx.by_btc.len(), idx.shares.len());
        assert_eq!(idx.confirmed.keys().next(), Some(&from));
        assert!(idx.get(&key("share 10")).is_none());
        // The lowest share kept has its uncle, which is lower.
        assert!(idx.get(&key(&format!("uncle {from}"))).is_some());
        assert!(idx.is_confirmed(&key("share 5999")));
        assert!(!idx.is_confirmed(&key("lost 5999")));
        assert_eq!(idx.take_reorg(), None, "forgetting is no reorganisation");

        // Every window left is as an index that never forgot has it.
        let mut whole = ShareIndex::default();
        (0..6_000).for_each(|h| add(&mut whole, h));
        for h in [from + p.depth(), 5_500, 5_999] {
            let coinbase = coinbase_on(&whole, &share(h - 1), p);
            let hub = own(0, h - 6);
            let of = |idx: &ShareIndex| attribute(idx, &share(h), &coinbase, &hub, CHAIN, p);
            assert_eq!(of(&idx).unwrap(), of(&whole).unwrap(), "at {h}");
        }

        // What a waiting block needs is kept, however deep.
        let held = from;
        for h in 6_000..9_000 {
            add(&mut idx, h);
            idx.trim(&mut from, p, Some(held));
        }
        assert_eq!(from, held);
        assert!(idx.trim(&mut from, p, None));
        assert_eq!(from, 8_999 - p.kept());
    }

    #[test]
    fn a_block_that_is_no_share_is_attributed_by_the_tip_it_paid() {
        let (hub, p) = (
            7u8,
            WindowParams {
                maturity_skip: 100,
                window_shares: 100,
            },
        );
        let (idx, v) = timed(&[1, hub, 2, hub, 3, hub, 4, hub], 1_000);
        // Built on share 5, found a little later, with newer shares around it.
        let coinbase = coinbase_on(&idx, &v[5], p);
        let a = attribute_by_tip(&idx, 1_055, &coinbase, &script(hub), CHAIN, p).unwrap();
        let hub_sats = coinbase
            .iter()
            .find(|o| o.script == script(hub))
            .unwrap()
            .value;
        assert_eq!(a.hub_sats, hub_sats);
        // The hub's shares up to the tip it paid, and not share 7, which came after.
        let mut parts: Vec<Key32> = a.parts.iter().map(|p| p.0).collect();
        parts.sort_unstable_by_key(|k| k.0);
        let mut want = vec![v[1].btc_hash, v[3].btc_hash, v[5].btc_hash];
        want.sort_unstable_by_key(|k| k.0);
        assert_eq!(parts, want);
        assert_eq!(a.parts.iter().map(|p| p.1).sum::<u64>(), hub_sats);
    }

    fn no_share(
        index: &ShareIndex,
        hash: Key32,
        time: u32,
        own: bool,
        coinbase: &[TxOut],
        hub: &[u8],
        p: WindowParams,
    ) -> Option<Attribution> {
        let block = NoShareBlock {
            hash,
            time,
            own,
            coinbase,
        };
        attribute_no_share(index, block, hub, CHAIN, p)
    }

    #[test]
    fn a_share_that_left_the_chain_is_not_found_on_it() {
        let (mut idx, v) = timed(&[1, 2, 3, 4], 1_000);
        assert!(idx.on_chain_by_btc_hash(&v[3].btc_hash).is_some());
        idx.truncate_confirmed(2);
        assert!(idx.by_btc_hash(&v[3].btc_hash).is_some());
        assert!(idx.on_chain_by_btc_hash(&v[3].btc_hash).is_none());
        // Named as an uncle by a share on the chain, it is back.
        let mut naming = v[2].clone();
        naming.uncles = vec![v[3].hash];
        naming.height = 2;
        idx.insert_confirmed(naming);
        assert!(idx.on_chain_by_btc_hash(&v[3].btc_hash).is_none());
        let mut above = v[3].clone();
        above.hash = key("above");
        above.btc_hash = key("btc above");
        above.height = 4;
        above.uncles = vec![v[3].hash];
        idx.insert_confirmed(above);
        assert!(idx.on_chain_by_btc_hash(&v[3].btc_hash).is_some());
    }

    #[test]
    fn a_block_on_a_lost_branch_goes_to_the_hubs_latest_share_before_it() {
        let (hub, p) = (
            7u8,
            WindowParams {
                maturity_skip: 100,
                window_shares: 100,
            },
        );
        let (idx, v) = timed(&[1, hub, 2, hub, 3, 4, 5], 1_000);
        // Pays the hub, but not what any window here would.
        let coinbase = vec![
            TxOut {
                value: 3_000,
                script: script(hub),
            },
            TxOut {
                value: 9_000,
                script: script(9),
            },
        ];
        let block = Key32([0xbb; 32]);
        let a = no_share(&idx, block, 1_035, false, &coinbase, &script(hub), p).unwrap();
        assert_eq!(a.hub_sats, 3_000);
        assert_eq!(a.parts, vec![(v[3].btc_hash, 3_000)]);
        assert!(a.listed_paid.is_empty());

        // Before the hub's second share, the first; before any, nothing to go on.
        let a = no_share(&idx, block, 1_025, false, &coinbase, &script(hub), p).unwrap();
        assert_eq!(a.parts, vec![(v[1].btc_hash, 3_000)]);
        assert!(no_share(&idx, block, 1_005, false, &coinbase, &script(hub), p).is_none());
        // A block the hub found commits a snapshot of its own.
        let a = no_share(&idx, block, 1_005, true, &coinbase, &script(hub), p).unwrap();
        assert_eq!(a.parts, vec![(block, 3_000)]);

        // Only a payout depth back: an older share could not have been paid by this block.
        let mut payees = vec![1u8; 70];
        payees[1] = hub;
        let (old, v) = timed(&payees, 1_000);
        let at = v[69].time + 5;
        let got = |params| no_share(&old, block, at, false, &coinbase, &script(hub), params);
        assert_eq!(got(p).unwrap().parts, vec![(v[1].btc_hash, 3_000)]);
        let near = WindowParams {
            maturity_skip: 1,
            window_shares: 1,
        };
        assert!(got(near).is_none());
    }

    /// A running hub holds shares a reorg took off the chain. An auditor starting later has
    /// never seen them, so they must not change the answer.
    #[test]
    fn shares_that_left_the_chain_decide_nothing() {
        let (hub, p) = (
            7u8,
            WindowParams {
                maturity_skip: 100,
                window_shares: 100,
            },
        );
        let (idx, v) = timed(&[1, hub, 2, hub, 3, hub, 4, hub], 1_000);
        let coinbase = coinbase_on(&idx, &v[7], p);
        assert!(attribute_by_tip(&idx, 1_075, &coinbase, &script(hub), CHAIN, p).is_some());

        // The top three shares leave, replaced by a chain with no hub share.
        let (mut moved, _) = timed(&[1, hub, 2, hub, 3, hub, 4, hub], 1_000);
        moved.truncate_confirmed(4);
        assert!(moved.get(&v[7].hash).is_some());
        assert!(attribute_by_tip(&moved, 1_075, &coinbase, &script(hub), CHAIN, p).is_none());
        let a = no_share(
            &moved,
            Key32([0xbb; 32]),
            1_075,
            false,
            &coinbase,
            &script(hub),
            p,
        )
        .unwrap();
        // The latest still on the chain, not the higher one that left.
        assert_eq!(a.parts.len(), 1);
        assert_eq!(a.parts[0].0, v[3].btc_hash);
    }

    #[test]
    fn the_chain_is_past_a_time_only_a_margin_after_it() {
        let (idx, _) = timed(&[1, 2, 3], 1_000);
        // The tip is at 1,020.
        assert!(idx.is_past(1_020 - TIP_AFTER_S - 1));
        assert!(!idx.is_past(1_020 - TIP_AFTER_S));
        assert!(!ShareIndex::default().is_past(0));
    }

    #[test]
    fn a_coinbase_no_window_explains_is_not_attributed() {
        let (hub, p) = (
            7u8,
            WindowParams {
                maturity_skip: 100,
                window_shares: 100,
            },
        );
        let (idx, v) = timed(&[1, hub, 2, hub, 3, hub], 1_000);
        // A hub keeping a block: the whole reward to itself, the other miners unpaid.
        let selfish = vec![TxOut {
            value: 5_000_000_000,
            script: script(hub),
        }];
        assert!(attribute_by_tip(&idx, 1_050, &selfish, &script(hub), CHAIN, p).is_none());
        // Moved a sat from another payee to itself.
        let mut skim = coinbase_on(&idx, &v[5], p);
        for o in skim.iter_mut() {
            if o.script == script(1) {
                o.value -= 1;
            }
            if o.script == script(hub) {
                o.value += 1;
            }
        }
        assert!(attribute_by_tip(&idx, 1_050, &skim, &script(hub), CHAIN, p).is_none());
        // The right coinbase, at a time far from any share: no tip to try.
        let honest = coinbase_on(&idx, &v[5], p);
        assert!(attribute_by_tip(&idx, 100_000, &honest, &script(hub), CHAIN, p).is_none());
        assert!(attribute_by_tip(&idx, 1_050, &honest, &script(hub), CHAIN, p).is_some());
    }

    #[test]
    fn a_tip_that_became_an_uncle_still_explains_its_block() {
        let (hub, p) = (
            7u8,
            WindowParams {
                maturity_skip: 100,
                window_shares: 100,
            },
        );
        let (mut idx, v) = timed(&[1, hub, 2, hub], 1_000);
        // A share on v[1] that lost to v[2]; the node gives no time for an uncle.
        let uncle = NodeShare {
            hash: key("uncle tip"),
            prev: v[1].hash,
            height: 2,
            bits: BITS,
            payee: script(hub),
            payees: vec![],
            uncles: vec![],
            btc_hash: key("btc uncle tip"),
            time: 0,
        };
        idx.insert(uncle.clone());
        let coinbase = coinbase_on(&idx, &uncle, p);
        // No share on the chain names it yet: it left with its branch.
        assert!(attribute_by_tip(&idx, 1_020, &coinbase, &script(hub), CHAIN, p).is_none());
        let mut naming = v[3].clone();
        naming.uncles = vec![uncle.hash];
        idx.insert_confirmed(naming);
        let a = attribute_by_tip(&idx, 1_020, &coinbase, &script(hub), CHAIN, p).unwrap();
        let parts: Vec<Key32> = a.parts.iter().map(|x| x.0).collect();
        assert!(parts.contains(&uncle.btc_hash), "{parts:?}");
        assert!(!parts.contains(&v[3].btc_hash), "{parts:?}");
    }

    #[test]
    fn attributes_the_hub_output_across_its_shares() {
        let hub = 7u8;
        let (mut idx, mut v) = chain(&[1, hub, 2, hub, hub]);
        // An uncle mined by the hub, included by share 4.
        let uncle = NodeShare {
            hash: key("uncle"),
            prev: v[2].hash,
            height: 3,
            bits: BITS,
            payee: script(hub),
            payees: vec![],
            uncles: vec![],
            btc_hash: key("btc uncle"),
            time: 0,
        };
        idx.insert(uncle.clone());
        v[4].uncles = vec![uncle.hash];
        idx.insert(v[4].clone());
        let paying = NodeShare {
            hash: key("paying"),
            prev: v[4].hash,
            height: 5,
            bits: BITS,
            payee: script(9),
            payees: vec![],
            uncles: vec![],
            btc_hash: key("block"),
            time: 0,
        };
        let p = WindowParams {
            maturity_skip: 100,
            window_shares: 100,
        };
        let win: Vec<WindowShare> = window(&idx, &paying, CHAIN, p)
            .unwrap()
            .into_iter()
            .map(|w| w.0)
            .collect();
        let total = 312_500_000;
        let cb = coinbase_for(&win, total);
        let a = attribute(&idx, &paying, &cb, &script(hub), CHAIN, p).unwrap();
        let hub_out = cb.iter().find(|o| o.script == script(hub)).unwrap().value;
        assert_eq!(a.hub_sats, hub_out);
        assert_eq!(a.parts.iter().map(|x| x.1).sum::<u64>(), hub_out);
        // Shares 1, 3 weigh 10d, share 4 weighs 10d + d, the uncle 9d: 40d in all.
        let d = p2pool_difficulty(BITS, CHAIN);
        let mut want: Vec<(Key32, u128)> = vec![
            (v[1].btc_hash, 10 * d),
            (v[3].btc_hash, 10 * d),
            (v[4].btc_hash, 11 * d),
            (uncle.btc_hash, 9 * d),
        ];
        want.sort();
        let split = split_by_weight(hub_out, &want.iter().map(|x| x.1).collect::<Vec<_>>());
        let want: Vec<(Key32, u64)> = want.iter().map(|x| x.0).zip(split).collect();
        assert_eq!(a.parts, want);
    }

    /// The hub's shares list a miner for a quarter of each: the coinbase pays
    /// the miner directly, the hub's value is its output plus the miner's, and
    /// the attribution names the miner as paid for each hub share.
    #[test]
    fn a_listed_payee_paid_by_the_coinbase_counts_through_the_hub() {
        let (hub, miner) = (7u8, 8u8);
        let (mut idx, mut v) = chain(&[1, hub, 2, hub]);
        let list = vec![Payee {
            script: script(miner),
            part: 1 << 30,
        }];
        for h in [1, 3] {
            v[h].payees = list.clone();
            idx.insert(v[h].clone());
        }
        let paying = NodeShare {
            hash: key("paying"),
            prev: v[3].hash,
            height: 4,
            bits: BITS,
            payee: script(9),
            payees: vec![],
            uncles: vec![],
            btc_hash: key("block"),
            time: 0,
        };
        let p = WindowParams {
            maturity_skip: 100,
            window_shares: 100,
        };
        let win: Vec<WindowShare> = window(&idx, &paying, CHAIN, p)
            .unwrap()
            .into_iter()
            .map(|w| w.0)
            .collect();
        let total = 312_500_000;
        let cb = payee::compute(&win, total, None, None, CHAIN, &Limits::for_chain(CHAIN))
            .unwrap()
            .outputs;
        let a = attribute(&idx, &paying, &cb, &script(hub), CHAIN, p).unwrap();
        let out = |s: u8| cb.iter().find(|o| o.script == script(s)).unwrap().value;
        assert_eq!(a.hub_sats, out(hub));
        // The miner is only ever paid through the hub's shares.
        assert_eq!(
            a.parts.iter().map(|x| x.1).sum::<u64>(),
            out(hub) + out(miner)
        );
        assert_eq!(a.listed_paid.len(), 2);
        for h in [1, 3] {
            assert_eq!(a.listed_paid[&v[h].btc_hash], vec![script(miner)]);
        }
    }

    /// A listed payee below dust folds back into the hub's output, so the hub
    /// owes it from its ledger: nothing is listed as paid.
    #[test]
    fn a_folded_payee_is_not_listed_as_paid() {
        let (hub, miner) = (7u8, 8u8);
        let (mut idx, mut v) = chain(&[1, hub]);
        v[1].payees = vec![Payee {
            script: script(miner),
            part: 1,
        }];
        idx.insert(v[1].clone());
        let paying = NodeShare {
            hash: key("paying"),
            prev: v[1].hash,
            height: 2,
            bits: BITS,
            payee: script(9),
            payees: vec![],
            uncles: vec![],
            btc_hash: key("block"),
            time: 0,
        };
        let p = WindowParams {
            maturity_skip: 100,
            window_shares: 100,
        };
        let win: Vec<WindowShare> = window(&idx, &paying, CHAIN, p)
            .unwrap()
            .into_iter()
            .map(|w| w.0)
            .collect();
        let cb = payee::compute(
            &win,
            312_500_000,
            None,
            None,
            CHAIN,
            &Limits::for_chain(CHAIN),
        )
        .unwrap()
        .outputs;
        assert!(cb.iter().all(|o| o.script != script(miner)));
        let a = attribute(&idx, &paying, &cb, &script(hub), CHAIN, p).unwrap();
        let hub_out = cb.iter().find(|o| o.script == script(hub)).unwrap().value;
        assert_eq!(a.parts.iter().map(|x| x.1).sum::<u64>(), hub_out);
        assert!(a.listed_paid.is_empty());
    }

    #[test]
    fn a_coinbase_from_another_window_is_refused() {
        let hub = 7u8;
        let (idx, v) = chain(&[1, hub, 2, hub]);
        let p = WindowParams {
            maturity_skip: 100,
            window_shares: 100,
        };
        let win: Vec<WindowShare> = window(&idx, &v[3], CHAIN, p)
            .unwrap()
            .into_iter()
            .map(|w| w.0)
            .collect();
        // Paid as if share 1 were missing from the window.
        let short: Vec<WindowShare> = win
            .iter()
            .filter(|w| w.script != script(hub))
            .cloned()
            .collect();
        let mut cb = coinbase_for(&short, 1_000_000);
        cb.push(TxOut {
            value: 1,
            script: script(hub),
        });
        let err = attribute(&idx, &v[3], &cb, &script(hub), CHAIN, p).unwrap_err();
        assert!(matches!(err, AttributionError::Mismatch { .. }), "{err}");
    }

    /// A share the node's answer for could not be read refuses the windows it is
    /// in, by name, and only those: blocks paying other windows are attributed.
    #[test]
    fn an_unreadable_share_refuses_only_its_windows() {
        let hub = 7u8;
        let (mut idx, mut v) = chain(&[1, hub, 2, hub, 3, hub]);
        v[1].payee = vec![];
        idx.insert(v[1].clone());
        let p = WindowParams {
            maturity_skip: 100,
            window_shares: 3,
        };
        let err = window(&idx, &v[3], CHAIN, p).unwrap_err();
        assert_eq!(err, AttributionError::Unreadable(v[1].hash));
        assert!(matches!(
            attribute(&idx, &v[3], &[], &script(hub), CHAIN, p),
            Err(AttributionError::Unreadable(_))
        ));
        // Shares 5, 4 and 3: share 1 is out of reach.
        let paying = NodeShare {
            hash: key("paying"),
            prev: v[5].hash,
            height: 6,
            ..v[5].clone()
        };
        let cb = coinbase_on(&idx, &v[5], p);
        let a = attribute(&idx, &paying, &cb, &script(hub), CHAIN, p).unwrap();
        assert_eq!(a.parts.len(), 2);
    }

    #[test]
    fn a_missing_parent_is_reported() {
        let (mut idx, v) = chain(&[1, 2, 3]);
        idx.shares.remove(&v[1].hash);
        let err = window(&idx, &v[2], CHAIN, WindowParams::default()).unwrap_err();
        assert_eq!(err, AttributionError::Missing(v[1].hash));
    }

    #[test]
    fn split_gives_the_remainder_to_the_last() {
        assert_eq!(split_by_weight(10, &[1, 1, 1]), vec![3, 3, 4]);
        assert_eq!(split_by_weight(7, &[0, 0]), vec![0, 7]);
        assert_eq!(split_by_weight(0, &[]), Vec::<u64>::new());
    }

    #[test]
    fn a_coinbase_with_a_non_window_cut_output_is_refused() {
        let hub = 7u8;
        let (idx, v) = chain(&[1, hub, 2, hub]);
        let p = WindowParams {
            maturity_skip: 100,
            window_shares: 100,
        };
        let paying = NodeShare {
            hash: key("paying"),
            prev: v[3].hash,
            height: 4,
            bits: BITS,
            payee: script(9),
            payees: vec![],
            uncles: vec![],
            btc_hash: key("block"),
            time: 0,
        };
        let mut cb = coinbase_on(&idx, &v[3], p);
        let window_total: u64 = cb.iter().map(|o| o.value).sum();
        cb.push(TxOut {
            value: 50_000,
            script: script(99),
        });
        let err = attribute(&idx, &paying, &cb, &script(hub), CHAIN, p).unwrap_err();
        assert_eq!(
            err,
            AttributionError::UnaccountedSats {
                coinbase: window_total + 50_000,
                window: window_total,
            }
        );
        // Even when the queried hub has no shares in the window (`items.is_empty()`),
        // the check runs first so `attribute_by_tip` also rejects the coinbase.
        let err_other = attribute(&idx, &paying, &cb, &script(55), CHAIN, p).unwrap_err();
        assert_eq!(
            err_other,
            AttributionError::UnaccountedSats {
                coinbase: window_total + 50_000,
                window: window_total,
            }
        );
    }

    #[test]
    fn zero_value_op_return_commitments_attribute_cleanly() {
        let hub = 7u8;
        let (idx, v) = chain(&[1, hub, 2, hub]);
        let p = WindowParams {
            maturity_skip: 100,
            window_shares: 100,
        };
        let paying = NodeShare {
            hash: key("paying"),
            prev: v[3].hash,
            height: 4,
            bits: BITS,
            payee: script(9),
            payees: vec![],
            uncles: vec![],
            btc_hash: key("block"),
            time: 0,
        };
        let mut cb = coinbase_on(&idx, &v[3], p);
        let hub_out = cb.iter().find(|o| o.script == script(hub)).unwrap().value;
        // Witness commitment + HBR1 commitment, both value 0.
        let mut witness = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        witness.extend_from_slice(&[0x11; 32]);
        cb.push(TxOut {
            value: 0,
            script: witness,
        });
        cb.push(TxOut {
            value: 0,
            script: hubledger::btc::commitment_script(&[0x22; 32]),
        });
        let a = attribute(&idx, &paying, &cb, &script(hub), CHAIN, p).unwrap();
        assert_eq!(a.hub_sats, hub_out);
        assert_eq!(a.parts.iter().map(|x| x.1).sum::<u64>(), hub_out);
        assert_eq!(a.parts.len(), 2);
    }

    #[test]
    fn duplicate_outputs_to_same_window_payee_are_refused() {
        let hub = 7u8;
        let (idx, v) = chain(&[1, hub, 2, hub]);
        let p = WindowParams {
            maturity_skip: 100,
            window_shares: 100,
        };
        let paying = NodeShare {
            hash: key("paying"),
            prev: v[3].hash,
            height: 4,
            bits: BITS,
            payee: script(9),
            payees: vec![],
            uncles: vec![],
            btc_hash: key("block"),
            time: 0,
        };
        let mut cb = coinbase_on(&idx, &v[3], p);
        let total: u64 = cb.iter().map(|o| o.value).sum();
        let hub_out = cb.iter_mut().find(|o| o.script == script(hub)).unwrap();
        let half = hub_out.value / 2;
        let rest = hub_out.value - half;
        let hub_val = hub_out.value;
        hub_out.value = half;
        cb.push(TxOut {
            value: rest,
            script: script(hub),
        });
        let err = attribute(&idx, &paying, &cb, &script(hub), CHAIN, p).unwrap_err();
        assert_eq!(
            err,
            AttributionError::UnaccountedSats {
                coinbase: total,
                window: total - hub_val,
            }
        );
    }

    #[test]
    fn coinbase_value_overflow_is_refused() {
        let hub = 7u8;
        let (idx, v) = chain(&[1, hub]);
        let p = WindowParams {
            maturity_skip: 100,
            window_shares: 100,
        };
        let paying = NodeShare {
            hash: key("paying"),
            prev: v[1].hash,
            height: 2,
            bits: BITS,
            payee: script(9),
            payees: vec![],
            uncles: vec![],
            btc_hash: key("block"),
            time: 0,
        };
        let cb = vec![
            TxOut {
                value: u64::MAX,
                script: script(1),
            },
            TxOut {
                value: 1,
                script: script(hub),
            },
        ];
        assert_eq!(
            attribute(&idx, &paying, &cb, &script(hub), CHAIN, p).unwrap_err(),
            AttributionError::CoinbaseOverflow
        );
    }

    /// HIGH-1 regression (dust fold): a share whose payee list sums to `2^32`
    /// with even weight leaves `rest == 0` on its fallback in pre-fold
    /// `weights.total`. When a listed payee folds below `dust_sats` into that
    /// zero-pre-fold-weight fallback, the node-valid coinbase must attribute `Ok`.
    #[test]
    fn dust_fold_into_zero_prefold_weight_fallback_attributes_ok() {
        let (hub, x, y) = (7u8, 10u8, 11u8);
        let (mut idx, mut v) = chain(&[y, hub]);
        v[1].payees = vec![
            Payee {
                script: script(x),
                part: 1 << 31,
            },
            Payee {
                script: script(y),
                part: 1 << 31,
            },
        ];
        idx.insert(v[1].clone());
        let paying = NodeShare {
            hash: key("paying-dust-zero-fb"),
            prev: v[1].hash,
            height: 2,
            bits: BITS,
            payee: script(9),
            payees: vec![],
            uncles: vec![],
            btc_hash: key("block-dust-zero-fb"),
            time: 0,
        };
        let p = WindowParams {
            maturity_skip: 100,
            window_shares: 100,
        };
        // Verify pre-fold weight on `script(hub)` is indeed 0.
        let win: Vec<WindowShare> = window(&idx, &paying, CHAIN, p)
            .unwrap()
            .into_iter()
            .map(|w| w.0)
            .collect();
        let pre = payout::window_weights_by_list(&win);
        assert_eq!(pre.total.get(&script(hub)), Some(&0));
        let limits = Limits::for_chain(CHAIN);
        // Total 2_000 sats: X gets 500 < dust_sats (546) and folds into hub.
        let cb = payee::compute(&win, 2_000, None, None, CHAIN, &limits)
            .unwrap()
            .outputs;
        assert!(cb.iter().all(|o| o.script != script(x)));
        let hub_out = cb.iter().find(|o| o.script == script(hub)).unwrap().value;
        assert_eq!(hub_out, 500);

        let a = attribute(&idx, &paying, &cb, &script(hub), CHAIN, p).unwrap();
        assert_eq!(a.hub_sats, 500);
        assert_eq!(a.parts.len(), 1);
        assert_eq!(a.listed_paid[&v[1].btc_hash], vec![script(y)]);
    }

    /// HIGH-1 regression (`max_outputs` fold): same `2^32`-sum list with even
    /// weight (`rest == 0` on fallback), where folding is triggered by
    /// `max_outputs` while every pre-fold output is well above `dust_sats`.
    #[test]
    fn max_outputs_fold_into_zero_prefold_weight_fallback_attributes_ok() {
        let unique_script = |n: u32| -> Vec<u8> {
            let mut s = vec![0x00, 0x14];
            let h = hubledger::sha256(&n.to_le_bytes());
            s.extend_from_slice(&h[..20]);
            s
        };
        let limits = Limits::for_chain(CHAIN);
        let hub_script = unique_script(0);
        let mut x_script = unique_script(10_001);
        let mut y_script = unique_script(10_002);
        if x_script > y_script {
            std::mem::swap(&mut x_script, &mut y_script);
        }

        // 499 distinct other fallbacks + 1 hub share listing X and Y (501 > 500).
        let other_count = limits.max_outputs - 1;
        let mut idx = ShareIndex::default();
        let mut prev = Key32::default();
        for h in 0..other_count {
            let s = NodeShare {
                hash: key(&format!("max-out-share {h}")),
                prev,
                height: h as u32,
                bits: BITS,
                payee: unique_script((h + 1) as u32),
                payees: vec![],
                uncles: vec![],
                btc_hash: key(&format!("max-out-btc {h}")),
                time: 0,
            };
            prev = s.hash;
            idx.insert(s);
        }
        let hub_share = NodeShare {
            hash: key("max-out-hub-share"),
            prev,
            height: other_count as u32,
            bits: BITS,
            payee: hub_script.clone(),
            payees: vec![
                Payee {
                    script: x_script.clone(),
                    part: 1 << 31,
                },
                Payee {
                    script: y_script.clone(),
                    part: 1 << 31,
                },
            ],
            uncles: vec![],
            btc_hash: key("max-out-hub-btc"),
            time: 0,
        };
        prev = hub_share.hash;
        let hub_btc_hash = hub_share.btc_hash;
        idx.insert(hub_share);
        let paying = NodeShare {
            hash: key("max-out-paying"),
            prev,
            height: (other_count + 1) as u32,
            bits: BITS,
            payee: unique_script(99_999),
            payees: vec![],
            uncles: vec![],
            btc_hash: key("max-out-block"),
            time: 0,
        };
        let p = WindowParams {
            maturity_skip: 1_000,
            window_shares: 1_000,
        };
        let win: Vec<WindowShare> = window(&idx, &paying, CHAIN, p)
            .unwrap()
            .into_iter()
            .map(|w| w.0)
            .collect();
        let pre = payout::window_weights_by_list(&win);
        assert_eq!(pre.total.get(&hub_script), Some(&0));

        let total = 50_000_000_000u64;
        let pre_out = payout::pay(&pre.total, total, None, None, CHAIN).unwrap();
        assert_eq!(pre_out.outputs.len(), limits.max_outputs + 1);
        assert!(
            pre_out.outputs.iter().all(|o| o.value >= limits.dust_sats),
            "folding must be triggered by max_outputs, not dust"
        );
        let cb = payee::compute(&win, total, None, None, CHAIN, &limits)
            .unwrap()
            .outputs;
        let hub_out = cb.iter().find(|o| o.script == hub_script).unwrap().value;
        assert!(hub_out >= limits.dust_sats);
        assert!(cb.iter().all(|o| o.script != x_script) || cb.iter().all(|o| o.script != y_script));

        let a = attribute(&idx, &paying, &cb, &hub_script, CHAIN, p).unwrap();
        assert_eq!(a.hub_sats, hub_out);
        assert_eq!(a.parts.len(), 1);
        assert_eq!(a.parts[0].0, hub_btc_hash);
    }
}
