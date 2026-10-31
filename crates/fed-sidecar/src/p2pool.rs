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

use crate::payee::{self, Limits, Payee};
use crate::payout::{self, PayoutError, Uncle, WindowShare};
use hubledger::btc::TxOut;
use hubledger::target::p2pool_difficulty;
use hubledger::Key32;
use primitive_types::U256;
use std::collections::{BTreeMap, HashMap};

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

/// One sharechain share as the node's API reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeShare {
    /// Share block hash, internal byte order.
    pub hash: Key32,
    pub prev: Key32,
    pub height: u32,
    /// Share target, compact.
    pub bits: u32,
    /// Script of `miner_bitcoin_address`, the payee (the list's fallback).
    pub payee: Vec<u8>,
    /// The share's payee list (TDR 05), empty for a share without one.
    pub payees: Vec<Payee>,
    pub uncles: Vec<Key32>,
    /// Hash of the share's Bitcoin header: the block hash when it met the
    /// network target, and the hub-share hash when a hub mined it.
    pub btc_hash: Key32,
}

/// Shares by hash and by Bitcoin header hash.
#[derive(Debug, Default)]
pub struct ShareIndex {
    shares: HashMap<Key32, NodeShare>,
    by_btc: HashMap<Key32, Key32>,
}

impl ShareIndex {
    pub fn insert(&mut self, s: NodeShare) {
        self.by_btc.insert(s.btc_hash, s.hash);
        self.shares.insert(s.hash, s);
    }

    pub fn get(&self, hash: &Key32) -> Option<&NodeShare> {
        self.shares.get(hash)
    }

    /// The share whose Bitcoin header hashes to `btc_hash`.
    pub fn by_btc_hash(&self, btc_hash: &Key32) -> Option<&NodeShare> {
        self.by_btc.get(btc_hash).and_then(|h| self.shares.get(h))
    }

    pub fn len(&self) -> usize {
        self.shares.len()
    }

    pub fn is_empty(&self) -> bool {
        self.shares.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttributionError {
    #[error("share {} is not indexed", .0.short())]
    Missing(Key32),
    #[error("payee {script}: coinbase pays {found:?}, the rebuilt window {expected}")]
    Mismatch {
        script: String,
        expected: u64,
        found: Option<u64>,
    },
    #[error("the coinbase pays the hub, but no hub share is in the window")]
    NotInWindow,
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
}

/// The shares the coinbase of `paying` pays, newest first, as the payout rule
/// sees them, with each share's Bitcoin header hash and its uncles' hashes.
pub fn window(
    index: &ShareIndex,
    paying: &NodeShare,
    chain: &str,
    p: WindowParams,
) -> Result<Vec<(WindowShare, Key32, Vec<Key32>)>, AttributionError> {
    if paying.height == 0 {
        return Ok(Vec::new());
    }
    let skip = p
        .maturity_skip
        .saturating_sub(1)
        .min(paying.height.saturating_sub(p.maturity_skip));
    let mut out = Vec::new();
    let mut seen = 0u32;
    let mut at = paying.prev;
    while out.len() < p.window_shares as usize {
        let s = index.get(&at).ok_or(AttributionError::Missing(at))?;
        if seen >= skip {
            let mut uncles = Vec::with_capacity(s.uncles.len());
            let mut uncle_hashes = Vec::with_capacity(s.uncles.len());
            for u in &s.uncles {
                let us = index.get(u).ok_or(AttributionError::Missing(*u))?;
                uncles.push(Uncle {
                    payees: us.payees.clone(),
                    script: us.payee.clone(),
                    difficulty: p2pool_difficulty(us.bits, chain),
                });
                uncle_hashes.push(us.btc_hash);
            }
            out.push((
                WindowShare {
                    payees: s.payees.clone(),
                    script: s.payee.clone(),
                    difficulty: p2pool_difficulty(s.bits, chain),
                    uncles,
                },
                s.btc_hash,
                uncle_hashes,
            ));
        }
        seen += 1;
        if s.height == 0 {
            break;
        }
        at = s.prev;
    }
    Ok(out)
}

/// Split `total` by `weights`: `floor(total · w / W)` each, the last the rest.
/// Zero total weight pays everything to the last entry.
pub fn split_by_weight(total: u64, weights: &[u128]) -> Vec<u64> {
    let sum = weights.iter().fold(0u128, |a, w| a.saturating_add(*w));
    let mut out = Vec::with_capacity(weights.len());
    let mut paid = 0u64;
    for (i, w) in weights.iter().enumerate() {
        let v = if i + 1 == weights.len() {
            total - paid
        } else if sum == 0 {
            0
        } else {
            (U256::from(total) * U256::from(*w) / U256::from(sum)).low_u64()
        };
        paid += v;
        out.push(v);
    }
    out
}

/// Attribute the block whose paying share is `paying` and whose coinbase pays
/// `coinbase` to the hub's shares in its window.
///
/// Every window payee's output must equal what the payout rule gives it from
/// the payees' total, or the rebuilt window is not the one the node paid and
/// nothing is attributed. Outputs to other scripts (cuts, commitments) are not
/// checked.
pub fn attribute(
    index: &ShareIndex,
    paying: &NodeShare,
    coinbase: &[TxOut],
    hub_script: &[u8],
    chain: &str,
    p: WindowParams,
) -> Result<Attribution, AttributionError> {
    let win = window(index, paying, chain, p)?;
    let shares: Vec<WindowShare> = win.iter().map(|w| w.0.clone()).collect();
    let weights = payout::window_weights(&shares);
    let paid_to = |script: &[u8]| -> Option<u64> {
        let mut v = coinbase.iter().filter(|o| o.script == script);
        let first = v.next()?.value;
        // Two outputs to one payee: not a P2Poolv2 split.
        v.next().map_or(Some(first), |_| None)
    };
    // Folded scripts have no output, so this is still the whole amount paid.
    let mut remaining = 0u64;
    for (script, w) in &weights {
        if *w > 0 {
            remaining = remaining.saturating_add(paid_to(script).unwrap_or(0));
        }
    }
    let hub_sats = coinbase
        .iter()
        .filter(|o| o.script == hub_script)
        .map(|o| o.value)
        .sum();

    // The hub's shares and uncles: whole weight and list.
    let mut items: BTreeMap<Key32, (u128, Vec<Payee>)> = BTreeMap::new();
    for (s, btc_hash, uncle_hashes) in &win {
        if s.script == hub_script {
            let bonus = s
                .uncles
                .iter()
                .fold(0u128, |a, u| a.saturating_add(u.difficulty));
            let e = items.entry(*btc_hash).or_default();
            e.0 =
                e.0.saturating_add(s.difficulty.saturating_mul(10).saturating_add(bonus));
            e.1 = s.payees.clone();
        }
        for (u, h) in s.uncles.iter().zip(uncle_hashes) {
            if u.script == hub_script {
                let e = items.entry(*h).or_default();
                e.0 = e.0.saturating_add(u.difficulty.saturating_mul(9));
                e.1 = u.payees.clone();
            }
        }
    }
    if items.is_empty() {
        return if hub_sats == 0 {
            Ok(Attribution {
                hub_sats,
                parts: vec![],
                listed_paid: BTreeMap::new(),
            })
        } else {
            Err(AttributionError::NotInWindow)
        };
    }
    let limits = Limits::for_chain(chain);
    let (expected, folded) =
        payee::compute_with_weights(&shares, remaining, None, None, chain, &limits)?;
    for o in &expected.outputs {
        let found = paid_to(&o.script);
        if found != Some(o.value) {
            return Err(AttributionError::Mismatch {
                script: hex::encode(&o.script),
                expected: o.value,
                found,
            });
        }
    }

    // What the coinbase paid through the hub.
    let mut through_hub = hub_sats;
    for o in &expected.outputs {
        if o.script == hub_script {
            continue;
        }
        let via = folded
            .via
            .get(&o.script)
            .and_then(|v| v.get(hub_script))
            .copied()
            .unwrap_or(0);
        let total = folded.total.get(&o.script).copied().unwrap_or(0);
        if via > 0 && total > 0 {
            let x = U256::from(o.value) * U256::from(via) / U256::from(total);
            through_hub = through_hub.saturating_add(x.low_u64());
        }
    }
    let ws: Vec<u128> = items.values().map(|i| i.0).collect();
    let parts = items
        .keys()
        .copied()
        .zip(split_by_weight(through_hub, &ws))
        .collect();
    let mut listed_paid = BTreeMap::new();
    for (hash, (_, list)) in &items {
        let mut paid: Vec<Vec<u8>> = list
            .iter()
            .filter(|p| paid_to(&p.script).is_some())
            .map(|p| p.script.clone())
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
