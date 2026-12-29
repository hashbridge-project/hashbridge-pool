//! ADR-005 step 3: pay federated blocks from the hub's P2Poolv2 node.
//!
//! The loop indexes the node's sharechain ([`NodeApi`]) and scans the Bitcoin
//! chain for coinbases that pay the hub's script. For each such block it finds
//! the paying share by Bitcoin header hash, rebuilds the window and splits the
//! hub's output across its shares ([`fed_sidecar::p2pool::attribute`]). Once the
//! block reaches coinbase maturity and is still in the main chain, the parts go
//! to [`Engine::start_node_payout`](crate::Engine::start_node_payout). HTTP and RPC calls
//! run outside the engine lock, so each pass is made in one view of the node's share chain
//! ([`Engine::node_view`](crate::Engine::node_view)): if the hub leaves the node meanwhile,
//! nothing decided in it is entered, and the blocks are decided again when it is back.
//!
//! A Bitcoin reorganisation can put a block that pays the hub at a height the watcher has
//! read already. It keeps the hashes of the heights it read, as deep as coinbase maturity,
//! sees at each pass whether the chain still has the newest, and if not reads again from
//! where the chains part.
//!
//! Only the scan position is kept (`hub_meta.fedwatch_scan_from`, and the newest block read,
//! `fedwatch_scanned`): a restart scans again from the oldest block it was still waiting
//! on, payouts the engine already recorded are skipped, a chain that changed while the hub
//! was down is read again as deep as maturity, and on a pruned node it starts no lower than
//! the oldest block the node holds. A node that prunes past a height the watcher has yet to
//! read, while it runs, is said once and skipped too.
//!
//! A block is decided at maturity from the share chain as it is then. If the chain then
//! changes under it, as when a partition that outlasted maturity ends on the other side's
//! branch, the blocks found since are decided again, and those that pay other hub-shares
//! now are corrected ([`Engine::start_reattribution`](crate::Engine::start_reattribution)):
//! what an auditor reads later is the chain as it ends up.
//!
//! The index keeps the shares a window to come can need ([`ShareIndex::trim`]) and those of
//! the blocks still waiting, and reads older ones again when a block needs them.

use crate::chain::ChainBackend;
use crate::p2pool_api::NodeApi;
use crate::store::UndecidedAt;
use crate::SharedEngine;
use anyhow::Result;
use fed_sidecar::p2pool::{
    attribute, attribute_no_share, Attribution, NoShareBlock, NodeShare, ShareIndex, WindowParams,
};
use fed_sidecar::payee::Limits;
use hubledger::btc::TxOut;
use hubledger::Key32;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

/// A block's tip can be up to 600 s older than the block, and a block's time a minute off
/// the shares': blocks found this long before the change are decided again too.
const REDECIDE_MARGIN_S: u32 = 660;

/// A restart starts a new index, which cannot see a change that happened before it: on its
/// first sync the watcher decides again the blocks paid in the last day, the newest so many.
const RESTART_RECHECK_MS: u64 = 86_400_000;
const RESTART_RECHECK_MAX: usize = 500;

/// Undecided hub-shares looked up per hold of the engine's lock, and such pages per pass. The
/// next pass goes on from there, and starts over after the last.
const UNDECIDED_PAGE: usize = 250;
const UNDECIDED_PAGES: usize = 4;
/// Of those decided, entered per hold of the lock, in one transaction.
const SETTLE_STEP: usize = 32;

/// Blocks decided again per pass, so that new payouts are not kept waiting behind them.
const REDO_PER_STEP: usize = 32;

/// What the share chain says a matured block paid, as far as it can now.
enum Decision {
    Paid(Attribution),
    /// Not yet: the chain has not gone far enough past a block with no share.
    Wait,
    /// Nothing on the chain explains it.
    Unexplained,
    /// The window would not rebuild; said once, and tried again.
    Failed,
}

#[derive(Debug, Clone)]
pub struct FedWatchCfg {
    /// The node's API, `host:port` or a URL.
    pub api_url: String,
    pub api_user: Option<String>,
    pub api_password: Option<String>,
    pub params: WindowParams,
    pub poll_ms: u64,
}

/// A block that pays the hub, waiting for maturity.
#[derive(Debug, Clone)]
struct Pending {
    hash: Key32,
    coinbase: Vec<TxOut>,
}

/// Snapshots split per hold of the engine's lock, at a millisecond or two each.
const SPLIT_STEP: usize = 32;

pub struct Watch {
    cfg: FedWatchCfg,
    api: NodeApi,
    index: ShareIndex,
    synced: Option<u32>,
    /// The lowest share height indexed.
    indexed_from: u32,
    /// Next Bitcoin height to scan.
    next_height: Option<u32>,
    /// Hashes of the newest heights scanned, coinbase maturity deep: where the chain no
    /// longer has them, a reorganisation is read again.
    scanned: BTreeMap<u32, Key32>,
    pending: BTreeMap<u32, Pending>,
    /// Paid blocks to decide again, the share chain having changed under them.
    redo: BTreeMap<u32, Key32>,
    /// Of the current round of those: blocks corrected, and the sats credited anew.
    redone: (usize, u64),
    /// The scan position last written for a restart to resume from.
    saved: Option<(u32, Option<(u32, Key32)>)>,
    /// Blocks already alerted on, so a persistent problem alerts once.
    warned: HashSet<Key32>,
    /// The lowest share each block still to be decided needs, once that is known.
    needs: HashMap<Key32, u32>,
    /// Blocks that could not be decided for so long that the index let their windows go:
    /// tried again when the hub restarts.
    shelved: HashSet<Key32>,
    /// Where the next page of undecided hub-shares starts.
    undecided_after: Option<UndecidedAt>,
    /// Hub-shares sent no later than this many ms are out of the share chain's reach, and so
    /// were they when the Bitcoin chain was at this height.
    passing: Option<(u64, u32)>,
    /// Those sent no later than this are refused if the share chain does not have them.
    passed_ms: Option<u64>,
}

impl Watch {
    /// `limits` are the share chain's ([`Engine::limits`](crate::Engine::limits)).
    pub fn new(cfg: FedWatchCfg, chain: &str, limits: Limits) -> Self {
        let api = NodeApi::new(
            &cfg.api_url,
            cfg.api_user.as_deref(),
            cfg.api_password.as_deref(),
            chain,
        )
        .with_limits(limits);
        Self {
            cfg,
            api,
            index: ShareIndex::default(),
            synced: None,
            indexed_from: 0,
            next_height: None,
            scanned: BTreeMap::new(),
            pending: BTreeMap::new(),
            redo: BTreeMap::new(),
            redone: (0, 0),
            saved: None,
            warned: HashSet::new(),
            needs: HashMap::new(),
            shelved: HashSet::new(),
            undecided_after: None,
            passing: None,
            passed_ms: None,
        }
    }

    /// Blocks seen paying the hub and not yet paid out.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    fn warn(&mut self, engine: &SharedEngine, block: Key32, msg: String) {
        if self.warned.insert(block) {
            engine.lock().unwrap().alert(msg);
        }
    }

    /// Decide the hub-shares the node had, or may have had, and gave no verdict on, by the Bitcoin
    /// header hash that is a hub-share's key and an indexed share's [`NodeShare::btc_hash`]:
    /// accepted once the share is on the chain, itself or as an uncle, and refused once the chain
    /// has gone a window's depth past the time it was sent without it.
    ///
    /// Refused, a hub-share no longer says where the Bitcoin chain is to be read from
    /// ([`Engine::first_hub_share_height`](crate::Engine::first_hub_share_height)). So every
    /// block it could have been paid by is read and decided first: those up to `tip`, the
    /// Bitcoin height at which it was first found out of reach.
    fn settle_undecided(&mut self, engine: &SharedEngine, view: u64, tip: u32) -> Result<()> {
        let unsettled = self.pending.keys().next().copied().or(self.next_height);
        if let Some((ms, at)) = self.passing {
            if unsettled.is_some_and(|h| h > at) {
                self.passed_ms = self.passed_ms.max(Some(ms));
                self.passing = None;
            }
        }
        let mut out_of_reach = None;
        for _ in 0..UNDECIDED_PAGES {
            let (rows, next) = engine
                .lock()
                .unwrap()
                .undecided_hub_shares(self.undecided_after, UNDECIDED_PAGE)?;
            let mut decided = Vec::new();
            for r in rows {
                if self.index.on_chain_by_btc_hash(&r.share_hash).is_some() {
                    decided.push((r.share_hash, true));
                } else if self.is_out_of_reach(r.sent_ms) {
                    if self.passed_ms >= Some(r.sent_ms) {
                        decided.push((r.share_hash, false));
                    } else {
                        out_of_reach = out_of_reach.max(Some(r.sent_ms));
                    }
                }
            }
            for step in decided.chunks(SETTLE_STEP) {
                let mut e = engine.lock().unwrap();
                e.check_view(Some(view))?;
                e.settle_undecided(step);
            }
            self.undecided_after = next;
            if next.is_none() {
                break;
            }
        }
        if self.passing.is_none() {
            self.passing = out_of_reach.map(|ms| (ms, tip));
        }
        Ok(())
    }

    /// Whether the share chain is a window's depth past where a share sent at `sent_ms` would
    /// be: no block to come can pay it.
    fn is_out_of_reach(&self, sent_ms: u64) -> bool {
        let Some(tip) = self.synced else {
            return false;
        };
        let by = u32::try_from(sent_ms / 1000).unwrap_or(u32::MAX);
        match self
            .index
            .height_at_time(by.saturating_add(REDECIDE_MARGIN_S))
        {
            Some(at) => tip.saturating_sub(self.cfg.params.depth()) > at,
            // Older than all that is indexed, which is a window's depth or the whole chain.
            None => self.indexed_from > 0,
        }
    }

    /// One pass: sync the sharechain, scan new blocks, pay matured ones.
    ///
    /// Nothing while the node is on a branch of the share chain the federation has left
    /// (B6), or keeps other rules: its windows are not what an auditor will read. The pass
    /// after it is well takes up where this one was.
    pub fn step(&mut self, engine: &SharedEngine) -> Result<()> {
        let Some(view) = engine.lock().unwrap().node_view() else {
            return Ok(());
        };
        let (chain, hub_script, chain_name, maturity, first_height, standalone, resume) = {
            let e = engine.lock().unwrap();
            let first = e.first_hub_share_height();
            let standalone: HashSet<Key32> = e
                .state
                .standalone_blocks
                .iter()
                .map(|b| b.block_hash)
                .collect();
            let resume = match self.next_height {
                Some(_) => None,
                None => Some((e.fedwatch_scan_from(), e.fedwatch_scanned())),
            };
            (
                e.chain(),
                e.payout_script().to_vec(),
                e.cfg.network.chain.clone(),
                e.cfg.wallet.coinbase_maturity,
                first,
                standalone,
                resume,
            )
        };
        // As deep as a block that pays the hub waits to be paid: a reorganisation that
        // brings one in where another was read is no deeper, or it would be paid already.
        let depth_kept = maturity.max(1) + 1;
        // No hub-share accepted yet: no federated block can owe the hub anything.
        let Some(first_height) = first_height else {
            return Ok(());
        };

        // The whole window of the oldest block still to pay must be indexed. On a
        // first sync that is the chain back to the window's depth below the tip.
        let depth = self.cfg.params.depth();
        let from = match (self.synced, self.api.tip()?) {
            (_, None) => return Ok(()),
            (Some(_), Some(tip)) if tip >= self.indexed_from => self.indexed_from,
            // Shorter than what is indexed is deep: another chain, read from its start.
            (_, Some(tip)) => {
                self.index = ShareIndex::default();
                self.synced = None;
                tip.saturating_sub(depth)
            }
        };
        if let Some(tip) = self.api.sync(&mut self.index, self.synced, from)? {
            if self.synced.is_none() {
                self.indexed_from = from;
                let e = engine.lock().unwrap();
                let since = e.now().saturating_sub(RESTART_RECHECK_MS);
                let mut paid = e.federated_payouts_since(since);
                drop(e);
                paid.sort_unstable();
                let skip = paid.len().saturating_sub(RESTART_RECHECK_MAX);
                self.redo.extend(paid.into_iter().skip(skip));
            }
            self.synced = Some(tip);
        }
        if let Some(from) = self.index.take_reorg() {
            let since_ms = u64::from(from.saturating_sub(REDECIDE_MARGIN_S)) * 1000;
            let paid = engine.lock().unwrap().federated_payouts_since(since_ms);
            self.redo.extend(paid);
        }

        let (tip, tip_hash) = chain.tip()?;
        let tip_hash = Key32(tip_hash);
        let mut h = match (self.next_height, resume) {
            (Some(next), _) => match self.fork_point(&*chain, tip, tip_hash)? {
                Some(from) => {
                    tracing::warn!(
                        from,
                        "the chain left blocks the block watcher read: reading them again"
                    );
                    self.scanned.retain(|height, _| *height < from);
                    self.pending.retain(|height, _| *height < from);
                    from
                }
                None => next,
            },
            // After a start: where the last run had settled everything below, not the
            // first hub-share, which on a long-running hub is far back.
            (None, resume) => {
                let (saved, last) = resume.unwrap_or_default();
                let settled = saved.unwrap_or(first_height).max(first_height);
                let mut from = settled;
                // The chain changed while the hub was down: what it read last is gone, and
                // a block paying the hub may now be where it read another.
                if let Some((height, hash)) = last {
                    if chain.header_at(height)?.map(|x| Key32(x.hash)) != Some(hash) {
                        from = from
                            .min((height + 1).saturating_sub(depth_kept))
                            .max(first_height);
                        tracing::warn!(
                            from,
                            "the chain changed while the hub was down: reading it again"
                        );
                    }
                }
                // A pruned node holds no block below its prune height, and asking for one
                // fails every pass: start there, and say once what could not be read.
                match chain.prune_height()? {
                    Some(low) if from < low => {
                        if settled < low {
                            Self::pruned_alert(engine, settled, low);
                        }
                        low
                    }
                    _ => from,
                }
            }
        };
        let pass_from = h;
        while h <= tip {
            let (hash, outs) = match chain.coinbase_at(h) {
                Ok(Some(b)) => b,
                Ok(None) => break,
                // Pruned from under the watcher, as when the node's API was down longer
                // than the node keeps blocks: skipped, and said.
                Err(e) => match chain.prune_height()? {
                    Some(low) if h < low => {
                        Self::pruned_alert(engine, h, low);
                        h = low;
                        continue;
                    }
                    _ => return Err(e),
                },
            };
            let hash = Key32(hash);
            if outs.iter().any(|o| o.script == hub_script && o.value > 0)
                && !standalone.contains(&hash)
            {
                self.pending.insert(
                    h,
                    Pending {
                        hash,
                        coinbase: outs,
                    },
                );
            }
            self.scanned.insert(h, hash);
            h += 1;
        }
        // Read across a reorganisation: what was read is not one chain. Read it again.
        if h > tip && h > pass_from && self.scanned.get(&tip) != Some(&tip_hash) {
            self.scanned.retain(|height, _| *height < pass_from);
            self.pending.retain(|height, _| *height < pass_from);
            h = pass_from;
        }
        while self.scanned.len() > depth_kept as usize {
            self.scanned.pop_first();
        }
        self.next_height = Some(h);
        self.settle_undecided(engine, view, tip)?;

        // Said before any is decided: deciding one can fail, and the wallet spends it meanwhile.
        self.note_undecided(engine, &hub_script);
        let heights: Vec<u32> = self.pending.keys().copied().collect();
        for height in heights {
            let p = self.pending[&height].clone();
            // Paid already, or a block the hub found on its own template (a
            // standalone or upstream-path block it recorded after this pass
            // read its list).
            let done = {
                let e = engine.lock().unwrap();
                e.check_view(Some(view))?;
                e.window_paid(&p.hash) || e.own_block(&p.hash)
            };
            if done {
                self.pending.remove(&height);
                continue;
            }
            if tip < height + maturity || self.shelved.contains(&p.hash) {
                continue;
            }
            // Its header says whether it is still there, and a pruned node keeps every
            // header: the coinbase was read when the block was.
            match chain.header_at(height)? {
                Some(hd) if Key32(hd.hash) == p.hash => {}
                _ => {
                    tracing::warn!(block = %p.hash.short(), height, "federated block left the chain");
                    self.pending.remove(&height);
                    continue;
                }
            }
            // Decided at maturity, from the chain as it is then: what an auditor will read.
            let att = match self.decide(engine, &*chain, &hub_script, &chain_name, height, &p)? {
                Decision::Paid(att) => att,
                Decision::Wait | Decision::Failed => continue,
                Decision::Unexplained => {
                    let sats: u64 = p
                        .coinbase
                        .iter()
                        .filter(|o| o.script == hub_script)
                        .map(|o| o.value)
                        .sum();
                    let mut e = engine.lock().unwrap();
                    e.check_view(Some(view))?;
                    e.metrics.node_unattributed_sats += sats;
                    e.alert(format!(
                        "block {} at {height} paid the hub {sats} sats, and it has no share \
                         from before it: nothing says whose work it was",
                        p.hash.short()
                    ));
                    drop(e);
                    self.pending.remove(&height);
                    continue;
                }
            };
            tracing::info!(block = %p.hash.short(), height, sats = att.hub_sats, shares = att.parts.len(), folded = att.fold.folded_scripts, dropped = att.fold.dropped_scripts, "federated block attributed");
            // The lock goes between steps: miners should not wait on a block's split.
            let split = engine
                .lock()
                .unwrap()
                .start_node_payout(view, p.hash, height, &att)?;
            if let Some(mut split) = split {
                while engine.lock().unwrap().payout_step(&mut split, SPLIT_STEP) {}
                engine.lock().unwrap().finish_payout(split)?;
            }
            self.pending.remove(&height);
        }

        // Paid blocks whose chain changed: decided again, and corrected where they pay
        // other hub-shares now. One whose answer is gone keeps the one it had, and so does
        // one the node has pruned.
        if !self.redo.is_empty() {
            if let Some(low) = chain.prune_height()? {
                self.redo.retain(|height, _| *height >= low);
            }
        }
        let redo: Vec<(u32, Key32)> = self
            .redo
            .iter()
            .take(REDO_PER_STEP)
            .map(|(h, k)| (*h, *k))
            .collect();
        for (height, hash) in redo {
            let coinbase = match chain.coinbase_at(height) {
                Ok(Some((h, outs))) if Key32(h) == hash => outs,
                Ok(_) => {
                    self.redo.remove(&height);
                    continue;
                }
                // Pruned since, or the node did not answer: the next pass sees which.
                Err(e) => {
                    tracing::warn!(block = %hash.short(), height, "deciding a block again: {e:#}");
                    break;
                }
            };
            let p = Pending { hash, coinbase };
            let decided = self.decide(engine, &*chain, &hub_script, &chain_name, height, &p)?;
            engine.lock().unwrap().check_view(Some(view))?;
            let att = match decided {
                Decision::Paid(att) => att,
                Decision::Wait => continue,
                Decision::Unexplained | Decision::Failed => {
                    self.redo.remove(&height);
                    continue;
                }
            };
            let split = engine
                .lock()
                .unwrap()
                .start_reattribution(view, hash, height, &att)?;
            if let Some(mut split) = split {
                while engine.lock().unwrap().payout_step(&mut split, SPLIT_STEP) {}
                let credited = engine.lock().unwrap().finish_reattribution(split)?;
                self.redone.0 += 1;
                self.redone.1 += credited;
            }
            self.redo.remove(&height);
        }
        if self.redo.is_empty() && self.redone.0 > 0 {
            let (blocks, sats) = std::mem::take(&mut self.redone);
            engine.lock().unwrap().alert(format!(
                "the share chain changed under {blocks} paid blocks: decided again, they credit \
                 {sats} sats anew, and what they credited before is taken back"
            ));
        }

        // Everything below the oldest block still waiting is settled: a restart resumes there,
        // and further back if the block read last is no longer on the chain.
        if let Some(next) = self.next_height {
            let from = self.pending.keys().next().copied().unwrap_or(next);
            let last = self.scanned.last_key_value().map(|(h, k)| (*h, *k));
            if self.saved != Some((from, last)) {
                engine.lock().unwrap().set_fedwatch_position(from, last);
                self.saved = Some((from, last));
            }
        }
        self.note_undecided(engine, &hub_script);
        self.trim(engine);
        Ok(())
    }

    /// Tell the engine which blocks paid the hub and are not split yet.
    fn note_undecided(&self, engine: &SharedEngine, hub_script: &[u8]) {
        let blocks = self
            .pending
            .iter()
            .map(|(height, p)| {
                let ours = p.coinbase.iter().filter(|o| o.script == hub_script);
                let sats = ours.fold(0u64, |n, o| n.saturating_add(o.value));
                (*height, p.hash, sats)
            })
            .collect();
        engine.lock().unwrap().set_undecided(blocks);
    }

    /// Let go of the shares no block needs any more. One that is still not decided when its
    /// window is twice as deep as the index otherwise goes would hold it open for good.
    fn trim(&mut self, engine: &SharedEngine) {
        let waiting: HashMap<Key32, u32> = self
            .pending
            .iter()
            .map(|(height, p)| (p.hash, *height))
            .chain(self.redo.iter().map(|(height, hash)| (*hash, *height)))
            .collect();
        self.needs.retain(|hash, _| waiting.contains_key(hash));
        self.shelved.retain(|hash| waiting.contains_key(hash));
        let deepest = self
            .synced
            .map_or(0, |tip| tip.saturating_sub(2 * self.cfg.params.kept()));
        let too_deep: Vec<Key32> = self
            .needs
            .iter()
            .filter(|(_, lowest)| **lowest < deepest)
            .map(|(hash, _)| *hash)
            .collect();
        for hash in too_deep {
            self.needs.remove(&hash);
            self.shelved.insert(hash);
            engine.lock().unwrap().alert(format!(
                "block {} at {} paid the hub and could not be attributed since: its window is \
                 let go, and it is tried again when the hub restarts",
                hash.short(),
                waiting[&hash]
            ));
        }
        let wanted = self.needs.values().min().copied();
        let params = self.cfg.params;
        if self.index.trim(&mut self.indexed_from, params, wanted) {
            tracing::info!(
                from = self.indexed_from,
                shares = self.index.len(),
                scripts = self.index.scripts_len(),
                "share index trimmed"
            );
        }
    }

    /// Where the chain parted from what this watcher read, if it has: the first height to
    /// read again. A block's hash commits to every block under it, so the newest height
    /// read still holding the block read means nothing under it changed either.
    fn fork_point(
        &self,
        chain: &dyn ChainBackend,
        tip: u32,
        tip_hash: Key32,
    ) -> Result<Option<u32>> {
        let at = |height: u32| -> Result<Option<Key32>> {
            if height == tip {
                return Ok(Some(tip_hash));
            }
            Ok(chain.header_at(height)?.map(|x| Key32(x.hash)))
        };
        let Some((&newest, &hash)) = self.scanned.last_key_value() else {
            return Ok(None);
        };
        if at(newest)? == Some(hash) {
            return Ok(None);
        }
        for (&height, &hash) in self.scanned.iter().rev().skip(1) {
            if at(height)? == Some(hash) {
                return Ok(Some(height + 1));
            }
        }
        // Deeper than the hashes kept: all of them again.
        Ok(self.scanned.keys().next().copied())
    }

    /// Blocks `from` to `low - 1` are pruned and were not read: one of them that paid the
    /// hub, and was not paid before, stays unpaid.
    fn pruned_alert(engine: &SharedEngine, from: u32, low: u32) {
        engine.lock().unwrap().alert(format!(
            "blocks {from} to {} are pruned from the node, so the block watcher could not \
             read them: one that paid the hub and was not paid before stays unpaid",
            low - 1
        ));
    }

    /// What the share chain now says block `p`, matured at `height`, paid. A share that has
    /// left the chain, as the block's own may have, decides nothing.
    fn decide(
        &mut self,
        engine: &SharedEngine,
        chain: &dyn ChainBackend,
        hub_script: &[u8],
        chain_name: &str,
        height: u32,
        p: &Pending,
    ) -> Result<Decision> {
        if let Some(paying) = self.index.on_chain_by_btc_hash(&p.hash).cloned() {
            return self.decide_share(engine, hub_script, chain_name, height, p, &paying);
        }
        // No share: found below the share target, by this hub or another, or on a branch
        // that lost. Wait until the chain has gone past it, so the tips around it are
        // indexed.
        let Some(time) = chain.header_at(height)?.map(|h| h.facts.time) else {
            return Ok(Decision::Wait);
        };
        if !self.index.is_past(time) {
            return Ok(Decision::Wait);
        }
        let depth = self.cfg.params.depth();
        let had = self.indexed_from;
        self.api
            .index_to_time(&mut self.index, &mut self.indexed_from, time, depth)?;
        if let Some(tip) = self.index.height_at_time(time) {
            self.needs.insert(p.hash, tip.saturating_sub(depth));
        }
        // Or its share was deeper than the index went.
        if self.indexed_from < had {
            if let Some(paying) = self.index.on_chain_by_btc_hash(&p.hash).cloned() {
                return self.decide_share(engine, hub_script, chain_name, height, p, &paying);
            }
        }
        let own = engine.lock().unwrap().hub_share_seq(&p.hash).is_some();
        Ok(attribute_no_share(
            &self.index,
            NoShareBlock {
                hash: p.hash,
                time,
                own,
                coinbase: &p.coinbase,
            },
            hub_script,
            chain_name,
            self.cfg.params,
        )
        .map_or(Decision::Unexplained, Decision::Paid))
    }

    /// [`Self::decide`], for a block whose share `paying` is on the chain.
    fn decide_share(
        &mut self,
        engine: &SharedEngine,
        hub_script: &[u8],
        chain_name: &str,
        height: u32,
        p: &Pending,
        paying: &NodeShare,
    ) -> Result<Decision> {
        let params = self.cfg.params;
        let lowest = paying.height.saturating_sub(params.depth());
        self.needs.insert(p.hash, lowest);
        self.api
            .index_range_down(&mut self.index, &mut self.indexed_from, lowest)?;
        Ok(
            match attribute(
                &self.index,
                paying,
                &p.coinbase,
                hub_script,
                chain_name,
                params,
            ) {
                Ok(a) => Decision::Paid(a),
                Err(e) => {
                    self.warn(
                        engine,
                        p.hash,
                        format!(
                            "block {} at {height}: window not attributed: {e}",
                            p.hash.short()
                        ),
                    );
                    Decision::Failed
                }
            },
        )
    }
}

/// Run the watcher until the process ends.
pub async fn run(engine: SharedEngine, cfg: FedWatchCfg) {
    let (chain, limits) = {
        let e = engine.lock().unwrap();
        (e.cfg.network.chain.clone(), e.limits())
    };
    let poll = Duration::from_millis(cfg.poll_ms.max(100));
    let mut wait = poll;
    let mut watch = Some(Watch::new(cfg.clone(), &chain, limits));
    loop {
        let e = engine.clone();
        let mut w = watch.take().unwrap();
        let step = tokio::task::spawn_blocking(move || {
            let r = w.step(&e);
            (w, r)
        })
        .await;
        match step {
            Ok((w, r)) => {
                if let Err(err) = r {
                    tracing::warn!("fedwatch: {err:#}");
                }
                watch = Some(w);
                wait = poll;
            }
            // A bug in one step must not end the watcher, unseen, for good: it starts
            // over from the saved scan position. Starting over indexes the whole
            // window again, so a step that panics every time is tried less often.
            Err(err) => {
                wait = after_panic(wait, poll);
                tracing::error!(
                    "fedwatch step panicked, starting over in {} s: {err}",
                    wait.as_secs()
                );
                watch = Some(Watch::new(cfg.clone(), &chain, limits));
            }
        }
        tokio::time::sleep(wait).await;
    }
}

/// The wait after a step panicked: double the last, from 30 s, to 10 minutes.
fn after_panic(last: Duration, poll: Duration) -> Duration {
    (last * 2)
        .max(Duration::from_secs(30))
        .max(poll)
        .min(Duration::from_secs(600))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::split_auto::test_engine;
    use hubledger::util::Clock;
    use std::sync::{Arc, Mutex};

    /// Hub-shares the node gave no verdict on: those the chain has are accepted, as a share or
    /// as an uncle, those it went a window's depth past are refused once the blocks they could
    /// have been paid by are read and decided, and one it may still take waits, without holding
    /// up the ones after it.
    #[test]
    fn undecided_hub_shares_are_decided_by_the_share_chain() {
        const T0: u32 = 1_700_000_000;
        const TIP: u32 = 100;
        let cfg = FedWatchCfg {
            api_url: "127.0.0.1:1".into(),
            api_user: None,
            api_password: None,
            params: WindowParams {
                maturity_skip: 4,
                window_shares: 40,
            },
            poll_ms: 1,
        };
        let key = |tag: u8, n: u32| {
            let mut k = [tag; 32];
            k[..4].copy_from_slice(&n.to_be_bytes());
            Key32(k)
        };
        // A share each 1000 s; height 30's share names an uncle.
        let share = |tag: u8, height: u32| NodeShare {
            hash: key(tag, height),
            prev: key(1, height.wrapping_sub(1)),
            height,
            bits: 0x207f_ffff,
            payee: vec![0x51],
            payees: vec![],
            uncles: vec![],
            btc_hash: key(tag + 1, height),
            time: T0 + height * 1_000,
        };
        let mut w = Watch::new(cfg, "regtest", Limits::TEST);
        w.index.insert(share(3, 29));
        for height in 0..=TIP {
            let mut s = share(1, height);
            if height == 30 {
                s.uncles = vec![key(3, 29)];
            }
            w.index.insert_confirmed(s);
        }
        w.synced = Some(TIP);

        let e = test_engine(Clock::starting_at(1_800_000_000_000), Default::default());
        let sent = [
            ("on the chain", key(2, 20), 20),
            ("an uncle", key(4, 29), 29),
            ("passed by", key(9, 1), 50),
            ("still to come", key(9, 2), 60),
            ("passed after it", key(2, 95), 95),
        ];
        for (_, hash, height) in &sent {
            let ms = i64::from(T0 + height * 1_000) * 1_000;
            let conn = e.store().conn();
            conn.execute(
                "INSERT INTO hub_shares (share_hash, snapshot_seq, height, sent_ms) VALUES (?1, 1, 7, ?2)",
                rusqlite::params![&hash.0[..], ms],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO node_submits VALUES (?1, 'j', x'', 0, 0, 0, 0, ?2, 'undecided', 1)",
                rusqlite::params![&hash.0[..], ms],
            )
            .unwrap();
        }
        let view = e.node_view().unwrap();
        let engine: SharedEngine = Arc::new(Mutex::new(e));
        let said = || -> Vec<_> {
            let e = engine.lock().unwrap();
            let accepted = |s: &(_, Key32, _)| e.store().hub_share(&s.1).unwrap().unwrap().accepted;
            sent.iter().map(accepted).collect()
        };
        // Found out of reach at block 200, with block 190 still to be decided, then 200 read
        // and not the one after it.
        let waits = [Some(true), Some(true), None, None, Some(true)];
        let block = Pending {
            hash: key(8, 190),
            coinbase: vec![],
        };
        w.pending.insert(190, block);
        w.next_height = Some(201);
        w.settle_undecided(&engine, view, 200).unwrap();
        w.next_height = Some(206);
        w.settle_undecided(&engine, view, 205).unwrap();
        assert_eq!(said(), waits, "block 190 may pay it: {sent:?}");
        w.pending.clear();
        w.next_height = Some(200);
        w.settle_undecided(&engine, view, 205).unwrap();
        assert_eq!(said(), waits, "block 200 may pay it");
        w.next_height = Some(201);
        w.settle_undecided(&engine, view, 205).unwrap();
        let decided = [Some(true), Some(true), Some(false), None, Some(true)];
        assert_eq!(said(), decided, "{sent:?}");
        {
            let e = engine.lock().unwrap();
            assert_eq!(e.first_hub_share_height(), Some(7));
            assert_eq!(e.store().undecided_hub_shares(None, 10).unwrap().0.len(), 1);
        }

        // Nothing is decided from a chain the hub has left.
        let last = share(5, 60);
        w.index.insert_confirmed(NodeShare {
            btc_hash: sent[3].1,
            ..last
        });
        let mut e = engine.lock().unwrap();
        e.node_fork_seen("unresolvable_heavier_fork");
        drop(e);
        assert!(w.settle_undecided(&engine, view, 205).is_err());
        let e = engine.lock().unwrap();
        assert_eq!(e.store().undecided_hub_shares(None, 10).unwrap().0.len(), 1);
    }

    /// More undecided hub-shares than a pass looks up, none of the oldest decided: the passes
    /// after it go on to the rest, and then start over.
    #[test]
    fn a_backlog_of_undecided_hub_shares_is_read_in_pages() {
        const T0: u32 = 1_700_000_000;
        let per_pass = (UNDECIDED_PAGE * UNDECIDED_PAGES) as u32;
        let cfg = FedWatchCfg {
            api_url: "127.0.0.1:1".into(),
            api_user: None,
            api_password: None,
            params: WindowParams {
                maturity_skip: 4,
                window_shares: 40,
            },
            poll_ms: 1,
        };
        let key = |n: u32| {
            let mut k = [7; 32];
            k[..4].copy_from_slice(&n.to_be_bytes());
            Key32(k)
        };
        let mut w = Watch::new(cfg, "regtest", Limits::TEST);
        let newest = 2 * per_pass + 9;
        let share = |height: u32, btc_hash: Key32| NodeShare {
            hash: key(1_000_000 + height),
            prev: key(999_999 + height),
            height,
            bits: 0x207f_ffff,
            payee: vec![0x51],
            payees: vec![],
            uncles: vec![],
            btc_hash,
            time: T0,
        };
        w.index.insert_confirmed(share(0, key(newest)));
        w.synced = Some(0);
        w.next_height = Some(11);

        let e = test_engine(Clock::starting_at(1_800_000_000_000), Default::default());
        {
            let tx = e.store().conn().unchecked_transaction().unwrap();
            // Several sent in each millisecond, across the pages' ends.
            for n in 0..=newest {
                let ms = i64::from(T0) * 1_000 + i64::from(n / 7);
                let hash = &key(n).0[..];
                tx.prepare_cached(
                    "INSERT INTO hub_shares (share_hash, snapshot_seq, height, sent_ms) VALUES (?1, 1, 7, ?2)",
                )
                .unwrap()
                .execute(rusqlite::params![hash, ms])
                .unwrap();
                tx.prepare_cached(
                    "INSERT INTO node_submits VALUES (?1, 'j', x'', 0, 0, 0, 0, ?2, 'undecided', 1)",
                )
                .unwrap()
                .execute(rusqlite::params![hash, ms])
                .unwrap();
            }
            tx.commit().unwrap();
        }
        let view = e.node_view().unwrap();
        let engine: SharedEngine = Arc::new(Mutex::new(e));
        let accepted = |n: u32| {
            let e = engine.lock().unwrap();
            e.store().hub_share(&key(n)).unwrap().unwrap().accepted
        };
        for _ in 0..2 {
            w.settle_undecided(&engine, view, 10).unwrap();
            assert_eq!(accepted(newest), None);
        }
        w.settle_undecided(&engine, view, 10).unwrap();
        assert_eq!(accepted(newest), Some(true));
        assert_eq!(w.undecided_after, None, "from the start again");

        // The oldest, once the chain has it.
        w.index.insert_confirmed(share(1, key(0)));
        w.settle_undecided(&engine, view, 10).unwrap();
        assert_eq!((accepted(0), accepted(1)), (Some(true), None));
    }

    /// A step that panics every time is retried at 30 s, then each wait doubled,
    /// to 10 minutes.
    #[test]
    fn a_step_that_panics_is_retried_less_often() {
        let poll = Duration::from_secs(5);
        let mut wait = poll;
        let mut waits = vec![];
        for _ in 0..7 {
            wait = after_panic(wait, poll);
            waits.push(wait.as_secs());
        }
        assert_eq!(waits, [30, 60, 120, 240, 480, 600, 600]);
    }
}
