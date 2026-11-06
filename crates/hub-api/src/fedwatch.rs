//! ADR-005 step 3: pay federated blocks from the hub's P2Poolv2 node.
//!
//! The loop indexes the node's sharechain ([`NodeApi`]) and scans the Bitcoin
//! chain for coinbases that pay the hub's script. For each such block it finds
//! the paying share by Bitcoin header hash, rebuilds the window and splits the
//! hub's output across its shares ([`fed_sidecar::p2pool::attribute`]). Once the
//! block reaches coinbase maturity and is still in the main chain, the parts go
//! to [`Engine::apply_node_payout`]. HTTP and RPC calls run outside the
//! engine lock.
//!
//! Only the scan position is kept (`hub_meta.fedwatch_scan_from`): a restart scans again
//! from the oldest block it was still waiting on, payouts the engine already recorded are
//! skipped, and on a pruned node it starts no lower than the oldest block the node holds.
//!
//! A block is decided at maturity from the share chain as it is then. If the chain then
//! changes under it, as when a partition that outlasted maturity ends on the other side's
//! branch, the blocks found since are decided again, and those that pay other hub-shares
//! now are corrected ([`Engine::start_reattribution`](crate::Engine::start_reattribution)):
//! what an auditor reads later is the chain as it ends up.

use crate::chain::ChainBackend;
use crate::p2pool_api::NodeApi;
use crate::SharedEngine;
use anyhow::Result;
use fed_sidecar::p2pool::{
    attribute, attribute_no_share, Attribution, NoShareBlock, ShareIndex, WindowParams,
};
use hubledger::btc::TxOut;
use hubledger::Key32;
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

/// A block's tip can be up to 600 s older than the block, and a block's time a minute off
/// the shares': blocks found this long before the change are decided again too.
const REDECIDE_MARGIN_S: u32 = 660;

/// A restart starts a new index, which cannot see a change that happened before it: on its
/// first sync the watcher decides again the blocks paid in the last day, the newest so many.
const RESTART_RECHECK_MS: u64 = 86_400_000;
const RESTART_RECHECK_MAX: usize = 500;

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
    pending: BTreeMap<u32, Pending>,
    /// Paid blocks to decide again, the share chain having changed under them.
    redo: BTreeMap<u32, Key32>,
    /// Of the current round of those: blocks corrected, and the sats credited anew.
    redone: (usize, u64),
    /// The scan position last written for a restart to resume from.
    saved_from: Option<u32>,
    /// Blocks already alerted on, so a persistent problem alerts once.
    warned: HashSet<Key32>,
}

impl Watch {
    pub fn new(cfg: FedWatchCfg, chain: &str) -> Self {
        let api = NodeApi::new(
            &cfg.api_url,
            cfg.api_user.as_deref(),
            cfg.api_password.as_deref(),
            chain,
        );
        Self {
            cfg,
            api,
            index: ShareIndex::default(),
            synced: None,
            indexed_from: 0,
            next_height: None,
            pending: BTreeMap::new(),
            redo: BTreeMap::new(),
            redone: (0, 0),
            saved_from: None,
            warned: HashSet::new(),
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

    /// One pass: sync the sharechain, scan new blocks, pay matured ones.
    pub fn step(&mut self, engine: &SharedEngine) -> Result<()> {
        let (chain, hub_script, chain_name, maturity, first_height, standalone, resume) = {
            let e = engine.lock().unwrap();
            let first = e.first_hub_share_height();
            let standalone: HashSet<Key32> = e
                .state
                .standalone_blocks
                .iter()
                .map(|b| b.block_hash)
                .collect();
            (
                e.chain(),
                e.payout_script().to_vec(),
                e.cfg.network.chain.clone(),
                e.cfg.wallet.coinbase_maturity,
                first,
                standalone,
                e.fedwatch_scan_from(),
            )
        };
        // No hub-share accepted yet: no federated block can owe the hub anything.
        let Some(first_height) = first_height else {
            return Ok(());
        };

        // The whole window of the oldest block still to pay must be indexed. On a
        // first sync that is the chain back to the window's depth below the tip.
        let depth = self.cfg.params.maturity_skip + self.cfg.params.window_shares;
        let from = match (self.synced, self.api.tip()?) {
            (_, None) => return Ok(()),
            (Some(_), Some(_)) => 0,
            (None, Some(tip)) => tip.saturating_sub(depth),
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

        let (tip, _) = chain.tip()?;
        let mut h = match self.next_height {
            Some(h) => h,
            // After a start: where the last run had settled everything below, not the
            // first hub-share, which on a long-running hub is far back.
            None => {
                let from = resume.unwrap_or(first_height).max(first_height);
                // A pruned node holds no block below its prune height, and asking for one
                // fails every pass: start there, and say once what could not be read.
                match chain.prune_height()? {
                    Some(low) if from < low => {
                        engine.lock().unwrap().alert(format!(
                            "blocks {from} to {} are pruned from the node, so the block watcher \
                             could not read them: one that paid the hub and was not paid \
                             before stays unpaid",
                            low - 1
                        ));
                        low
                    }
                    _ => from,
                }
            }
        };
        while h <= tip {
            let Some((hash, outs)) = chain.coinbase_at(h)? else {
                break;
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
            h += 1;
        }
        self.next_height = Some(h);

        let heights: Vec<u32> = self.pending.keys().copied().collect();
        for height in heights {
            let p = self.pending[&height].clone();
            // Paid already, or a block the hub found on its own template (a
            // standalone or upstream-path block it recorded after this pass
            // read its list).
            let done = {
                let e = engine.lock().unwrap();
                e.window_paid(&p.hash) || e.own_block(&p.hash)
            };
            if done {
                self.pending.remove(&height);
                continue;
            }
            if tip < height + maturity {
                continue;
            }
            match chain.coinbase_at(height)? {
                Some((hash, _)) if Key32(hash) == p.hash => {}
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
            tracing::info!(block = %p.hash.short(), height, sats = att.hub_sats, shares = att.parts.len(), "federated block attributed");
            // The lock goes between steps: miners should not wait on a block's split.
            let split = engine
                .lock()
                .unwrap()
                .start_node_payout(p.hash, height, &att);
            if let Some(mut split) = split {
                while engine.lock().unwrap().payout_step(&mut split, SPLIT_STEP) {}
                engine.lock().unwrap().finish_payout(split);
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
            let coinbase = match chain.coinbase_at(height)? {
                Some((h, outs)) if Key32(h) == hash => outs,
                _ => {
                    self.redo.remove(&height);
                    continue;
                }
            };
            let p = Pending { hash, coinbase };
            let att = match self.decide(engine, &*chain, &hub_script, &chain_name, height, &p)? {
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
                .start_reattribution(hash, height, &att);
            if let Some(mut split) = split {
                while engine.lock().unwrap().payout_step(&mut split, SPLIT_STEP) {}
                let credited = engine.lock().unwrap().finish_reattribution(split);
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

        // Everything below the oldest block still waiting is settled: a restart resumes there.
        if let Some(next) = self.next_height {
            let from = self.pending.keys().next().copied().unwrap_or(next);
            if self.saved_from != Some(from) {
                engine.lock().unwrap().set_fedwatch_scan_from(from);
                self.saved_from = Some(from);
            }
        }
        Ok(())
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
        let depth = self.cfg.params.maturity_skip + self.cfg.params.window_shares;
        if let Some(paying) = self.index.on_chain_by_btc_hash(&p.hash).cloned() {
            self.api.index_range_down(
                &mut self.index,
                &mut self.indexed_from,
                paying.height.saturating_sub(depth),
            )?;
            return Ok(
                match attribute(
                    &self.index,
                    &paying,
                    &p.coinbase,
                    hub_script,
                    chain_name,
                    self.cfg.params,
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
            );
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
        self.api
            .index_to_time(&mut self.index, &mut self.indexed_from, time, depth)?;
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
}

/// Run the watcher until the process ends.
pub async fn run(engine: SharedEngine, cfg: FedWatchCfg) {
    let chain = engine.lock().unwrap().cfg.network.chain.clone();
    let poll = Duration::from_millis(cfg.poll_ms.max(100));
    let mut watch = Some(Watch::new(cfg, &chain));
    loop {
        let e = engine.clone();
        let mut w = watch.take().unwrap();
        let (w, r) = tokio::task::spawn_blocking(move || {
            let r = w.step(&e);
            (w, r)
        })
        .await
        .expect("fedwatch step panicked");
        if let Err(err) = r {
            tracing::warn!("fedwatch: {err:#}");
        }
        watch = Some(w);
        tokio::time::sleep(poll).await;
    }
}
