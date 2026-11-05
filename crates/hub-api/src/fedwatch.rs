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
//! Nothing is persisted here: a restart rescans from the first accepted
//! hub-share, and payouts the engine already recorded are skipped.

use crate::p2pool_api::NodeApi;
use crate::SharedEngine;
use anyhow::Result;
use fed_sidecar::p2pool::{attribute, attribute_no_share, NoShareBlock, ShareIndex, WindowParams};
use hubledger::btc::TxOut;
use hubledger::Key32;
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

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
        let (chain, hub_script, chain_name, maturity, first_height, standalone) = {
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
            }
            self.synced = Some(tip);
        }

        let (tip, _) = chain.tip()?;
        let mut h = self.next_height.unwrap_or(first_height);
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
            // A share that has left the chain, as this block's own may have, decides nothing.
            let att = match self.index.on_chain_by_btc_hash(&p.hash).cloned() {
                Some(paying) => {
                    self.api.index_range_down(
                        &mut self.index,
                        &mut self.indexed_from,
                        paying.height.saturating_sub(depth),
                    )?;
                    match attribute(
                        &self.index,
                        &paying,
                        &p.coinbase,
                        &hub_script,
                        &chain_name,
                        self.cfg.params,
                    ) {
                        Ok(a) => a,
                        Err(e) => {
                            self.warn(
                                engine,
                                p.hash,
                                format!(
                                    "block {} at {height}: window not attributed: {e}",
                                    p.hash.short()
                                ),
                            );
                            continue;
                        }
                    }
                }
                None => {
                    // No share: found below the share target, by this hub or another, or
                    // on a branch that lost. Wait until the chain has gone past it, so the
                    // tips around it are indexed.
                    let Some(time) = chain.header_at(height)?.map(|h| h.facts.time) else {
                        continue;
                    };
                    if !self.index.is_past(time) {
                        continue;
                    }
                    self.api
                        .index_to_time(&mut self.index, &mut self.indexed_from, time, depth)?;
                    let own = engine.lock().unwrap().hub_share_seq(&p.hash).is_some();
                    let found = attribute_no_share(
                        &self.index,
                        NoShareBlock {
                            hash: p.hash,
                            time,
                            own,
                            coinbase: &p.coinbase,
                        },
                        &hub_script,
                        &chain_name,
                        self.cfg.params,
                    );
                    let Some(a) = found else {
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
                    };
                    a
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
        Ok(())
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
