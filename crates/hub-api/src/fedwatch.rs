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
use fed_sidecar::p2pool::{
    attribute, attribute_by_tip, Attribution, AttributionError, ShareIndex, WindowParams,
};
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
    attribution: Option<Attribution>,
    /// With no share for it, when to look for its tip again.
    retry_at: u32,
}

/// A block no window explains is tried again this often, as the index grows, and given
/// up on this long after maturity: its tip lost a partition and will not come back.
const TIP_RETRY_BLOCKS: u32 = 6;
const TIP_GIVE_UP_BLOCKS: u32 = 144;

pub struct Watch {
    cfg: FedWatchCfg,
    api: NodeApi,
    index: ShareIndex,
    synced: Option<u32>,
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
            let first = e
                .state
                .hub_shares
                .iter()
                .filter(|r| r.accepted == Some(true))
                .map(|r| r.height)
                .min();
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
                        attribution: None,
                        retry_at: 0,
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
            // Attribute as soon as the paying share is indexed, while it is near
            // the tip; pay at maturity.
            let att = match p.attribution {
                Some(a) => a,
                None => {
                    let matured = tip >= height + maturity;
                    let Some(paying) = self.index.by_btc_hash(&p.hash) else {
                        // No share: found below the share target, by this hub or
                        // another, or orphaned. Wait for the tips around it to be
                        // indexed, and let the coinbase name the one it paid.
                        if !matured || tip < p.retry_at {
                            continue;
                        }
                        let time = chain.header_at(height)?.map(|h| h.facts.time);
                        let found = time.and_then(|t| {
                            attribute_by_tip(
                                &self.index,
                                t,
                                &p.coinbase,
                                &hub_script,
                                &chain_name,
                                self.cfg.params,
                            )
                        });
                        match (found, chain.coinbase_at(height)?) {
                            (Some(a), Some((hash, _))) if Key32(hash) == p.hash => {
                                engine.lock().unwrap().apply_node_payout(p.hash, height, &a);
                                self.pending.remove(&height);
                            }
                            _ if tip >= height + maturity + TIP_GIVE_UP_BLOCKS => {
                                let sats: u64 = p
                                    .coinbase
                                    .iter()
                                    .filter(|o| o.script == hub_script)
                                    .map(|o| o.value)
                                    .sum();
                                engine.lock().unwrap().metrics.node_unattributed_sats += sats;
                                self.pending.remove(&height);
                            }
                            _ => {
                                self.pending.get_mut(&height).unwrap().retry_at =
                                    tip + TIP_RETRY_BLOCKS;
                                self.warn(
                                    engine,
                                    p.hash,
                                    format!(
                                        "block {} at {height} pays the hub, but no window on this node's chain explains its coinbase: its tip may have lost a partition",
                                        p.hash.short()
                                    ),
                                );
                            }
                        }
                        continue;
                    };
                    match attribute(
                        &self.index,
                        paying,
                        &p.coinbase,
                        &hub_script,
                        &chain_name,
                        self.cfg.params,
                    ) {
                        Ok(a) => {
                            self.pending.get_mut(&height).unwrap().attribution = Some(a.clone());
                            a
                        }
                        // The node may still be catching up on the window.
                        Err(AttributionError::Missing(_)) if !matured => continue,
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
            };
            if tip < height + maturity {
                continue;
            }
            match chain.coinbase_at(height)? {
                Some((hash, _)) if Key32(hash) == p.hash => {
                    tracing::info!(block = %p.hash.short(), height, sats = att.hub_sats, shares = att.parts.len(), "federated block matured");
                    engine
                        .lock()
                        .unwrap()
                        .apply_node_payout(p.hash, height, &att);
                }
                _ => {
                    tracing::warn!(block = %p.hash.short(), height, "federated block left the chain")
                }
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
