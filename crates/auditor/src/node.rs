//! Sources for a standalone hub, which has no sharechain: each block the hub finds
//! is its hub-share, so the Bitcoin chain is both the commitment record (the
//! coinbase's `OP_RETURN "HBR1" || hub_ledger_root`) and the payment record. Read
//! from the miner's own node over RPC; blocks are parsed from raw bytes so amounts
//! stay integers.
//!
//! The hub is asked one thing per block, which snapshot it committed (`/window`),
//! and the coinbase then has to agree with that snapshot's signed header (rule 3).
//!
//! **Federated through P2Poolv2** (ADR-005, `p2pool_api` set): a block that pays
//! the hub without a `HBR1` output is a P2Poolv2 block. Its window is rebuilt
//! from the node's API and checked against the coinbase, and the hub's output
//! is split across its shares exactly as the hub must split it
//! ([`fed_sidecar::p2pool::attribute`]). For each of those shares the hub's
//! `/hubshare` gives the snapshot it committed plus the header, coinbase and
//! merkle branch: the header must hash to the share, the branch must take the
//! coinbase to the header's merkle root, and the scriptSig's `"HBR1" || root` is
//! the committed root rule 3 checks. A share whose proof fails is reported with
//! an all-zero root, so rule 3 fails on it.
//!
//! **Upstream blocks** (TDR 06 step 1): a block found on an upstream job pays
//! the hub and commits an upstream snapshot's root, and `/window` names its
//! path. It is no federation hub-share, so the federation audit leaves it out;
//! the upstream audit checks its root against the snapshot the hub names.

use crate::sources::{hub_get, Payment, SourceError, Sources};
use fed_sidecar::federation::{BlockRecord, HubPaid, ShareBlock};
use fed_sidecar::ipc::PaidShare;
use fed_sidecar::p2pool::{attribute, attribute_by_tip, ShareIndex, WindowParams};
use hub_api::bitcoind::BitcoindRpc;
use hub_api::p2pool_api::NodeApi;
use hubledger::btc::{self, TxOut};
use hubledger::canon::Envelope;
use hubledger::fpps::BlockFacts;
use hubledger::nostr::Event;
use hubledger::split_auto::ShareFacts;
use hubledger::{Key32, SigningKey};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;

/// Read access to the chain: the miner's own node, or a simulated chain in tests.
pub trait BlockReader: Send + Sync {
    fn tip(&self) -> anyhow::Result<u32>;
    fn block_hash(&self, height: u32) -> anyhow::Result<Key32>;
    /// The block's transactions, coinbase first.
    fn block_txs(&self, hash: &Key32) -> anyhow::Result<Vec<btc::BlockTx>>;
    /// Header time, median time past and bits of the block at `height`
    /// (`getblockheader`), for the FPPS rate (TDR 06 §5.7).
    fn header_facts(&self, _height: u32) -> anyhow::Result<BlockFacts> {
        anyhow::bail!("this chain reader reads no headers")
    }
    /// `getblockstats`' `(subsidy, totalfee)` of the block at `height`.
    fn reward(&self, _height: u32) -> anyhow::Result<(u64, u64)> {
        anyhow::bail!("this chain reader reads no block stats")
    }
}

impl<T: BlockReader + ?Sized> BlockReader for std::sync::Arc<T> {
    fn tip(&self) -> anyhow::Result<u32> {
        (**self).tip()
    }
    fn block_hash(&self, height: u32) -> anyhow::Result<Key32> {
        (**self).block_hash(height)
    }
    fn block_txs(&self, hash: &Key32) -> anyhow::Result<Vec<btc::BlockTx>> {
        (**self).block_txs(hash)
    }
    fn header_facts(&self, height: u32) -> anyhow::Result<BlockFacts> {
        (**self).header_facts(height)
    }
    fn reward(&self, height: u32) -> anyhow::Result<(u64, u64)> {
        (**self).reward(height)
    }
}

impl BlockReader for BitcoindRpc {
    fn tip(&self) -> anyhow::Result<u32> {
        let t = self.query("getblockcount", json!([]))?;
        t.as_u64()
            .map(|h| h as u32)
            .ok_or_else(|| anyhow::anyhow!("getblockcount: not a number"))
    }

    fn block_hash(&self, height: u32) -> anyhow::Result<Key32> {
        let h = self.query("getblockhash", json!([height]))?;
        let s = h
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("getblockhash: not a string"))?;
        Ok(Key32(btc::from_display_hex(s)?))
    }

    fn block_txs(&self, hash: &Key32) -> anyhow::Result<Vec<btc::BlockTx>> {
        let raw = self.query("getblock", json!([btc::display_hex(&hash.0), 0]))?;
        let bytes = hex::decode(raw.as_str().unwrap_or(""))?;
        let (_, txs) = btc::parse_block(&bytes).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        Ok(txs)
    }

    fn header_facts(&self, height: u32) -> anyhow::Result<BlockFacts> {
        use hub_api::chain::ChainBackend;
        self.header_at(height)?
            .map(|h| h.facts)
            .ok_or_else(|| anyhow::anyhow!("no block at height {height}"))
    }

    fn reward(&self, height: u32) -> anyhow::Result<(u64, u64)> {
        use hub_api::chain::ChainBackend;
        self.reward_at(height)
    }
}

/// `snapshot_seq` reported for a block whose coinbase pays the hub but which the hub
/// does not account for. No snapshot has this number, so rule 3 fails on it.
pub const UNLISTED_SEQ: u32 = u32::MAX;

struct Scanned {
    height: u32,
    hash: Key32,
    coinbase: Vec<TxOut>,
    payments: Vec<Payment>,
    /// The snapshot the hub says this block committed, once it has said so.
    seq: Option<u32>,
    /// The hub says the block was found on an upstream job.
    upstream: bool,
    /// P2Poolv2 blocks: `(share, sats)` for the hub's shares, once attributed.
    parts: Option<Vec<(Key32, u64)>>,
    /// For each of those shares, the listed scripts the coinbase paid.
    listed_paid: BTreeMap<Key32, Vec<Vec<u8>>>,
    /// It pays the hub, and neither the hub nor this node's chain explains it.
    unexplained: bool,
}

/// A block whose coinbase pays the hub through a P2Poolv2 window: it pays the
/// hub's script and carries no standalone commitment.
fn pays_by_window(b: &Scanned, script: &[u8]) -> bool {
    b.coinbase.iter().any(|o| o.script == script && o.value > 0)
        && !b
            .coinbase
            .iter()
            .any(|o| btc::parse_commitment(&o.script).is_some())
}

/// The sharechain side of a federated audit.
struct Fed {
    api: NodeApi,
    params: WindowParams,
    index: ShareIndex,
    synced: Option<u32>,
    /// The lowest share height indexed.
    indexed_from: u32,
    /// Hub shares checked so far: the snapshot the hub names and the root the
    /// coinbase commits (zero when the proof fails).
    proven: HashMap<Key32, (u32, Key32)>,
}

/// A block the hub found, as the chain shows it plus the snapshot the hub names.
struct HubBlock {
    height: u32,
    hash: Key32,
    root: Key32,
    seq: u32,
    /// Coinbase value paid to the hub's script.
    value: u64,
    /// Found on an upstream job, by the hub's `/window`.
    upstream: bool,
}

#[derive(Default)]
struct Scan {
    hub: Option<Key32>,
    hub_script: Option<Vec<u8>>,
    maturity: u32,
    blocks: Vec<Scanned>,
}

pub struct NodeSources {
    pub hub_api: String,
    rpc: Box<dyn BlockReader>,
    /// Outputs to this script are collected as payments (rule 5).
    miner_script: Option<Vec<u8>>,
    from_height: u32,
    scan: Mutex<Scan>,
    fed: Option<Mutex<Fed>>,
    relays: Vec<String>,
    publish: bool,
}

fn other(e: impl std::fmt::Display) -> SourceError {
    SourceError::Other(e.to_string())
}

impl NodeSources {
    pub fn new(
        hub_api: String,
        rpc: impl BlockReader + 'static,
        miner_script: Option<Vec<u8>>,
        from_height: u32,
    ) -> Self {
        Self {
            hub_api,
            rpc: Box::new(rpc),
            miner_script,
            from_height,
            scan: Mutex::new(Scan::default()),
            fed: None,
            relays: Vec::new(),
            publish: false,
        }
    }

    fn relay_query(&self, filter: &serde_json::Value) -> Vec<Event> {
        let mut out = Vec::new();
        for url in &self.relays {
            let found = hub_api::relay::RelayConn::connect(url).and_then(|mut c| c.query(filter));
            match found {
                Ok(events) => out.extend(events),
                Err(e) => tracing::warn!(relay = %url, "reading events: {e:#}"),
            }
        }
        out
    }

    /// Compare the hub's snapshot headers against these relays (rule 3), and
    /// publish evidence to them if `publish`.
    pub fn with_relays(mut self, relays: Vec<String>, publish: bool) -> Self {
        self.relays = relays;
        self.publish = publish;
        self
    }

    /// Also audit P2Poolv2 blocks, reading the sharechain from the node's API.
    pub fn with_p2pool(mut self, api: NodeApi, params: WindowParams) -> Self {
        self.fed = Some(Mutex::new(Fed {
            api,
            params,
            index: ShareIndex::default(),
            synced: None,
            indexed_from: 0,
            proven: HashMap::new(),
        }));
        self
    }

    /// The snapshot a hub share committed and the root its coinbase carries.
    fn prove(&self, hub: &Key32, share: &Key32) -> Result<(u32, Key32), SourceError> {
        let env = match hub_get(&self.hub_api, &format!("/hubshare/{}", share.hex()), None) {
            Ok(env) => env,
            Err(SourceError::NotFound(_)) => return Ok((UNLISTED_SEQ, Key32::default())),
            Err(e) => return Err(e),
        };
        if &env.hub_npub != hub || !env.verify() {
            return Err(other("/hubshare response not signed by the hub"));
        }
        let b = &env.body;
        let seq = b["snapshot_seq"].as_u64().unwrap_or(UNLISTED_SEQ as u64) as u32;
        let hexf = |k: &str| hex::decode(b[k].as_str().unwrap_or("")).map_err(|e| e.to_string());
        let proof = (|| -> Result<Key32, String> {
            let header: [u8; 80] = hexf("header_hex")?
                .try_into()
                .map_err(|_| "header is not 80 bytes".to_string())?;
            let header = btc::Header::from_bytes(&header);
            if header.hash() != share.0 {
                return Err("header does not hash to the share".into());
            }
            let coinbase = hexf("coinbase_hex")?;
            let mut branch = Vec::new();
            for h in b["branch"].as_array().into_iter().flatten() {
                let v = hex::decode(h.as_str().unwrap_or("")).map_err(|e| e.to_string())?;
                branch.push(
                    <[u8; 32]>::try_from(v)
                        .map_err(|_| "branch hash is not 32 bytes".to_string())?,
                );
            }
            if btc::merkle_root_from_branch(&btc::txid(&coinbase), &branch) != header.merkle_root {
                return Err("coinbase and branch do not reach the header's merkle root".into());
            }
            let sig = btc::coinbase_script_sig(&coinbase).map_err(|e| format!("{e:?}"))?;
            hub_api::engine::root_in(&sig).ok_or_else(|| "scriptSig commits no hub root".into())
        })();
        Ok(match proof {
            Ok(root) => (seq, root),
            Err(why) => {
                tracing::warn!(share = %share.short(), "hub-share proof: {why}");
                (seq, Key32::default())
            }
        })
    }

    /// Attribute the P2Poolv2 blocks scanned so far and prove their hub shares.
    fn attribute_fed(&self, hub: &Key32, scan: &mut Scan) -> Result<(), SourceError> {
        let Some(fed) = &self.fed else {
            return Ok(());
        };
        let mut fed = fed.lock().unwrap();
        let fed = &mut *fed;
        let script = scan.hub_script.clone().unwrap_or_default();
        let tip = fed.api.tip().map_err(other)?;
        let from = match (fed.synced, tip) {
            (None, Some(t)) => {
                t.saturating_sub(fed.params.maturity_skip + fed.params.window_shares)
            }
            _ => 0,
        };
        if let Some(t) = fed
            .api
            .sync(&mut fed.index, fed.synced, from)
            .map_err(other)?
        {
            if fed.synced.is_none() {
                fed.indexed_from = from;
            }
            fed.synced = Some(t);
        }
        // Reach down to the blocks to attribute: each one's paying share and
        // the window below it. The first sync indexes one window below the
        // node's tip, which alone attributed only a block at the tip (found by
        // a flaky rule 7 test, 2026-11-01). A block whose share is missing but
        // newer than one found (not yet confirmed, say) is left as it was; one
        // older than every share found is looked for a window lower at a time.
        let span = fed.params.maturity_skip + fed.params.window_shares;
        let todo: Vec<(u32, Key32)> = scan
            .blocks
            .iter()
            .filter(|b| b.parts.is_none() && pays_by_window(b, &script))
            .map(|b| (b.height, b.hash))
            .collect();
        while fed.synced.is_some() && fed.indexed_from > 0 {
            let found: Vec<(u32, u32)> = todo
                .iter()
                .filter_map(|(h, k)| fed.index.by_btc_hash(k).map(|s| (*h, s.height)))
                .collect();
            let oldest_found = found.iter().map(|f| f.0).min();
            let older_missing = todo.iter().any(|(h, k)| {
                fed.index.by_btc_hash(k).is_none() && oldest_found.is_none_or(|o| *h < o)
            });
            let want = match found.iter().map(|f| f.1).min() {
                _ if older_missing => fed.indexed_from.saturating_sub(span),
                Some(lowest) => lowest.saturating_sub(span),
                None => break,
            };
            if want >= fed.indexed_from {
                break;
            }
            fed.api
                .index_range(&mut fed.index, want, fed.indexed_from - 1)
                .map_err(other)?;
            fed.indexed_from = want;
        }
        let chain = fed.api.chain().to_string();
        for b in scan.blocks.iter_mut() {
            if b.parts.is_some() || !pays_by_window(b, &script) {
                continue;
            }
            let Some(paying) = fed.index.by_btc_hash(&b.hash) else {
                // Not a share: it may still be the federation's block, this hub's
                // or another's, if its coinbase pays the window of a tip around it.
                let time = self.rpc.header_facts(b.height).map_err(other)?.time;
                match attribute_by_tip(&fed.index, time, &b.coinbase, &script, &chain, fed.params) {
                    Some(a) => {
                        b.listed_paid = a.listed_paid;
                        let mut parts = a.parts;
                        // A block the hub found itself still commits its root.
                        if self.prove(hub, &b.hash)?.0 != UNLISTED_SEQ {
                            parts.push((b.hash, 0));
                        }
                        b.parts = Some(parts);
                    }
                    // A block the hub knows commits a root it must answer for. One it
                    // does not know, whose tip this node's chain has not got (it lost
                    // a partition, say), is reported, not failed: a hub that wanted to
                    // keep a block would pay another script, which no scan finds, and
                    // every hub in that block's window would be accused of it.
                    None => {
                        if self.prove(hub, &b.hash)?.0 != UNLISTED_SEQ {
                            b.parts = Some(vec![(b.hash, 0)]);
                        } else {
                            b.parts = Some(vec![]);
                            b.unexplained = true;
                        }
                    }
                }
                continue;
            };
            match attribute(&fed.index, paying, &b.coinbase, &script, &chain, fed.params) {
                Ok(a) => {
                    b.parts = Some(a.parts);
                    b.listed_paid = a.listed_paid;
                }
                Err(e) => {
                    tracing::warn!(block = %b.hash.short(), "window not attributed: {e}");
                    b.parts = Some(vec![(b.hash, 0)]);
                }
            }
        }
        for b in &scan.blocks {
            for (share, _) in b.parts.iter().flatten() {
                if !fed.proven.contains_key(share) {
                    let p = self.prove(hub, share)?;
                    fed.proven.insert(*share, p);
                }
            }
        }
        Ok(())
    }

    fn block_hash_at(&self, height: u32) -> Result<Key32, SourceError> {
        self.rpc.block_hash(height).map_err(other)
    }

    /// Bring the scan up to the node's tip, unwinding any blocks a reorg replaced.
    fn refresh(&self, hub: &Key32) -> Result<std::sync::MutexGuard<'_, Scan>, SourceError> {
        let mut scan = self.scan.lock().unwrap();
        if scan.hub_script.is_none() {
            let env = hub_get(&self.hub_api, "/hub", None)?;
            if &env.hub_npub != hub || !env.verify() {
                return Err(other("/hub is not signed by the configured hub"));
            }
            let script = env.body["payout_script"]
                .as_str()
                .ok_or_else(|| other("/hub has no payout_script"))?;
            scan.hub = Some(*hub);
            scan.hub_script = Some(hex::decode(script).map_err(other)?);
            scan.maturity = env.body["coinbase_maturity"].as_u64().unwrap_or(100) as u32;
        }
        let tip = self.tip()?;
        while let Some(last) = scan.blocks.last() {
            if last.height <= tip && self.block_hash_at(last.height)? == last.hash {
                break;
            }
            scan.blocks.pop();
        }
        let next = scan
            .blocks
            .last()
            .map_or(self.from_height, |b| b.height + 1);
        for height in next..=tip {
            let hash = self.block_hash_at(height)?;
            let txs = self.rpc.block_txs(&hash).map_err(other)?;
            let mut payments = Vec::new();
            if let Some(script) = &self.miner_script {
                // Coinbase outputs are not chain receipts: a payee list paid
                // them, and rule 5 leaves those dues out (TDR 05 §4).
                for tx in txs.iter().skip(1) {
                    for (vout, o) in tx.outputs.iter().enumerate() {
                        if &o.script == script {
                            payments.push(Payment {
                                txid: Key32(tx.txid),
                                vout: vout as u32,
                                sats: o.value,
                                height,
                            });
                        }
                    }
                }
            }
            let coinbase = txs
                .into_iter()
                .next()
                .map(|t| t.outputs)
                .unwrap_or_default();
            scan.blocks.push(Scanned {
                height,
                hash,
                coinbase,
                payments,
                seq: None,
                upstream: false,
                parts: None,
                listed_paid: BTreeMap::new(),
                unexplained: false,
            });
        }
        Ok(scan)
    }

    fn tip(&self) -> Result<u32, SourceError> {
        self.rpc.tip().map_err(other)
    }

    /// The hub's blocks: coinbases that pay its script and carry a commitment.
    /// Asks the hub which snapshot each one committed.
    fn hub_blocks(&self, hub: &Key32) -> Result<Vec<HubBlock>, SourceError> {
        let mut scan = self.refresh(hub)?;
        let script = scan.hub_script.clone().unwrap_or_default();
        let mut out = Vec::new();
        for b in scan.blocks.iter_mut() {
            let Some(root) = b
                .coinbase
                .iter()
                .find_map(|o| btc::parse_commitment(&o.script))
            else {
                continue;
            };
            let value: u64 = b
                .coinbase
                .iter()
                .filter(|o| o.script == script)
                .map(|o| o.value)
                .sum();
            if value == 0 {
                continue;
            }
            if b.seq.is_none() {
                b.seq = match hub_get(&self.hub_api, &format!("/window/{}", b.hash.hex()), None) {
                    Ok(env) if &env.hub_npub == hub && env.verify() => {
                        b.upstream = env.body["path"] == "upstream";
                        env.body["shares"][0]["snapshot_seq"]
                            .as_u64()
                            .map(|s| s as u32)
                    }
                    Ok(_) => return Err(other("/window response not signed by the hub")),
                    Err(SourceError::NotFound(_)) => Some(UNLISTED_SEQ),
                    Err(e) => return Err(e),
                };
            }
            out.push(HubBlock {
                height: b.height,
                hash: b.hash,
                root: Key32(root),
                seq: b.seq.unwrap_or(UNLISTED_SEQ),
                value,
                upstream: b.upstream,
            });
        }
        Ok(out)
    }
}

impl Sources for NodeSources {
    fn hub_get(&self, path: &str, auth: Option<&SigningKey>) -> Result<Envelope, SourceError> {
        hub_get(&self.hub_api, path, auth)
    }

    fn fed_hub_shares(&self, hub: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
        let blocks = self.hub_blocks(hub)?;
        let (script, fed_shares) = {
            let mut scan = self.scan.lock().unwrap();
            self.attribute_fed(hub, &mut scan)?;
            let mut fed_shares: Vec<(Key32, u32, Key32, u32)> = Vec::new();
            if let Some(fed) = &self.fed {
                let fed = fed.lock().unwrap();
                let mut seen = HashSet::new();
                for b in &scan.blocks {
                    for (share, _) in b.parts.iter().flatten() {
                        if seen.insert(*share) {
                            let (seq, root) = fed.proven[share];
                            fed_shares.push((*share, seq, root, b.height));
                        }
                    }
                }
            }
            (scan.hub_script.clone().unwrap_or_default(), fed_shares)
        };
        let federated: Vec<ShareBlock> = fed_shares
            .into_iter()
            .map(|(share, seq, root, height)| ShareBlock {
                index: 0,
                share_hash: share,
                prev_share: Key32([0; 32]),
                hub_npub: *hub,
                payout_script: script.clone(),
                snapshot_seq: seq,
                hub_ledger_root: root,
                donation_bps: 0,
                weight: 0,
                height,
                is_block: false,
                received_ms: 0,
            })
            .collect();
        Ok(blocks
            .into_iter()
            .filter(|b| !b.upstream)
            .enumerate()
            .map(|(i, b)| ShareBlock {
                index: i as u64,
                share_hash: b.hash,
                prev_share: Key32([0; 32]),
                hub_npub: *hub,
                payout_script: script.clone(),
                snapshot_seq: b.seq,
                hub_ledger_root: b.root,
                donation_bps: 0,
                weight: 0,
                height: b.height,
                is_block: true,
                received_ms: 0,
            })
            .chain(federated)
            .collect())
    }

    fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError> {
        // audit() calls fed_hub_shares first, which loads the hub's identity.
        let (hub, script, maturity) = {
            let s = self.scan.lock().unwrap();
            let hub = s
                .hub
                .ok_or_else(|| other("fed_blocks before fed_hub_shares"))?;
            (hub, s.hub_script.clone().unwrap_or_default(), s.maturity)
        };
        let tip = self.tip()?;
        let mut fed_blocks = Vec::new();
        if let Some(fed) = &self.fed {
            let scan = self.scan.lock().unwrap();
            let fed = fed.lock().unwrap();
            for b in &scan.blocks {
                let Some(parts) = &b.parts else { continue };
                let value: u64 = b
                    .coinbase
                    .iter()
                    .filter(|o| o.script == script)
                    .map(|o| o.value)
                    .sum();
                fed_blocks.push(BlockRecord {
                    block_hash: b.hash,
                    height: b.height,
                    found_by: Key32::default(),
                    total_sats: value,
                    donation_sats: 0,
                    outputs: vec![],
                    hubs: vec![HubPaid {
                        hub_npub: hub,
                        script: script.clone(),
                        sats: value,
                        shares: parts
                            .iter()
                            .map(|(share, sats)| PaidShare {
                                share_hash: *share,
                                snapshot_seq: fed.proven.get(share).map_or(UNLISTED_SEQ, |p| p.0),
                                sats: *sats,
                                paid_on_chain: b
                                    .listed_paid
                                    .get(share)
                                    .cloned()
                                    .unwrap_or_default(),
                            })
                            .collect(),
                    }],
                    matured: b.height + maturity <= tip,
                });
            }
        }
        Ok(self
            .hub_blocks(&hub)?
            .into_iter()
            .filter(|b| !b.upstream)
            .map(|b| BlockRecord {
                block_hash: b.hash,
                height: b.height,
                found_by: hub,
                total_sats: b.value,
                donation_sats: 0,
                outputs: vec![],
                hubs: vec![HubPaid {
                    hub_npub: hub,
                    script: script.clone(),
                    sats: b.value,
                    shares: vec![PaidShare {
                        share_hash: b.hash,
                        snapshot_seq: b.seq,
                        sats: b.value,
                        paid_on_chain: vec![],
                    }],
                }],
                matured: b.height + maturity <= tip,
            })
            .chain(fed_blocks)
            .collect())
    }

    fn chain_tip(&self) -> Result<u32, SourceError> {
        self.tip()
    }

    fn chain_payments(&self, script: &[u8]) -> Result<Vec<Payment>, SourceError> {
        if self.miner_script.as_deref() != Some(script) {
            return Err(other(
                "chain_payments: only the configured payout script is scanned",
            ));
        }
        let scan = self.scan.lock().unwrap();
        Ok(scan
            .blocks
            .iter()
            .flat_map(|b| b.payments.iter().cloned())
            .collect())
    }

    fn share_payees(&self, share: &Key32) -> Option<Vec<fed_sidecar::payee::Payee>> {
        let fed = self.fed.as_ref()?.lock().unwrap();
        fed.index.by_btc_hash(share).map(|s| s.payees.clone())
    }

    fn prove_hub_share(&self, hub: &Key32, share: &Key32) -> Option<(u32, Key32)> {
        self.prove(hub, share)
            .ok()
            .filter(|(_, root)| *root != Key32::default())
    }

    fn share_bits(&self, share: &Key32) -> Option<u32> {
        let fed = self.fed.as_ref()?.lock().unwrap();
        fed.index.by_btc_hash(share).map(|s| s.bits)
    }

    fn publish_evidence(&self, ev: &Event) -> Result<(), SourceError> {
        if !self.publish || self.relays.is_empty() {
            return Ok(());
        }
        match hub_api::relay::publish_all(&self.relays, ev) {
            0 => Err(SourceError::Other(format!(
                "no relay took evidence event {}",
                ev.id
            ))),
            _ => Ok(()),
        }
    }

    fn relay_headers(&self, authors: &[Key32], d_tags: &[String]) -> Vec<Event> {
        self.relay_query(&json!({
            "kinds": [hubledger::nostr::kinds::SNAPSHOT_HEADER],
            "authors": authors.iter().map(Key32::hex).collect::<Vec<_>>(),
            "#d": d_tags,
            "limit": d_tags.len(),
        }))
    }

    fn unexplained_blocks(&self) -> Vec<(Key32, u64)> {
        let scan = self.scan.lock().unwrap();
        let script = scan.hub_script.clone().unwrap_or_default();
        scan.blocks
            .iter()
            .filter(|b| b.unexplained)
            .map(|b| {
                let sats = b
                    .coinbase
                    .iter()
                    .filter(|o| o.script == script)
                    .map(|o| o.value)
                    .sum();
                (b.hash, sats)
            })
            .collect()
    }

    fn relay_rotations(&self, authors: &[Key32]) -> Vec<Event> {
        if self.relays.is_empty() {
            return Vec::new();
        }
        let rotation = hubledger::nostr::kinds::KEY_ROTATION;
        let mut events = self.relay_query(&json!({
            "kinds": [rotation],
            "authors": authors.iter().map(Key32::hex).collect::<Vec<_>>(),
        }));
        // A confirmation is by the new key, which the auditor may not know yet.
        let ids: Vec<&str> = events
            .iter()
            .filter(|e| e.tag("new_pubkey").is_some())
            .map(|e| e.id.as_str())
            .collect();
        if !ids.is_empty() {
            let confirmations = self.relay_query(&json!({ "kinds": [rotation], "#e": ids }));
            events.extend(confirmations);
        }
        events
    }

    fn chain_header(&self, height: u32) -> Result<BlockFacts, SourceError> {
        if height > self.tip()? {
            return Err(SourceError::NotFound(format!("no block at {height}")));
        }
        self.rpc.header_facts(height).map_err(other)
    }

    fn chain_reward(&self, height: u32) -> Result<(u64, u64), SourceError> {
        self.rpc.reward(height).map_err(other)
    }

    fn share_tip(&self) -> Result<Option<u32>, SourceError> {
        let fed = self
            .fed
            .as_ref()
            .ok_or_else(|| other("no p2pool_api: the share chain is not read"))?;
        let tip = fed.lock().unwrap().api.tip().map_err(other)?;
        Ok(tip)
    }

    fn share_facts(&self, from: u32, to: u32) -> Result<Vec<ShareFacts>, SourceError> {
        let fed = self
            .fed
            .as_ref()
            .ok_or_else(|| other("no p2pool_api: the share chain is not read"))?;
        let facts = fed
            .lock()
            .unwrap()
            .api
            .share_facts(from, to)
            .map_err(other)?;
        Ok(facts)
    }

    fn upstream_blocks(&self, hub: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
        let script = self.refresh(hub)?.hub_script.clone().unwrap_or_default();
        Ok(self
            .hub_blocks(hub)?
            .into_iter()
            .filter(|b| b.upstream)
            .map(|b| ShareBlock {
                index: 0,
                share_hash: b.hash,
                prev_share: Key32([0; 32]),
                hub_npub: *hub,
                payout_script: script.clone(),
                snapshot_seq: b.seq,
                hub_ledger_root: b.root,
                donation_bps: 0,
                weight: 0,
                height: b.height,
                is_block: true,
                received_ms: 0,
            })
            .collect())
    }
}
