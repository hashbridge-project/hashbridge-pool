//! Sources for a standalone hub, which has no sharechain: each block the hub finds
//! is its hub-share, so the Bitcoin chain is both the commitment record (the
//! coinbase's `OP_RETURN "HBR1" || hub_ledger_root`) and the payment record. Read
//! from the miner's own node over RPC; blocks are parsed from raw bytes so amounts
//! stay integers.
//!
//! The hub is asked one thing per block, which snapshot it committed (`/window`),
//! and the coinbase then has to agree with that snapshot's signed header (rule 3).

use crate::sources::{hub_get, Payment, SourceError, Sources};
use fed_sidecar::federation::{BlockRecord, HubPaid, ShareBlock};
use fed_sidecar::ipc::PaidShare;
use hub_api::bitcoind::BitcoindRpc;
use hubledger::btc::{self, TxOut};
use hubledger::canon::Envelope;
use hubledger::nostr::Event;
use hubledger::{Key32, SigningKey};
use serde_json::json;
use std::sync::Mutex;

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
}

/// A block the hub found, as the chain shows it plus the snapshot the hub names.
struct HubBlock {
    height: u32,
    hash: Key32,
    root: Key32,
    seq: u32,
    /// Coinbase value paid to the hub's script.
    value: u64,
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
    rpc: BitcoindRpc,
    /// Outputs to this script are collected as payments (rule 5).
    miner_script: Option<Vec<u8>>,
    from_height: u32,
    scan: Mutex<Scan>,
}

fn other(e: impl std::fmt::Display) -> SourceError {
    SourceError::Other(e.to_string())
}

impl NodeSources {
    pub fn new(
        hub_api: String,
        rpc: BitcoindRpc,
        miner_script: Option<Vec<u8>>,
        from_height: u32,
    ) -> Self {
        Self {
            hub_api,
            rpc,
            miner_script,
            from_height,
            scan: Mutex::new(Scan::default()),
        }
    }

    fn block_hash_at(&self, height: u32) -> Result<Key32, SourceError> {
        let h = self
            .rpc
            .query("getblockhash", json!([height]))
            .map_err(other)?;
        let s = h
            .as_str()
            .ok_or_else(|| other("getblockhash: not a string"))?;
        Ok(Key32(btc::from_display_hex(s).map_err(other)?))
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
            let raw = self
                .rpc
                .query("getblock", json!([btc::display_hex(&hash.0), 0]))
                .map_err(other)?;
            let bytes = hex::decode(raw.as_str().unwrap_or("")).map_err(other)?;
            let (_, txs) = btc::parse_block(&bytes).map_err(other)?;
            let mut payments = Vec::new();
            if let Some(script) = &self.miner_script {
                for tx in &txs {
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
            });
        }
        Ok(scan)
    }

    fn tip(&self) -> Result<u32, SourceError> {
        let t = self.rpc.query("getblockcount", json!([])).map_err(other)?;
        t.as_u64()
            .map(|h| h as u32)
            .ok_or_else(|| other("getblockcount: not a number"))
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
                    Ok(env) if &env.hub_npub == hub && env.verify() => env.body["shares"][0]
                        ["snapshot_seq"]
                        .as_u64()
                        .map(|s| s as u32),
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
        let script = self
            .scan
            .lock()
            .unwrap()
            .hub_script
            .clone()
            .unwrap_or_default();
        Ok(blocks
            .into_iter()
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
        Ok(self
            .hub_blocks(&hub)?
            .into_iter()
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
                    }],
                }],
                matured: b.height + maturity <= tip,
            })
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

    fn publish_evidence(&self, _ev: &Event) -> Result<(), SourceError> {
        // No Nostr relay client yet; `auditor evidence` prints the events instead.
        Ok(())
    }
}
