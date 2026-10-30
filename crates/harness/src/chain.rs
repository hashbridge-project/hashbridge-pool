//! A simulated Bitcoin chain: checks proof of work, the prev link and the Merkle
//! root of submitted blocks, tracks coinbase maturity per script and refuses to
//! spend immature or missing funds. No mempool, no fees, no reorgs.

use anyhow::{bail, Result};
use auditor::Payment;
use fed_sidecar::federation::ChainView;
use hub_api::chain::{ChainBackend, Template};
use hubledger::btc::{self, Header, TxOut};
use hubledger::ser::Reader;
use hubledger::target::{from_compact, meets};
use hubledger::util::now_ms;
use hubledger::{Hash32, Key32};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Mutex;

pub const SUBSIDY: u64 = 312_500_000;

#[derive(Debug, Clone, Serialize)]
pub struct SimBlock {
    pub hash: Key32,
    pub height: u32,
    pub time: u32,
    pub coinbase_outputs: Vec<TxOut>,
    pub external: bool,
}

#[derive(Debug, Clone)]
struct PaymentRec {
    txid: Key32,
    vout: u32,
    script: Vec<u8>,
    sats: u64,
    height: u32,
}

struct Inner {
    bits: u32,
    maturity: u32,
    blocks: Vec<SimBlock>,
    by_hash: HashMap<Key32, u32>,
    payments: Vec<PaymentRec>,
    spent_by_script: HashMap<Vec<u8>, u64>,
}

pub struct SimChain {
    inner: Mutex<Inner>,
}

impl SimChain {
    pub fn new(bits: u32, maturity: u32) -> Self {
        let genesis = SimBlock {
            hash: Key32(hubledger::sha256(b"hashbridge devnet genesis")),
            height: 0,
            time: (now_ms() / 1000) as u32,
            coinbase_outputs: vec![],
            external: true,
        };
        let mut by_hash = HashMap::new();
        by_hash.insert(genesis.hash, 0);
        Self {
            inner: Mutex::new(Inner {
                bits,
                maturity,
                blocks: vec![genesis],
                by_hash,
                payments: vec![],
                spent_by_script: HashMap::new(),
            }),
        }
    }

    pub fn height(&self) -> u32 {
        self.inner.lock().unwrap().blocks.len() as u32 - 1
    }

    pub fn blocks(&self) -> Vec<SimBlock> {
        self.inner.lock().unwrap().blocks.clone()
    }

    /// Mine `n` blocks found by the rest of the network.
    pub fn advance(&self, n: u32) {
        let mut g = self.inner.lock().unwrap();
        for _ in 0..n {
            let height = g.blocks.len() as u32;
            let prev = g.blocks.last().unwrap().hash;
            let hash = Key32(hubledger::sha256(
                &[prev.0.as_slice(), b"external"].concat(),
            ));
            g.by_hash.insert(hash, height);
            g.blocks.push(SimBlock {
                hash,
                height,
                time: (now_ms() / 1000) as u32,
                coinbase_outputs: vec![],
                external: true,
            });
        }
    }

    /// Matured coinbase value paid to `script`, minus what it already spent.
    pub fn spendable(&self, script: &[u8]) -> u64 {
        let g = self.inner.lock().unwrap();
        Self::spendable_locked(&g, script)
    }

    fn spendable_locked(g: &Inner, script: &[u8]) -> u64 {
        let tip = g.blocks.len() as u32 - 1;
        let matured: u64 = g
            .blocks
            .iter()
            .filter(|b| b.height + g.maturity <= tip)
            .flat_map(|b| b.coinbase_outputs.iter())
            .filter(|o| o.script == script)
            .map(|o| o.value)
            .sum();
        matured - g.spent_by_script.get(script).copied().unwrap_or(0)
    }

    pub fn payments_to(&self, script: &[u8]) -> Vec<Payment> {
        let g = self.inner.lock().unwrap();
        g.payments
            .iter()
            .filter(|p| p.script == script)
            .map(|p| Payment {
                txid: p.txid,
                vout: p.vout,
                sats: p.sats,
                height: p.height,
            })
            .collect()
    }
}

impl ChainBackend for SimChain {
    fn template(&self) -> Result<Template> {
        let g = self.inner.lock().unwrap();
        let tip = g.blocks.last().unwrap();
        let now = (now_ms() / 1000) as u32;
        Ok(Template {
            height: tip.height + 1,
            prev_hash: tip.hash.0,
            version: 0x2000_0000,
            bits: g.bits,
            curtime: now.max(tip.time + 1),
            mintime: tip.time.saturating_sub(3600),
            coinbase_value: SUBSIDY,
            txids: vec![],
            txs: vec![],
            witness_commitment: None,
        })
    }

    fn tip(&self) -> Result<(u32, Hash32)> {
        let g = self.inner.lock().unwrap();
        let t = g.blocks.last().unwrap();
        Ok((t.height, t.hash.0))
    }

    fn submit_block(&self, block: &[u8]) -> Result<Option<String>> {
        if block.len() < 81 {
            return Ok(Some("block too short".into()));
        }
        let header = Header::from_bytes(block[..80].try_into().unwrap());
        let mut r = Reader::new(&block[80..]);
        let n = r.compact_size()?;
        if n != 1 {
            return Ok(Some("devnet blocks carry only the coinbase".into()));
        }
        let cb = &block[80 + 1..];
        let hash = Key32(header.hash());
        let mut g = self.inner.lock().unwrap();
        if g.by_hash.contains_key(&hash) {
            return Ok(Some("duplicate".into()));
        }
        let tip = g.blocks.last().unwrap().clone();
        if header.prev_hash != tip.hash.0 {
            return Ok(Some("prev-blk-not-tip".into()));
        }
        if header.bits != g.bits || !meets(&hash.0, from_compact(g.bits)) {
            return Ok(Some("high-hash".into()));
        }
        if btc::txid(cb) != header.merkle_root {
            return Ok(Some("bad-txnmrklroot".into()));
        }
        let outs = match btc::parse_outputs(cb) {
            Ok(o) => o,
            Err(e) => return Ok(Some(format!("bad-cb: {e}"))),
        };
        let total: u64 = outs.iter().map(|o| o.value).sum();
        if total > SUBSIDY {
            return Ok(Some("bad-cb-amount".into()));
        }
        let height = tip.height + 1;
        g.by_hash.insert(hash, height);
        g.blocks.push(SimBlock {
            hash,
            height,
            time: header.time,
            coinbase_outputs: outs,
            external: false,
        });
        Ok(None)
    }

    fn coinbase_at(&self, height: u32) -> Result<Option<(Hash32, Vec<TxOut>)>> {
        let g = self.inner.lock().unwrap();
        Ok(g.blocks
            .get(height as usize)
            .map(|b| (b.hash.0, b.coinbase_outputs.clone())))
    }

    fn send_payments(&self, from_script: &[u8], outputs: &[TxOut]) -> Result<Hash32> {
        let mut g = self.inner.lock().unwrap();
        let total: u64 = outputs.iter().map(|o| o.value).sum();
        let avail = Self::spendable_locked(&g, from_script);
        if total > avail {
            bail!("insufficient matured funds: need {total}, have {avail}");
        }
        let mut ser = from_script.to_vec();
        ser.extend_from_slice(&(g.payments.len() as u64).to_le_bytes());
        for o in outputs {
            ser.extend_from_slice(&o.value.to_le_bytes());
            ser.extend_from_slice(&o.script);
        }
        let txid = Key32(hubledger::sha256d(&ser));
        let height = g.blocks.len() as u32 - 1;
        for (i, o) in outputs.iter().enumerate() {
            g.payments.push(PaymentRec {
                txid,
                vout: i as u32,
                script: o.script.clone(),
                sats: o.value,
                height,
            });
        }
        *g.spent_by_script.entry(from_script.to_vec()).or_default() += total;
        Ok(txid.0)
    }
}

/// The auditor reads the sim chain as it would a node: each block holds its
/// coinbase and the hub's payment transactions recorded at its height.
impl auditor::node::BlockReader for SimChain {
    fn tip(&self) -> Result<u32> {
        Ok(self.height())
    }

    fn block_hash(&self, height: u32) -> Result<Key32> {
        let g = self.inner.lock().unwrap();
        match g.blocks.get(height as usize) {
            Some(b) => Ok(b.hash),
            None => bail!("no block at {height}"),
        }
    }

    fn block_txs(&self, hash: &Key32) -> Result<Vec<btc::BlockTx>> {
        let g = self.inner.lock().unwrap();
        let Some(&height) = g.by_hash.get(hash) else {
            bail!("no block {}", hash.short());
        };
        let b = &g.blocks[height as usize];
        let mut txs = vec![btc::BlockTx {
            txid: hubledger::sha256d(&[&hash.0[..], b"coinbase"].concat()),
            outputs: b.coinbase_outputs.clone(),
        }];
        for p in g.payments.iter().filter(|p| p.height == height) {
            if txs.last().map(|t| t.txid) != Some(p.txid.0) {
                txs.push(btc::BlockTx {
                    txid: p.txid.0,
                    outputs: vec![],
                });
            }
            txs.last_mut().unwrap().outputs.push(TxOut {
                value: p.sats,
                script: p.script.clone(),
            });
        }
        Ok(txs)
    }
}

impl ChainView for SimChain {
    fn tip_height(&self) -> u32 {
        self.height()
    }

    fn block_height(&self, hash: &Key32) -> Option<u32> {
        self.inner.lock().unwrap().by_hash.get(hash).copied()
    }
}
