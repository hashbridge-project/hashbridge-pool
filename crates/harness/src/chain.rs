//! A simulated Bitcoin chain: checks proof of work, the prev link, the Merkle
//! root and the witness commitment of submitted blocks, tracks coinbase
//! maturity per script and refuses to spend immature or missing funds. Its
//! mempool holds the transactions tests add ([`SimChain::add_tx`]); templates
//! carry them with their wtxids and a witness commitment, as Bitcoin Core's
//! do, and a block may include them. No transaction validation, no reorgs.
//!
//! For the upstream path's FPPS accounting (TDR 06 step 5) it serves headers
//! (time, median time past, bits), `getblockstats`' subsidy and fees (blocks
//! the rest of the network finds may carry fees, [`SimChain::advance_with_fees`]),
//! and payments from outside the hub's wallet ([`SimChain::pay_external`], an
//! upstream pool paying the hub), which count as the payee's funds once a
//! block confirms them. Its time is a [`Clock`] the test can move.

use anyhow::{bail, Result};
use auditor::Payment;
use fed_sidecar::federation::ChainView;
use hub_api::chain::{witness_commitment_script, ChainBackend, PaymentState, Template};
use hubledger::btc::{self, TxOut};
use hubledger::fpps::{median_time_past, BlockFacts};
use hubledger::target::{from_compact, meets};
use hubledger::util::Clock;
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
    /// The fees `getblockstats` reports for it.
    pub totalfee: u64,
}

/// A mempool transaction: txid and wtxid (internal byte order) and its
/// network serialization.
#[derive(Debug, Clone)]
struct SimTx {
    txid: Hash32,
    wtxid: Hash32,
    raw: Vec<u8>,
}

/// Called with `(height, hash, bits)` of each new tip, inside the chain's
/// lock, so whoever listens sees the tip before anyone can read it from the
/// chain.
pub type TipListener = Box<dyn Fn(u32, Hash32, u32) + Send + Sync>;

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
    clock: Clock,
    blocks: Vec<SimBlock>,
    by_hash: HashMap<Key32, u32>,
    payments: Vec<PaymentRec>,
    /// Payments [`SimChain::pay_external`] made.
    external_in: Vec<Key32>,
    spent_by_script: HashMap<Vec<u8>, u64>,
    mempool: Vec<SimTx>,
    listeners: Vec<TipListener>,
    /// Whether the next payment is lost ([`SimChain::lose_next_payment`]), and those lost.
    lose_next: bool,
    lost: Vec<(Key32, Vec<PaymentRec>)>,
}

impl Inner {
    fn new_tip(&self) {
        let t = self.blocks.last().unwrap();
        for l in &self.listeners {
            l(t.height, t.hash.0, self.bits);
        }
    }
}

pub struct SimChain {
    inner: Mutex<Inner>,
}

impl SimChain {
    pub fn new(bits: u32, maturity: u32) -> Self {
        Self::with_clock(bits, maturity, Clock::default())
    }

    /// A chain whose blocks and templates take their time from `clock`.
    pub fn with_clock(bits: u32, maturity: u32, clock: Clock) -> Self {
        let genesis = SimBlock {
            hash: Key32(hubledger::sha256(b"hashbridge devnet genesis")),
            height: 0,
            time: (clock.now_ms() / 1000) as u32,
            coinbase_outputs: vec![],
            external: true,
            totalfee: 0,
        };
        let mut by_hash = HashMap::new();
        by_hash.insert(genesis.hash, 0);
        Self {
            inner: Mutex::new(Inner {
                bits,
                maturity,
                clock,
                blocks: vec![genesis],
                by_hash,
                payments: vec![],
                external_in: vec![],
                spent_by_script: HashMap::new(),
                mempool: vec![],
                listeners: vec![],
                lose_next: false,
                lost: vec![],
            }),
        }
    }

    /// The chain's difficulty bits.
    pub fn bits(&self) -> u32 {
        self.inner.lock().unwrap().bits
    }

    /// Call `f` with each new tip (see [`TipListener`]).
    pub fn on_tip(&self, f: TipListener) {
        self.inner.lock().unwrap().listeners.push(f);
    }

    /// Add a transaction (network serialization, with or without witness) to
    /// the mempool: templates carry it until a block includes it. Returns its
    /// txid.
    pub fn add_tx(&self, raw: Vec<u8>) -> Result<Hash32> {
        // `parse_block` computes txids over the legacy serialization: read
        // the transaction as a block's only one.
        let mut block = vec![0u8; 80];
        block.push(1);
        block.extend_from_slice(&raw);
        let (_, txs) =
            btc::parse_block(&block).map_err(|e| anyhow::anyhow!("not a transaction: {e:?}"))?;
        let txid = txs[0].txid;
        let wtxid = hubledger::sha256d(&raw);
        let mut g = self.inner.lock().unwrap();
        if !g.mempool.iter().any(|t| t.txid == txid) {
            g.mempool.push(SimTx { txid, wtxid, raw });
        }
        Ok(txid)
    }

    /// Transactions in the mempool.
    pub fn mempool_len(&self) -> usize {
        self.inner.lock().unwrap().mempool.len()
    }

    pub fn height(&self) -> u32 {
        self.inner.lock().unwrap().blocks.len() as u32 - 1
    }

    pub fn blocks(&self) -> Vec<SimBlock> {
        self.inner.lock().unwrap().blocks.clone()
    }

    /// The top `depth` blocks lose a race and leave the chain.
    pub fn reorg(&self, depth: u32) {
        let mut g = self.inner.lock().unwrap();
        for _ in 0..depth {
            if let Some(gone) = g.blocks.pop() {
                g.by_hash.remove(&gone.hash);
            }
        }
    }

    /// Mine `n` blocks found by the rest of the network.
    pub fn advance(&self, n: u32) {
        self.advance_with_fees(n, 0);
    }

    /// Mine `n` blocks found by the rest of the network, each with
    /// `totalfee` sats of fees.
    pub fn advance_with_fees(&self, n: u32, totalfee: u64) {
        let mut g = self.inner.lock().unwrap();
        for _ in 0..n {
            let height = g.blocks.len() as u32;
            let last = g.blocks.last().unwrap();
            let prev = last.hash;
            let time = ((g.clock.now_ms() / 1000) as u32).max(last.time + 1);
            let hash = Key32(hubledger::sha256(
                &[prev.0.as_slice(), b"external"].concat(),
            ));
            g.by_hash.insert(hash, height);
            g.blocks.push(SimBlock {
                hash,
                height,
                time,
                coinbase_outputs: vec![],
                external: true,
                totalfee,
            });
            g.new_tip();
        }
    }

    /// A payment of `sats` to `script` from outside the chain's wallets (an
    /// upstream pool paying the hub): in the next block, and the payee's
    /// funds from then on. Returns its txid.
    pub fn pay_external(&self, script: &[u8], sats: u64) -> Hash32 {
        let mut g = self.inner.lock().unwrap();
        let height = g.blocks.len() as u32;
        let mut ser = b"external payment".to_vec();
        ser.extend_from_slice(&(g.payments.len() as u64).to_le_bytes());
        ser.extend_from_slice(script);
        let txid = Key32(hubledger::sha256d(&ser));
        g.payments.push(PaymentRec {
            txid,
            vout: 0,
            script: script.to_vec(),
            sats,
            height,
        });
        g.external_in.push(txid);
        txid.0
    }

    /// The next payment the hub sends leaves its wallet and never reaches the network, as
    /// when its node is killed before relaying it: no block has it until it is sent again.
    pub fn lose_next_payment(&self) {
        self.inner.lock().unwrap().lose_next = true;
    }

    /// The chain's clock.
    pub fn clock(&self) -> Clock {
        self.inner.lock().unwrap().clock.clone()
    }

    fn facts(g: &Inner, height: u32) -> Option<BlockFacts> {
        let b = g.blocks.get(height as usize)?;
        let times: Vec<u32> = g.blocks[..=height as usize]
            .iter()
            .map(|b| b.time)
            .collect();
        Some(BlockFacts {
            height,
            time: b.time,
            mediantime: median_time_past(&times, height as usize),
            bits: g.bits,
        })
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
        // Confirmed payments from outside the chain's wallets.
        let received: u64 = g
            .payments
            .iter()
            .filter(|p| p.script == script && p.height <= tip && g.external_in.contains(&p.txid))
            .map(|p| p.sats)
            .sum();
        (matured + received).saturating_sub(g.spent_by_script.get(script).copied().unwrap_or(0))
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
        let now = (g.clock.now_ms() / 1000) as u32;
        let wtxids: Vec<Hash32> = g.mempool.iter().map(|t| t.wtxid).collect();
        Ok(Template {
            height: tip.height + 1,
            prev_hash: tip.hash.0,
            version: 0x2000_0000,
            bits: g.bits,
            curtime: now.max(tip.time + 1),
            mintime: tip.time.saturating_sub(3600),
            coinbase_value: SUBSIDY,
            txids: g.mempool.iter().map(|t| t.txid).collect(),
            txs: g.mempool.iter().map(|t| t.raw.clone()).collect(),
            witness_commitment: Some(witness_commitment_script(&wtxids)),
            wtxids,
        })
    }

    fn tip(&self) -> Result<(u32, Hash32)> {
        let g = self.inner.lock().unwrap();
        let t = g.blocks.last().unwrap();
        Ok((t.height, t.hash.0))
    }

    fn submit_block(&self, block: &[u8]) -> Result<Option<String>> {
        let (header, txs) = match btc::parse_block(block) {
            Ok(b) => b,
            Err(e) => return Ok(Some(format!("bad-blk: {e:?}"))),
        };
        if txs.is_empty() {
            return Ok(Some("bad-blk-length".into()));
        }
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
        let txids: Vec<Hash32> = txs.iter().map(|t| t.txid).collect();
        if btc::merkle_root_from_branch(&txids[0], &btc::merkle_branch(&txids[1..]))
            != header.merkle_root
        {
            return Ok(Some("bad-txnmrklroot".into()));
        }
        // Every other transaction comes from the mempool; the witness
        // commitment, when the coinbase has one, commits their wtxids.
        let mut wtxids = Vec::new();
        for txid in &txids[1..] {
            match g.mempool.iter().find(|t| t.txid == *txid) {
                Some(t) => wtxids.push(t.wtxid),
                None => return Ok(Some("bad-txns-inputs-missingorspent".into())),
            }
        }
        let outs = txs[0].outputs.clone();
        match outs
            .iter()
            .rev()
            .find(|o| btc::is_witness_commitment(&o.script))
        {
            Some(o) if o.script[..38] != witness_commitment_script(&wtxids)[..] => {
                return Ok(Some("bad-witness-merkle-match".into()))
            }
            None if wtxids.iter().zip(&txids[1..]).any(|(w, t)| w != t) => {
                return Ok(Some("unexpected-witness".into()))
            }
            _ => {}
        }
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
            totalfee: 0,
        });
        g.mempool.retain(|t| !txids.contains(&t.txid));
        g.new_tip();
        Ok(None)
    }

    fn coinbase_at(&self, height: u32) -> Result<Option<(Hash32, Vec<TxOut>)>> {
        let g = self.inner.lock().unwrap();
        Ok(g.blocks
            .get(height as usize)
            .map(|b| (b.hash.0, b.coinbase_outputs.clone())))
    }

    fn header_at(&self, height: u32) -> Result<Option<hub_api::chain::HeaderInfo>> {
        let g = self.inner.lock().unwrap();
        Ok(
            Self::facts(&g, height).map(|facts| hub_api::chain::HeaderInfo {
                hash: g.blocks[height as usize].hash.0,
                facts,
            }),
        )
    }

    fn reward_at(&self, height: u32) -> Result<(u64, u64)> {
        let g = self.inner.lock().unwrap();
        match g.blocks.get(height as usize) {
            Some(b) => Ok((SUBSIDY, b.totalfee)),
            None => bail!("no block at {height}"),
        }
    }

    fn block_txs_at(&self, height: u32) -> Result<Option<(Hash32, Vec<btc::BlockTx>)>> {
        let hash = {
            let g = self.inner.lock().unwrap();
            match g.blocks.get(height as usize) {
                Some(b) => b.hash,
                None => return Ok(None),
            }
        };
        let txs = auditor::node::BlockReader::block_txs(self, &hash)?;
        Ok(Some((hash.0, txs)))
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
        let recs: Vec<PaymentRec> = outputs
            .iter()
            .enumerate()
            .map(|(i, o)| PaymentRec {
                txid,
                vout: i as u32,
                script: o.script.clone(),
                sats: o.value,
                height,
            })
            .collect();
        if std::mem::take(&mut g.lose_next) {
            g.lost.push((txid, recs));
        } else {
            g.payments.extend(recs);
        }
        *g.spent_by_script.entry(from_script.to_vec()).or_default() += total;
        Ok(txid.0)
    }

    /// A lost payment sent again is in the next block.
    fn resend_payment(&self, txid: &Hash32) -> Result<PaymentState> {
        let mut g = self.inner.lock().unwrap();
        let tip = g.blocks.len() as u32 - 1;
        if let Some(p) = g.payments.iter().find(|p| p.txid.0 == *txid) {
            return Ok(if p.height <= tip {
                PaymentState::Confirmed(p.height)
            } else {
                PaymentState::Pending
            });
        }
        let Some(i) = g.lost.iter().position(|(id, _)| id.0 == *txid) else {
            bail!("no payment {}", hex::encode(txid));
        };
        let (_, recs) = g.lost.remove(i);
        g.payments.extend(recs.into_iter().map(|r| PaymentRec {
            height: tip + 1,
            ..r
        }));
        Ok(PaymentState::Pending)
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

    fn header_facts(&self, height: u32) -> Result<BlockFacts> {
        let g = self.inner.lock().unwrap();
        Self::facts(&g, height).ok_or_else(|| anyhow::anyhow!("no block at {height}"))
    }

    fn reward(&self, height: u32) -> Result<(u64, u64)> {
        ChainBackend::reward_at(self, height)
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
