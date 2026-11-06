//! The chain read from an Esplora API (Reference schemas, `[sources] bitcoin`), for
//! a miner on a community hub, who runs no node (spec §8).
//!
//! An explorer is someone else's server, so what it says is checked wherever the
//! chain itself can check it:
//!
//! - Every header is rebuilt from the fields the explorer serves and must hash to
//!   the block it names; its bits must be a target the chain allows (no easier
//!   than its proof-of-work limit) and its hash must meet them.
//! - Headers read in a run are linked by `prev_hash`, and on mainnet and signet
//!   their bits follow the retarget rules: unchanged within a 2016-block period,
//!   and no more than four times easier across one. From an anchor (the block a
//!   miner names in `anchor_height` and `anchor_hash`, and the one the last run
//!   read 12 deep, `[rules] state_file`) no block may be easier than four times
//!   per period since, and a run's chain must still hold the last run's block.
//! - A block's transactions must match its merkle root, with no txid twice (Bitcoin
//!   Core's mutated-block check: a duplicated last transaction keeps the root and
//!   would count a payment twice).
//! - Header time and bits come from those headers, the median time past from the
//!   eleven ending at a block, and a block's reward from its coinbase, whose merkle
//!   branch must reach the header's root.
//!
//! What it can still do: hide a block, or report a chain that is not the best one,
//! as long as each block in it carries real work at a difficulty those rules allow.
//! On mainnet, from an anchor on, that costs as much as mining it; before any anchor
//! it chooses the difficulty a run starts from. Nowhere else does it cost anything:
//! a signet block's authority is its signature (BIP325), which this reader does not
//! check, and its proof of work is far below difficulty 1; testnet4 and regtest
//! allow blocks at the proof-of-work limit. On those chains the explorer is
//! trusted, and the report says so ([`EsploraReader`]'s `trusted`). A miner who
//! needs those answers too runs a node (`[sources.bitcoind]`).
//!
//! `reward` reads the coinbase instead of paging every transaction's fee, so its
//! `totalfee` is what the coinbase claimed. A block that claims less than its fees
//! differs from `getblockstats` there, and rule 9 reports that day against this
//! reader; a node's answer settles it.

use crate::node::BlockReader;
use anyhow::{anyhow, bail, Context, Result};
use hubledger::btc::{self, BlockTx, Header};
use hubledger::fpps::{median_time_past, BlockFacts};
use hubledger::target::{self, U256};
use hubledger::Key32;
use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// Bitcoin's block weight limit bounds a raw block well below this.
const MAX_BLOCK_BYTES: u64 = 8_000_000;
const TIMEOUT: Duration = Duration::from_secs(30);
const ATTEMPTS: u32 = 5;
/// Blocks between retargets.
const RETARGET: u32 = 2016;
/// What `/blocks/:height` serves: that block and the nine below it.
const BATCH: u32 = 10;

pub struct EsploraReader {
    base: String,
    chain: String,
    halving_interval: u32,
    /// Headers checked this run, by height. Two at neighbouring heights are linked.
    headers: Mutex<BTreeMap<u32, Header>>,
    /// Blocks the difficulty is held to from: `(height, target)`.
    anchors: Mutex<Vec<(u32, U256)>>,
    /// `anchor_height` and `anchor_hash`, until checked.
    configured: Mutex<Option<(u32, Key32)>>,
    tip: AtomicU32,
}

impl EsploraReader {
    pub fn new(base: &str, chain: &str) -> Self {
        Self {
            base: base.trim_end_matches('/').to_string(),
            chain: chain.to_string(),
            halving_interval: if chain == "regtest" { 150 } else { 210_000 },
            headers: Mutex::new(BTreeMap::new()),
            anchors: Mutex::new(Vec::new()),
            configured: Mutex::new(None),
            tip: AtomicU32::new(0),
        }
    }

    /// A block the miner knows is on the chain (from its own wallet, or another
    /// explorer): the explorer's chain must hold it, and the difficulty after it is
    /// held to its own.
    pub fn with_anchor(self, height: u32, hash: Key32) -> Self {
        *self.configured.lock().unwrap() = Some((height, hash));
        self
    }

    /// GET with backoff: public instances answer bursts with 429.
    fn get(&self, path: &str) -> Result<ureq::Response> {
        let url = format!("{}{path}", self.base);
        let mut wait = Duration::from_millis(500);
        for attempt in 1..=ATTEMPTS {
            match hub_api::http().get(&url).timeout(TIMEOUT).call() {
                Ok(r) => return Ok(r),
                Err(ureq::Error::Status(code, _)) if code != 429 && code < 500 => {
                    bail!("esplora {url}: HTTP {code}")
                }
                Err(e) if attempt == ATTEMPTS => return Err(anyhow!("esplora {url}: {e}")),
                Err(_) => {
                    std::thread::sleep(wait);
                    wait *= 2;
                }
            }
        }
        unreachable!("the last attempt returns")
    }

    fn bytes(&self, path: &str) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.get(path)?
            .into_reader()
            .take(MAX_BLOCK_BYTES + 1)
            .read_to_end(&mut out)?;
        if out.len() as u64 > MAX_BLOCK_BYTES {
            bail!("esplora {path}: larger than any block");
        }
        Ok(out)
    }

    fn text(&self, path: &str) -> Result<String> {
        let body = String::from_utf8(self.bytes(path)?).context("esplora: not text")?;
        Ok(body.trim().to_string())
    }

    fn json(&self, path: &str) -> Result<serde_json::Value> {
        serde_json::from_str(&self.text(path)?).with_context(|| format!("esplora {path}"))
    }

    fn subsidy(&self, height: u32) -> u64 {
        match height / self.halving_interval {
            halvings @ 0..=63 => 50_0000_0000u64 >> halvings,
            _ => 0,
        }
    }

    /// Read and check the headers at `top` and the nine below it.
    fn read_batch(&self, top: u32) -> Result<()> {
        let list = self.json(&format!("/blocks/{top}"))?;
        let mut batch = BTreeMap::new();
        for (i, b) in list
            .as_array()
            .into_iter()
            .flatten()
            .take(BATCH as usize)
            .enumerate()
        {
            let Some(want) = top.checked_sub(i as u32) else {
                break;
            };
            let header = header_from_json(b, want)?;
            check_work(&header, &self.chain)?;
            batch.insert(want, header);
        }
        if !batch.contains_key(&top) {
            bail!("esplora /blocks/{top} does not hold block {top}");
        }
        check_links(&batch, &self.chain)?;
        for (&h, header) in &batch {
            self.check_anchored(h, header)?;
        }
        let mut cache = self.headers.lock().unwrap();
        // What this batch says must agree with what was read before; where it does
        // not, the explorer's chain has changed under the run (a reorganisation, or
        // another answer), and the run goes on from this one.
        let agrees = batch
            .iter()
            .all(|(h, x)| cache.get(h).is_none_or(|c| c.hash() == x.hash()))
            && joins(&cache, &batch, &self.chain);
        if !agrees {
            tracing::warn!("esplora: its chain changed during the run; reading on from {top}");
            cache.clear();
        }
        cache.extend(batch);
        Ok(())
    }

    /// The checked header at `height`.
    fn header(&self, height: u32) -> Result<Header> {
        if let Some(h) = self.headers.lock().unwrap().get(&height) {
            return Ok(*h);
        }
        let mut tip = self.tip.load(Ordering::Relaxed);
        if height > tip {
            tip = self.tip()?;
            if height > tip {
                bail!("esplora: no block at {height}, its tip is {tip}");
            }
        }
        self.read_batch(height.saturating_add(BATCH - 1).min(tip))?;
        self.headers
            .lock()
            .unwrap()
            .get(&height)
            .copied()
            .ok_or_else(|| anyhow!("esplora: no header at {height}"))
    }

    /// The anchors, with the configured one checked against the chain on first use.
    fn anchors(&self) -> Result<Vec<(u32, U256)>> {
        // Taken while it is checked: checking reads headers, which ask for anchors.
        let pending = self.configured.lock().unwrap().take();
        if let Some((height, hash)) = pending {
            if let Err(e) = self.anchor(height, &hash) {
                *self.configured.lock().unwrap() = pending;
                return Err(e.context("the configured anchor (anchor_height, anchor_hash)"));
            }
        }
        Ok(self.anchors.lock().unwrap().clone())
    }

    /// On mainnet and signet, no easier than four times per retarget period after
    /// each anchor at or below it.
    fn check_anchored(&self, height: u32, header: &Header) -> Result<()> {
        let anchors = self.anchors()?;
        if !retargets(&self.chain) {
            return Ok(());
        }
        let target = target::from_compact(header.bits);
        for (a, at) in anchors {
            if height >= a && target > easiest_after(at, a, height) {
                bail!(
                    "esplora: block {height} has bits {:08x}, easier than the chain allows {} \
                     blocks after the anchor at {a}",
                    header.bits,
                    height - a
                );
            }
        }
        Ok(())
    }
}

/// A header rebuilt from Esplora's JSON for one block, which must hash to its `id`.
fn header_from_json(b: &serde_json::Value, height: u32) -> Result<Header> {
    let id = b["id"].as_str().unwrap_or("");
    let field = |k: &str| {
        b[k].as_i64()
            .ok_or_else(|| anyhow!("esplora block {id}: no {k}"))
    };
    if field("height")? != i64::from(height) {
        bail!("esplora: block {id} served as height {height}");
    }
    let hash32 = |k: &str| -> Result<[u8; 32]> {
        match b[k].as_str() {
            Some(s) => {
                Ok(btc::from_display_hex(s).with_context(|| format!("esplora block {id}: {k}"))?)
            }
            // The genesis block has none before it.
            None if k == "previousblockhash" && height == 0 => Ok([0; 32]),
            None => bail!("esplora block {id}: no {k}"),
        }
    };
    let header = Header {
        version: field("version")? as u32,
        prev_hash: hash32("previousblockhash")?,
        merkle_root: hash32("merkle_root")?,
        time: field("timestamp")? as u32,
        bits: field("bits")? as u32,
        nonce: field("nonce")? as u32,
    };
    if btc::display_hex(&header.hash()) != id {
        bail!("esplora: block {id} at {height} does not hash to its id");
    }
    Ok(header)
}

/// A header's bits are a target `chain` allows, and its hash meets them.
fn check_work(header: &Header, chain: &str) -> Result<()> {
    let shown = btc::display_hex(&header.hash());
    let Some(t) = target::pow_target(header.bits, chain) else {
        bail!(
            "block {shown}: bits {:08x} are no target {chain} allows",
            header.bits
        );
    };
    if !target::meets(&header.hash(), t) {
        bail!("block {shown} does not meet its own target");
    }
    Ok(())
}

/// Whether `chain` retargets as mainnet does, with no blocks at the limit allowed
/// between: mainnet and signet. Testnet4 mines at the limit after 20 minutes, and
/// regtest never retargets.
fn retargets(chain: &str) -> bool {
    matches!(chain, "mainnet" | "main" | "bitcoin" | "signet")
}

/// Whether bits `next`, at `height`, may follow bits `prev` at the height below.
pub fn bits_follow(chain: &str, height: u32, prev: u32, next: u32) -> bool {
    if !retargets(chain) {
        return true;
    }
    if height % RETARGET != 0 {
        return next == prev;
    }
    // A retarget: no more than four times easier (Core clamps the timespan, then
    // rounds the target down to compact).
    target::from_compact(next) <= target::from_compact(prev).saturating_mul(U256::from(4u8))
}

/// The easiest target a block at `height` may have, `anchor` its target at `at`:
/// four times easier per retarget since.
pub fn easiest_after(anchor: U256, at: u32, height: u32) -> U256 {
    let periods = (height / RETARGET).saturating_sub(at / RETARGET);
    let shift = 2 * periods as usize;
    if shift >= 256 || (anchor.leading_zeros() as usize) < shift {
        return U256::MAX;
    }
    anchor << shift
}

/// Consecutive headers in `batch` link, and their bits follow the chain's rules.
fn check_links(batch: &BTreeMap<u32, Header>, chain: &str) -> Result<()> {
    for ((&h0, a), (&h1, b)) in batch.iter().zip(batch.iter().skip(1)) {
        if h1 != h0 + 1 {
            bail!("esplora: a batch of headers skips from {h0} to {h1}");
        }
        if b.prev_hash != a.hash() {
            bail!("esplora: block {h1} does not build on block {h0}");
        }
        if !bits_follow(chain, h1, a.bits, b.bits) {
            bail!(
                "esplora: block {h1}'s bits {:08x} cannot follow {:08x}",
                b.bits,
                a.bits
            );
        }
    }
    Ok(())
}

/// Whether `batch` joins what `cache` holds at its ends: the block below its lowest
/// and the one above its highest, where the cache has them.
fn joins(cache: &BTreeMap<u32, Header>, batch: &BTreeMap<u32, Header>, chain: &str) -> bool {
    let (Some((&lo, low)), Some((&hi, high))) = (batch.first_key_value(), batch.last_key_value())
    else {
        return true;
    };
    let below = lo
        .checked_sub(1)
        .and_then(|h| cache.get(&h))
        .is_none_or(|b| low.prev_hash == b.hash() && bits_follow(chain, lo, b.bits, low.bits));
    let above = cache.get(&(hi + 1)).is_none_or(|a| {
        a.prev_hash == high.hash() && bits_follow(chain, hi + 1, high.bits, a.bits)
    });
    below && above
}

/// The checks that make a served block the one its hash names: its header, its
/// transactions under its merkle root, and no transaction twice.
fn verified_txs(hash: &Key32, raw: &[u8], chain: &str) -> Result<Vec<BlockTx>> {
    let (header, txs) = btc::parse_block(raw).map_err(|e| anyhow!("{e:?}"))?;
    let shown = btc::display_hex(&hash.0);
    if header.hash() != hash.0 {
        bail!("esplora served another block for {shown}");
    }
    check_work(&header, chain)?;
    let (coinbase, rest) = txs
        .split_first()
        .ok_or_else(|| anyhow!("block {shown} has no transactions"))?;
    let others: Vec<_> = rest.iter().map(|t| t.txid).collect();
    let root = btc::merkle_root_from_branch(&coinbase.txid, &btc::merkle_branch(&others));
    if root != header.merkle_root {
        bail!("block {shown}: its transactions do not match its merkle root");
    }
    let mut seen = HashSet::new();
    if !txs.iter().all(|t| seen.insert(t.txid)) {
        bail!("block {shown} lists a transaction twice (a mutated block)");
    }
    Ok(txs)
}

/// Esplora's merkle branch hashes, as served, in the order that reaches `root` from
/// `txid` at position 0: they are shown reversed, as txids are, and both orders are
/// tried, since only the right one can reach the root.
fn coinbase_proven(txid: &[u8; 32], merkle: &[serde_json::Value], root: &[u8; 32]) -> bool {
    let parse = |reverse: bool| -> Option<Vec<[u8; 32]>> {
        merkle
            .iter()
            .map(|h| {
                let mut b: [u8; 32] = hex::decode(h.as_str()?).ok()?.try_into().ok()?;
                if reverse {
                    b.reverse();
                }
                Some(b)
            })
            .collect()
    };
    [true, false].into_iter().any(|reverse| {
        parse(reverse).is_some_and(|branch| &btc::merkle_root_from_branch(txid, &branch) == root)
    })
}

impl BlockReader for EsploraReader {
    fn tip(&self) -> Result<u32> {
        let tip = self
            .text("/blocks/tip/height")?
            .parse()
            .context("esplora tip height")?;
        self.tip.store(tip, Ordering::Relaxed);
        Ok(tip)
    }

    fn block_hash(&self, height: u32) -> Result<Key32> {
        Ok(Key32(self.header(height)?.hash()))
    }

    fn block_txs(&self, hash: &Key32) -> Result<Vec<BlockTx>> {
        let shown = btc::display_hex(&hash.0);
        verified_txs(
            hash,
            &self.bytes(&format!("/block/{shown}/raw"))?,
            &self.chain,
        )
    }

    fn header_facts(&self, height: u32) -> Result<BlockFacts> {
        let from = height.saturating_sub(10);
        let mut times = Vec::new();
        for h in from..=height {
            times.push(self.header(h)?.time);
        }
        let header = self.header(height)?;
        Ok(BlockFacts {
            height,
            time: header.time,
            mediantime: median_time_past(&times, times.len() - 1),
            bits: header.bits,
        })
    }

    fn reward(&self, height: u32) -> Result<(u64, u64)> {
        let header = self.header(height)?;
        let shown = btc::display_hex(&header.hash());
        let txid = self.text(&format!("/block/{shown}/txid/0"))?;
        let bytes = hex::decode(self.text(&format!("/tx/{txid}/hex"))?)
            .with_context(|| format!("esplora tx {txid}"))?;
        let coinbase =
            btc::parse_coinbase(&bytes).map_err(|e| anyhow!("esplora tx {txid}: {e:?}"))?;
        let proof = self.json(&format!("/tx/{txid}/merkle-proof"))?;
        let merkle = proof["merkle"].as_array().cloned().unwrap_or_default();
        if proof["pos"].as_u64() != Some(0)
            || proof["block_height"].as_u64() != Some(u64::from(height))
            || !coinbase_proven(&coinbase.txid, &merkle, &header.merkle_root)
        {
            bail!("esplora: the coinbase it serves for block {height} is not that block's");
        }
        let claimed = coinbase
            .outputs
            .iter()
            .fold(0u64, |a, o| a.saturating_add(o.value));
        let subsidy = self.subsidy(height);
        Ok((subsidy, claimed.saturating_sub(subsidy)))
    }

    fn holds_to_history(&self) -> bool {
        true
    }

    fn trusted(&self) -> Option<String> {
        (!matches!(self.chain.as_str(), "mainnet" | "main" | "bitcoin")).then(|| {
            format!(
                "the chain is read from an Esplora API on {}, where a block costs nothing to \
                 make: signet's are signed (BIP325), which this auditor does not check, and \
                 testnet4's and regtest's may be mined at the proof-of-work limit. The blocks \
                 and payments here are the explorer's word; your own node ([sources.bitcoind]) \
                 is not",
                self.chain
            )
        })
    }

    fn anchor(&self, height: u32, hash: &Key32) -> Result<()> {
        let header = self.header(height)?;
        if header.hash() != hash.0 {
            bail!(
                "esplora's chain does not hold block {} at {height}",
                btc::display_hex(&hash.0)
            );
        }
        let mut anchors = self.anchors.lock().unwrap();
        if !anchors.iter().any(|(h, _)| *h == height) {
            anchors.push((height, target::from_compact(header.bits)));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::serve;
    use hubledger::btc::TxOut;
    use serde_json::json;

    const EASY_BITS: u32 = 0x207f_ffff;

    /// A one-input, no-witness coinbase paying `value`.
    fn coinbase(value: u64) -> Vec<u8> {
        let (c1, c2) = btc::coinbase_parts(
            1,
            &[TxOut {
                value,
                script: vec![0x51],
            }],
        );
        btc::assemble_coinbase(&c1, &[0; 4], &[0; 4], &c2)
    }

    /// A transaction paying `value` to OP_TRUE, spending something.
    fn payment(value: u64) -> Vec<u8> {
        let mut tx = vec![2, 0, 0, 0, 1];
        tx.extend_from_slice(&[9; 36]);
        tx.extend_from_slice(&[0, 0xff, 0xff, 0xff, 0xff, 1]);
        tx.extend_from_slice(&value.to_le_bytes());
        tx.extend_from_slice(&[1, 0x51, 0, 0, 0, 0]);
        tx
    }

    /// A header over `txs` on `prev`, mined at regtest's bits.
    fn mine(prev: [u8; 32], time: u32, txs: &[Vec<u8>]) -> Header {
        let ids: Vec<[u8; 32]> = txs.iter().map(|t| btc::txid(t)).collect();
        let mut h = Header {
            version: 0x2000_0000,
            prev_hash: prev,
            merkle_root: btc::merkle_root_from_branch(&ids[0], &btc::merkle_branch(&ids[1..])),
            time,
            bits: EASY_BITS,
            nonce: 0,
        };
        while !target::meets(&h.hash(), target::from_compact(EASY_BITS)) {
            h.nonce += 1;
        }
        h
    }

    fn raw(h: &Header, txs: &[Vec<u8>]) -> Vec<u8> {
        let mut raw = h.to_bytes().to_vec();
        raw.push(txs.len() as u8);
        for t in txs {
            raw.extend_from_slice(t);
        }
        raw
    }

    fn json_of(h: &Header, height: u32) -> serde_json::Value {
        json!({
            "id": btc::display_hex(&h.hash()),
            "height": height,
            "version": h.version,
            "timestamp": h.time,
            "bits": h.bits,
            "nonce": h.nonce,
            "merkle_root": btc::display_hex(&h.merkle_root),
            "previousblockhash": (height > 0).then(|| btc::display_hex(&h.prev_hash)),
        })
    }

    /// A chain of `n` blocks, each a coinbase paying `50 BTC + i` and a payment.
    struct Chain {
        headers: Vec<Header>,
        txs: Vec<Vec<Vec<u8>>>,
    }

    fn chain(n: u32) -> Chain {
        let (mut headers, mut txs) = (Vec::new(), Vec::new());
        let mut prev = [0; 32];
        for i in 0..n {
            let t = vec![
                coinbase(50_0000_0000 + u64::from(i)),
                payment(1000 + u64::from(i)),
            ];
            let h = mine(prev, 1_700_000_000 + i * 600, &t);
            prev = h.hash();
            headers.push(h);
            txs.push(t);
        }
        Chain { headers, txs }
    }

    impl Chain {
        /// Esplora's routes for this chain.
        fn routes(&self) -> Vec<(String, Vec<u8>)> {
            let tip = self.headers.len() as u32 - 1;
            let mut r = vec![(
                "/blocks/tip/height".to_string(),
                format!("{tip}\n").into_bytes(),
            )];
            for (i, h) in self.headers.iter().enumerate() {
                let height = i as u32;
                let shown = btc::display_hex(&h.hash());
                let list: Vec<_> = (height.saturating_sub(BATCH - 1)..=height)
                    .rev()
                    .map(|k| json_of(&self.headers[k as usize], k))
                    .collect();
                r.push((
                    format!("/blocks/{height}"),
                    serde_json::to_vec(&list).unwrap(),
                ));
                r.push((format!("/block/{shown}/raw"), raw(h, &self.txs[i])));
                let cb = &self.txs[i][0];
                let txid = btc::display_hex(&btc::txid(cb));
                r.push((format!("/block/{shown}/txid/0"), txid.clone().into_bytes()));
                r.push((format!("/tx/{txid}/hex"), hex::encode(cb).into_bytes()));
                let others: Vec<[u8; 32]> = self.txs[i][1..].iter().map(|t| btc::txid(t)).collect();
                let merkle: Vec<String> = btc::merkle_branch(&others)
                    .iter()
                    .map(btc::display_hex)
                    .collect();
                r.push((
                    format!("/tx/{txid}/merkle-proof"),
                    serde_json::to_vec(
                        &json!({"block_height": height, "merkle": merkle, "pos": 0}),
                    )
                    .unwrap(),
                ));
            }
            r
        }
    }

    #[test]
    fn reads_what_a_node_would() {
        let c = chain(14);
        let base = serve(c.routes());
        let r = EsploraReader::new(&format!("{base}/"), "regtest");
        assert_eq!(r.tip().unwrap(), 13);
        let hash = r.block_hash(7).unwrap();
        assert_eq!(hash.0, c.headers[7].hash());
        let txs = r.block_txs(&hash).unwrap();
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0].outputs[0].value, 50_0000_0007);
        let f = r.header_facts(12).unwrap();
        // The median of the eleven times ending at 12: block 7's.
        assert_eq!(
            (f.height, f.time, f.mediantime, f.bits),
            (
                12,
                1_700_000_000 + 12 * 600,
                1_700_000_000 + 7 * 600,
                EASY_BITS
            )
        );
        // Near the start, fewer than eleven.
        assert_eq!(r.header_facts(2).unwrap().mediantime, 1_700_000_000 + 600);
        // Regtest halves every 150 blocks.
        assert_eq!(r.reward(7).unwrap(), (50_0000_0000, 7));
        // The last run's block holds; another at its height does not.
        r.anchor(9, &Key32(c.headers[9].hash())).unwrap();
        assert!(r.anchor(9, &Key32(c.headers[8].hash())).is_err());
        assert!(r.holds_to_history());
    }

    #[test]
    fn refuses_headers_that_do_not_link_or_hash() {
        let c = chain(12);
        // Block 11 built on something other than block 10.
        let mut stray = c.headers.clone();
        stray[11] = mine([7; 32], stray[11].time, &c.txs[11]);
        let other = Chain {
            headers: stray,
            txs: c.txs.clone(),
        };
        let r = EsploraReader::new(&serve(other.routes()), "regtest");
        r.tip().unwrap();
        let e = r.block_hash(11).unwrap_err().to_string();
        assert!(e.contains("does not build on block 10"), "{e}");

        // A header whose fields do not hash to the id served with it: block 7, in
        // the ten below the tip.
        let mut routes = c.routes();
        let mut list: serde_json::Value =
            serde_json::from_slice(&routes.iter().find(|r| r.0 == "/blocks/11").unwrap().1)
                .unwrap();
        list[4]["timestamp"] = json!(1);
        routes.retain(|r| r.0 != "/blocks/11");
        routes.push(("/blocks/11".into(), serde_json::to_vec(&list).unwrap()));
        let r = EsploraReader::new(&serve(routes), "regtest");
        r.tip().unwrap();
        let e = r.block_hash(2).unwrap_err().to_string();
        assert!(e.contains("does not hash to its id"), "{e}");

        // An anchor the explorer's chain does not hold stops every read.
        let r = EsploraReader::new(&serve(c.routes()), "regtest")
            .with_anchor(4, Key32(c.headers[5].hash()));
        r.tip().unwrap();
        let e = format!("{:#}", r.block_hash(8).unwrap_err());
        assert!(e.contains("configured anchor"), "{e}");
        let ok = EsploraReader::new(&serve(c.routes()), "regtest")
            .with_anchor(4, Key32(c.headers[4].hash()));
        ok.tip().unwrap();
        assert_eq!(ok.block_hash(8).unwrap().0, c.headers[8].hash());
    }

    #[test]
    fn refuses_a_block_that_is_not_the_one_named() {
        let t = vec![coinbase(1000)];
        let h = mine([0; 32], 1, &t);
        let hash = Key32(h.hash());
        assert!(verified_txs(&hash, &raw(&h, &t), "regtest").is_ok());

        // Another block altogether.
        let t2 = vec![coinbase(2000)];
        let other = raw(&mine([0; 32], 1, &t2), &t2);
        let e = verified_txs(&hash, &other, "regtest")
            .unwrap_err()
            .to_string();
        assert!(e.contains("another block"), "{e}");

        // The right header over different transactions.
        let e = verified_txs(&hash, &raw(&h, &t2), "regtest")
            .unwrap_err()
            .to_string();
        assert!(e.contains("merkle root"), "{e}");

        // Regtest's bits are no block on mainnet, however much work they show.
        let e = verified_txs(&hash, &raw(&h, &t), "mainnet")
            .unwrap_err()
            .to_string();
        assert!(e.contains("no target mainnet allows"), "{e}");
    }

    /// CVE-2012-2459: a block whose last transaction is listed twice has the same
    /// merkle root, and would count a payment twice.
    #[test]
    fn refuses_a_mutated_block() {
        let t = vec![coinbase(1000), payment(5), payment(6)];
        let h = mine([0; 32], 1, &t);
        let hash = Key32(h.hash());
        assert_eq!(
            verified_txs(&hash, &raw(&h, &t), "regtest").unwrap().len(),
            3
        );
        let mut mutated = t.clone();
        mutated.push(payment(6));
        let e = verified_txs(&hash, &raw(&h, &mutated), "regtest")
            .unwrap_err()
            .to_string();
        assert!(e.contains("twice"), "{e}");
    }

    #[test]
    fn refuses_a_header_without_its_proof_of_work() {
        let tx = coinbase(1000);
        let mut h = Header {
            version: 0x2000_0000,
            prev_hash: [0; 32],
            merkle_root: btc::merkle_root_from_branch(&btc::txid(&tx), &[]),
            time: 1_700_000_000,
            bits: 0x1d00_ffff,
            nonce: 0,
        };
        while target::meets(&h.hash(), target::from_compact(h.bits)) {
            h.nonce += 1;
        }
        let e = verified_txs(&Key32(h.hash()), &raw(&h, &[tx]), "mainnet")
            .unwrap_err()
            .to_string();
        assert!(e.contains("does not meet"), "{e}");
        // Bits past 256 bits read as the easiest target there is: refused, not met.
        h.bits = 0x2301_0000;
        assert!(check_work(&h, "regtest").is_err());
    }

    #[test]
    fn difficulty_follows_the_retarget_rules() {
        let (d, easier, harder) = (0x1703_4219u32, 0x1704_4219u32, 0x1702_4219u32);
        // Within a period, unchanged.
        assert!(bits_follow("mainnet", 2017, d, d));
        assert!(!bits_follow("mainnet", 2017, d, easier));
        assert!(!bits_follow("signet", 4033, d, harder));
        // At a retarget, at most four times easier.
        assert!(bits_follow("mainnet", 4032, d, harder));
        let four = target::to_compact(target::from_compact(d) * U256::from(4u8));
        assert!(bits_follow("mainnet", 4032, d, four));
        let five = target::to_compact(target::from_compact(d) * U256::from(5u8));
        assert!(!bits_follow("mainnet", 4032, d, five));
        // Testnet4 and regtest allow the limit, so only the limit binds them.
        assert!(bits_follow("testnet4", 2017, d, 0x1d00_ffff));
        assert!(bits_follow("regtest", 5, EASY_BITS, EASY_BITS));
        // From an anchor: four times per period, and never past 256 bits.
        let a = target::from_compact(d);
        assert_eq!(easiest_after(a, 4032, 6047), a);
        assert_eq!(easiest_after(a, 4032, 6048), a * U256::from(4u8));
        assert_eq!(easiest_after(a, 4031, 6048), a * U256::from(16u8));
        assert_eq!(easiest_after(a, 0, 2016 * 200), U256::MAX);
    }

    #[test]
    fn a_coinbase_proof_must_reach_the_root() {
        let t = vec![coinbase(1000), payment(5), payment(6)];
        let ids: Vec<[u8; 32]> = t.iter().map(|x| btc::txid(x)).collect();
        let h = mine([0; 32], 1, &t);
        let shown: Vec<serde_json::Value> = btc::merkle_branch(&ids[1..])
            .iter()
            .map(|b| json!(btc::display_hex(b)))
            .collect();
        assert!(coinbase_proven(&ids[0], &shown, &h.merkle_root));
        // Another transaction at position 0 does not reach it.
        assert!(!coinbase_proven(&ids[1], &shown, &h.merkle_root));
        assert!(!coinbase_proven(&ids[0], &shown[..1], &h.merkle_root));
    }

    #[test]
    fn subsidy_halves_on_each_chains_schedule() {
        let main = EsploraReader::new("http://x", "signet");
        assert_eq!(main.subsidy(0), 50_0000_0000);
        assert_eq!(main.subsidy(210_000), 25_0000_0000);
        assert_eq!(main.subsidy(210_000 * 64), 0);
        assert_eq!(
            EsploraReader::new("http://x", "regtest").subsidy(150),
            25_0000_0000
        );
    }

    /// Off mainnet an explorer's blocks cost nothing to make, signet's included (its
    /// signatures go unchecked), and the audit's report says the explorer is trusted.
    #[test]
    fn off_mainnet_the_explorer_is_trusted_and_the_report_says_so() {
        for chain in ["signet", "testnet4", "regtest"] {
            let note = EsploraReader::new("http://x", chain).trusted().unwrap();
            assert!(note.contains(chain) && note.contains("bitcoind"), "{note}");
            let src = crate::NodeSources::new(
                "http://hub".into(),
                EsploraReader::new("http://x", chain),
                None,
                0,
            );
            assert_eq!(crate::Sources::notes(&src), vec![note]);
        }
        assert_eq!(EsploraReader::new("http://x", "mainnet").trusted(), None);
    }
}
