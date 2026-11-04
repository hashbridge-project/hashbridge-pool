//! The chain read from an Esplora API (Reference schemas, `[sources] bitcoin`), for
//! a miner on a community hub, who runs no node (spec §8).
//!
//! An explorer is someone else's server, so what it can vouch for is kept small.
//! Each block it serves must hash to the hash asked for, meet the proof of work its
//! header claims and carry the transactions its merkle root commits, so it cannot
//! alter a block or invent one cheaply. It still chooses which chain it reports and
//! could hide a block: a miner who needs that answer too runs a node
//! (`[sources.bitcoind]`).
//!
//! `reward` reads the coinbase instead of paging every transaction's fee, so its
//! `totalfee` is what the coinbase claimed. A block that claims less than its fees
//! differs from `getblockstats` there, and rule 9 reports that day against this
//! reader; a node's answer settles it.

use crate::node::BlockReader;
use anyhow::{anyhow, bail, Context, Result};
use hubledger::btc::{self, BlockTx};
use hubledger::fpps::BlockFacts;
use hubledger::target;
use hubledger::Key32;
use std::io::Read;
use std::time::Duration;

/// Bitcoin's block weight limit bounds a raw block well below this.
const MAX_BLOCK_BYTES: u64 = 8_000_000;
const TIMEOUT: Duration = Duration::from_secs(30);
const ATTEMPTS: u32 = 5;

pub struct EsploraReader {
    base: String,
    halving_interval: u32,
}

impl EsploraReader {
    pub fn new(base: &str, chain: &str) -> Self {
        Self {
            base: base.trim_end_matches('/').to_string(),
            halving_interval: if chain == "regtest" { 150 } else { 210_000 },
        }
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

    fn text(&self, path: &str) -> Result<String> {
        let body = self.get(path)?.into_string()?;
        Ok(body.trim().to_string())
    }

    fn json(&self, path: &str) -> Result<serde_json::Value> {
        serde_json::from_str(&self.text(path)?).with_context(|| format!("esplora {path}"))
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

    fn hash_at(&self, height: u32) -> Result<String> {
        self.text(&format!("/block-height/{height}"))
    }

    fn subsidy(&self, height: u32) -> u64 {
        match height / self.halving_interval {
            halvings @ 0..=63 => 50_0000_0000u64 >> halvings,
            _ => 0,
        }
    }
}

/// The checks that make a served block the one its hash names.
fn verified_txs(hash: &Key32, raw: &[u8]) -> Result<Vec<BlockTx>> {
    let (header, txs) = btc::parse_block(raw).map_err(|e| anyhow!("{e:?}"))?;
    let shown = btc::display_hex(&hash.0);
    if header.hash() != hash.0 {
        bail!("esplora served another block for {shown}");
    }
    if !target::meets(&hash.0, target::from_compact(header.bits)) {
        bail!("block {shown} does not meet its own target");
    }
    let (coinbase, rest) = txs
        .split_first()
        .ok_or_else(|| anyhow!("block {shown} has no transactions"))?;
    let others: Vec<_> = rest.iter().map(|t| t.txid).collect();
    let root = btc::merkle_root_from_branch(&coinbase.txid, &btc::merkle_branch(&others));
    if root != header.merkle_root {
        bail!("block {shown}: its transactions do not match its merkle root");
    }
    Ok(txs)
}

impl BlockReader for EsploraReader {
    fn tip(&self) -> Result<u32> {
        self.text("/blocks/tip/height")?
            .parse()
            .context("esplora tip height")
    }

    fn block_hash(&self, height: u32) -> Result<Key32> {
        Ok(Key32(btc::from_display_hex(&self.hash_at(height)?)?))
    }

    fn block_txs(&self, hash: &Key32) -> Result<Vec<BlockTx>> {
        let shown = btc::display_hex(&hash.0);
        verified_txs(hash, &self.bytes(&format!("/block/{shown}/raw"))?)
    }

    fn header_facts(&self, height: u32) -> Result<BlockFacts> {
        let hash = self.hash_at(height)?;
        let b = self.json(&format!("/block/{hash}"))?;
        let n = |k: &str| {
            b[k].as_u64()
                .map(|v| v as u32)
                .ok_or_else(|| anyhow!("esplora block {hash}: no {k}"))
        };
        Ok(BlockFacts {
            height,
            time: n("timestamp")?,
            mediantime: n("mediantime")?,
            bits: n("bits")?,
        })
    }

    fn reward(&self, height: u32) -> Result<(u64, u64)> {
        let hash = self.hash_at(height)?;
        let txid = self.text(&format!("/block/{hash}/txid/0"))?;
        let tx = self.text(&format!("/tx/{txid}/hex"))?;
        let bytes = hex::decode(tx).with_context(|| format!("esplora tx {txid}"))?;
        let claimed: u64 = btc::parse_outputs(&bytes)
            .map_err(|e| anyhow!("{e:?}"))?
            .iter()
            .map(|o| o.value)
            .sum();
        let subsidy = self.subsidy(height);
        Ok((subsidy, claimed.saturating_sub(subsidy)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hubledger::btc::{Header, TxOut};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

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

    fn mined(tx: &[u8]) -> (Header, Vec<u8>) {
        let root = btc::merkle_root_from_branch(&btc::txid(tx), &[]);
        let mut h = Header {
            version: 0x2000_0000,
            prev_hash: [0; 32],
            merkle_root: root,
            time: 1_700_000_000,
            bits: EASY_BITS,
            nonce: 0,
        };
        while !target::meets(&h.hash(), target::from_compact(EASY_BITS)) {
            h.nonce += 1;
        }
        let mut raw = h.to_bytes().to_vec();
        raw.push(1);
        raw.extend_from_slice(tx);
        (h, raw)
    }

    /// Serves canned bodies by path, as Esplora does, until the test ends.
    fn serve(routes: Vec<(String, Vec<u8>)>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let mut line = String::new();
                let mut r = BufReader::new(s.try_clone().unwrap());
                if r.read_line(&mut line).is_err() {
                    continue;
                }
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                let body = routes.iter().find(|(p, _)| *p == path).map(|(_, b)| b);
                let head = match body {
                    Some(b) => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        b.len()
                    ),
                    None => {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    }
                };
                let _ = s.write_all(head.as_bytes());
                if let Some(b) = body {
                    let _ = s.write_all(b);
                }
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn reads_what_a_node_would() {
        let tx = coinbase(50_0000_1234);
        let (h, raw) = mined(&tx);
        let shown = btc::display_hex(&h.hash());
        let txid = btc::display_hex(&btc::txid(&tx));
        let block = format!(
            r#"{{"id":"{shown}","height":7,"timestamp":1700000000,"mediantime":1699999000,"bits":{EASY_BITS}}}"#
        );
        let base = serve(vec![
            ("/blocks/tip/height".into(), b"7\n".to_vec()),
            ("/block-height/7".into(), shown.clone().into_bytes()),
            (format!("/block/{shown}"), block.into_bytes()),
            (format!("/block/{shown}/raw"), raw),
            (format!("/block/{shown}/txid/0"), txid.clone().into_bytes()),
            (format!("/tx/{txid}/hex"), hex::encode(&tx).into_bytes()),
        ]);
        let r = EsploraReader::new(&format!("{base}/"), "signet");
        assert_eq!(r.tip().unwrap(), 7);
        let hash = r.block_hash(7).unwrap();
        assert_eq!(hash.0, h.hash());
        let txs = r.block_txs(&hash).unwrap();
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].outputs[0].value, 50_0000_1234);
        let f = r.header_facts(7).unwrap();
        assert_eq!(
            (f.height, f.time, f.mediantime, f.bits),
            (7, 1_700_000_000, 1_699_999_000, EASY_BITS)
        );
        assert_eq!(r.reward(7).unwrap(), (50_0000_0000, 1234));
    }

    #[test]
    fn refuses_a_block_that_is_not_the_one_named() {
        let (h, raw) = mined(&coinbase(1000));
        let hash = Key32(h.hash());
        assert!(verified_txs(&hash, &raw).is_ok());

        // Another block altogether.
        let (_, other) = mined(&coinbase(2000));
        let e = verified_txs(&hash, &other).unwrap_err().to_string();
        assert!(e.contains("another block"), "{e}");

        // The right header over different transactions.
        let mut swapped = raw[..81].to_vec();
        swapped.extend_from_slice(&coinbase(2000));
        let e = verified_txs(&hash, &swapped).unwrap_err().to_string();
        assert!(e.contains("merkle root"), "{e}");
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
        let mut raw = h.to_bytes().to_vec();
        raw.push(1);
        raw.extend_from_slice(&tx);
        let e = verified_txs(&Key32(h.hash()), &raw)
            .unwrap_err()
            .to_string();
        assert!(e.contains("does not meet"), "{e}");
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
}
