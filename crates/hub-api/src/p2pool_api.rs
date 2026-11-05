//! Read client for a P2Poolv2 node's JSON API (v0.16.2, ADR-005 step 3). It fills
//! a [`ShareIndex`] with the confirmed chain from `/shares` (share hashes) and
//! `/share_headers` (headers with the Bitcoin header), and fetches uncles from
//! `/share?hash=`. Hashes come in display order and are stored internally.
//! A HashBridge node also gives each share's payee list (TDR 05) in `/shares`
//! and `/share`; a P2Poolv2 node gives none, and its shares have empty lists.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use fed_sidecar::p2pool::{NodeShare, ShareIndex};
use fed_sidecar::payee::Payee;
use hubledger::btc::{address_to_script, from_display_hex, Header};
use hubledger::split_auto::{ShareFacts, ShareSource};
use hubledger::Key32;
use serde_json::Value;
use std::collections::HashMap;

/// `MAX_NUM_SHARES_IN_RESPONSE` in P2Poolv2's API.
const PAGE: u32 = 100;
/// Heights below the tip fetched again on every sync, so a sharechain reorg
/// (uncles are at most 3 deep) replaces what was indexed.
pub const REORG_DEPTH: u32 = 10;

pub struct NodeApi {
    base: String,
    auth: Option<String>,
    chain: String,
    scripts: HashMap<String, Vec<u8>>,
}

fn key(v: &Value, what: &str) -> Result<Key32> {
    let s = v.as_str().ok_or_else(|| anyhow!("{what} missing"))?;
    Ok(Key32(
        from_display_hex(s).map_err(|e| anyhow!("{what} {s}: {e}"))?,
    ))
}

fn num(v: &Value, what: &str) -> Result<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        // `/share` prints bits as "0x1b384bd7".
        Value::String(s) => u64::from_str_radix(s.trim_start_matches("0x"), 16).ok(),
        _ => None,
    }
    .ok_or_else(|| anyhow!("{what} missing"))
}

/// A share's `payees`: absent on a node without lists (empty), `null` when the
/// node has not stored the share's body (an error: the window needs the list).
fn payees(v: &Value, what: &str) -> Result<Vec<Payee>> {
    match v.get("payees") {
        None => Ok(vec![]),
        Some(Value::Null) => bail!("{what}: the node has no payee list for it"),
        Some(list) => list
            .as_array()
            .ok_or_else(|| anyhow!("{what}: payees is not a list"))?
            .iter()
            .map(|p| {
                let script = hex::decode(p["script"].as_str().unwrap_or(""))
                    .map_err(|e| anyhow!("{what}: payee script: {e}"))?;
                let part = p["part"]
                    .as_u64()
                    .and_then(|x| u32::try_from(x).ok())
                    .ok_or_else(|| anyhow!("{what}: payee part"))?;
                Ok(Payee { script, part })
            })
            .collect(),
    }
}

impl NodeApi {
    pub fn new(base: &str, user: Option<&str>, password: Option<&str>, chain: &str) -> Self {
        let auth = user.map(|u| {
            let creds = format!("{u}:{}", password.unwrap_or(""));
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(creds)
            )
        });
        let base = base.trim_end_matches('/');
        let base = if base.contains("://") {
            base.to_string()
        } else {
            format!("http://{base}")
        };
        Self {
            base,
            auth,
            chain: chain.to_string(),
            scripts: HashMap::new(),
        }
    }

    pub fn chain(&self) -> &str {
        &self.chain
    }

    fn get(&self, path: &str) -> Result<Value> {
        let mut req = crate::http().get(&format!("{}{path}", self.base));
        if let Some(a) = &self.auth {
            req = req.set("Authorization", a);
        }
        match req.call() {
            Ok(r) => Ok(r.into_json()?),
            Err(ureq::Error::Status(404, _)) => Ok(Value::Null),
            Err(e) => Err(anyhow!("p2pool api {path}: {e}")),
        }
    }

    fn script(&mut self, addr: &str) -> Result<Vec<u8>> {
        if let Some(s) = self.scripts.get(addr) {
            return Ok(s.clone());
        }
        let s = address_to_script(addr, Some(&self.chain))
            .map_err(|e| anyhow!("payee {addr}: {e:?}"))?;
        self.scripts.insert(addr.to_string(), s.clone());
        Ok(s)
    }

    /// The genesis hash of the share chain this node follows.
    pub fn genesis(&self) -> Result<Option<String>> {
        let v = self.get("/chain_info")?;
        Ok(v["genesis_blockhash"].as_str().map(str::to_string))
    }

    /// Confirmed tip height, `None` before the chain has a share.
    pub fn tip(&self) -> Result<Option<u32>> {
        let v = self.get("/chain_info")?;
        Ok(v["chain_tip_height"].as_u64().map(|h| h as u32))
    }

    fn btc_hash(h: &Value) -> Result<Key32> {
        let version = h["version"]
            .as_i64()
            .ok_or_else(|| anyhow!("bitcoin_header.version missing"))?;
        Ok(Key32(
            Header {
                version: version as u32,
                prev_hash: key(&h["prev_blockhash"], "bitcoin prev")?.0,
                merkle_root: key(&h["merkle_root"], "merkle_root")?.0,
                time: num(&h["time"], "time")? as u32,
                bits: num(&h["bits"], "bitcoin bits")? as u32,
                nonce: num(&h["nonce"], "nonce")? as u32,
            }
            .hash(),
        ))
    }

    /// One share by hash (confirmed or not), `None` if the node does not have it.
    pub fn share(&mut self, hash: &Key32) -> Result<Option<NodeShare>> {
        let path = format!("/share?hash={}", hubledger::btc::display_hex(&hash.0));
        let v = self.get(&path)?;
        let Some(s) = v.as_array().and_then(|a| a.first()) else {
            return Ok(None);
        };
        // `/share` prints the header time as a date, so take the hash it gives.
        let b = &s["bitcoin_header"];
        Ok(Some(NodeShare {
            hash: key(&s["blockhash"], "blockhash")?,
            prev: key(&s["parent"], "parent")?,
            // Only uncles are fetched this way, and the window never walks them.
            height: s["height"].as_u64().unwrap_or(0) as u32,
            bits: num(&s["bits"], "bits")? as u32,
            payee: self.script(s["miner_bitcoin_address"].as_str().unwrap_or(""))?,
            payees: payees(s, &path)?,
            uncles: s["uncles"]
                .as_array()
                .map(|a| a.iter().map(|u| key(u, "uncle")).collect())
                .unwrap_or(Ok(vec![]))?,
            btc_hash: key(&b["block_hash"], "bitcoin block_hash")?,
            time: 0,
        }))
    }

    /// Confirmed shares at heights `to - num + 1 ..= to`, ascending.
    pub fn confirmed(&mut self, to: u32, count: u32) -> Result<Vec<NodeShare>> {
        let q = format!("?to={to}&num={count}");
        let shares = self.get(&format!("/shares{q}"))?;
        let headers = self.get(&format!("/share_headers{q}"))?;
        let from = headers["from_height"]
            .as_u64()
            .ok_or_else(|| anyhow!("/share_headers{q}: no from_height"))? as u32;
        if shares["from_height"].as_u64() != Some(from as u64) {
            bail!("/shares and /share_headers disagree on the range for {q}");
        }
        let mut hash_at: HashMap<u32, (Key32, Vec<Payee>)> = HashMap::new();
        for s in shares["shares"].as_array().into_iter().flatten() {
            let h = s["height"].as_u64().unwrap_or(u64::MAX) as u32;
            let what = format!("/shares{q} at {h}");
            hash_at.insert(h, (key(&s["blockhash"], "blockhash")?, payees(s, &what)?));
        }
        let mut out = Vec::new();
        for (i, h) in headers["headers"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let height = from + i as u32;
            let (hash, list) = hash_at
                .remove(&height)
                .ok_or_else(|| anyhow!("/shares{q} has no share at {height}"))?;
            out.push(NodeShare {
                hash,
                prev: key(&h["prev_share_blockhash"], "prev_share_blockhash")?,
                height,
                bits: num(&h["bits"], "bits")? as u32,
                payee: self.script(h["miner_bitcoin_address"].as_str().unwrap_or(""))?,
                payees: list,
                uncles: h["uncles"]
                    .as_array()
                    .map(|a| a.iter().map(|u| key(u, "uncle")).collect())
                    .unwrap_or(Ok(vec![]))?,
                btc_hash: Self::btc_hash(&h["bitcoin_header"])
                    .with_context(|| format!("share at {height}"))?,
                time: h["time"].as_u64().unwrap_or(0) as u32,
            });
        }
        // Each header's parent is the share below it.
        for w in out.windows(2) {
            if w[1].prev != w[0].hash {
                bail!(
                    "/shares{q}: share at {} does not extend {}",
                    w[1].height,
                    w[0].height
                );
            }
        }
        Ok(out)
    }

    /// What `split=auto` reads of the confirmed shares at heights `from ..=
    /// to` (`to` at most the tip), ascending (TDR 06 §5.4): each share's own
    /// `time`, its share chain `bits` and its `bitcoin_header`'s bits. A
    /// HashBridge node serves them all in `/share_headers`.
    pub fn share_facts(&self, from: u32, to: u32) -> Result<Vec<ShareFacts>> {
        let mut out = Vec::new();
        let mut h = from;
        while h <= to {
            let end = (h + PAGE - 1).min(to);
            let q = format!("?to={end}&num={}", end - h + 1);
            let v = self.get(&format!("/share_headers{q}"))?;
            if v["from_height"].as_u64() != Some(h as u64)
                || v["to_height"].as_u64() != Some(end as u64)
            {
                bail!(
                    "/share_headers{q} answered {}..{}: the share chain moved",
                    v["from_height"],
                    v["to_height"]
                );
            }
            for (i, s) in v["headers"].as_array().into_iter().flatten().enumerate() {
                let height = h + i as u32;
                let b = &s["bitcoin_header"];
                let what = |k: &str| format!("/share_headers share {height}: {k}");
                out.push(ShareFacts {
                    height,
                    time: num(
                        &s["time"],
                        &what("time (a HashBridge node gives each share's time)"),
                    )? as u32,
                    bits: num(&s["bits"], &what("bits"))? as u32,
                    btc_bits: num(&b["bits"], &what("bitcoin_header.bits"))? as u32,
                });
            }
            if out.len() as u32 != end - from + 1 {
                bail!("/share_headers{q} gave fewer headers than asked");
            }
            h = end + 1;
        }
        Ok(out)
    }

    /// Index confirmed shares from `from` (or from just below the last synced
    /// height) to the tip, and every uncle they name. Returns the tip. A reorg can
    /// reach below that overlap, when a partition heals: the shares that replaced
    /// older ones would be missing for good, and every window over them with them
    /// (lab, 2026-11-03). So it goes on down until the chain joins what is indexed.
    pub fn sync(
        &mut self,
        index: &mut ShareIndex,
        synced: Option<u32>,
        from: u32,
    ) -> Result<Option<u32>> {
        let Some(tip) = self.tip()? else {
            return Ok(None);
        };
        let mut h = synced.map_or(from, |s| s.saturating_sub(REORG_DEPTH).max(from));
        self.index_range(index, h, tip)?;
        let mut step = REORG_DEPTH;
        while synced.is_some() && h > from {
            let Some(bottom) = self.confirmed(h, 1)?.pop() else {
                break;
            };
            if index.get(&bottom.prev).is_some() {
                break;
            }
            let lower = h.saturating_sub(step).max(from);
            self.index_range(index, lower, h - 1)?;
            h = lower;
            step = step.saturating_mul(2);
        }
        index.truncate_confirmed(tip);
        Ok(Some(tip))
    }

    /// Index down to one payout depth (`span` shares) below the share at `time`, which
    /// is all that a block found then can have paid. `indexed_from` is the lowest height
    /// indexed so far.
    pub fn index_to_time(
        &mut self,
        index: &mut ShareIndex,
        indexed_from: &mut u32,
        time: u32,
        span: u32,
    ) -> Result<()> {
        while *indexed_from > 0 {
            let want = match index.height_at_time(time) {
                Some(h) => h.saturating_sub(span),
                None => indexed_from.saturating_sub(span),
            };
            if want >= *indexed_from {
                break;
            }
            self.index_range_down(index, indexed_from, want)?;
        }
        Ok(())
    }

    /// Index down to height `want`, if the index does not reach it yet.
    pub fn index_range_down(
        &mut self,
        index: &mut ShareIndex,
        indexed_from: &mut u32,
        want: u32,
    ) -> Result<()> {
        if want < *indexed_from {
            self.index_range(index, want, *indexed_from - 1)?;
            *indexed_from = want;
        }
        Ok(())
    }

    /// Index confirmed shares at heights `from..=to`, and every uncle they name.
    pub fn index_range(&mut self, index: &mut ShareIndex, from: u32, to: u32) -> Result<()> {
        let mut h = from;
        while h <= to {
            let end = (h + PAGE - 1).min(to);
            let page = self.confirmed(end, end - h + 1)?;
            let uncles: Vec<Key32> = page.iter().flat_map(|s| s.uncles.clone()).collect();
            for s in page {
                index.insert_confirmed(s);
            }
            for u in uncles {
                if index.get(&u).is_none() {
                    match self.share(&u)? {
                        Some(s) => index.insert(s),
                        None => tracing::warn!(uncle = %u.short(), "p2pool api has no uncle"),
                    }
                }
            }
            h = end + 1;
        }
        Ok(())
    }
}

/// `split=auto`'s view of the share chain (TDR 06 §5.4).
impl ShareSource for NodeApi {
    fn share_tip(&mut self) -> std::result::Result<Option<u32>, String> {
        NodeApi::tip(self).map_err(|e| format!("{e:#}"))
    }
    fn shares(&mut self, from: u32, to: u32) -> std::result::Result<Vec<ShareFacts>, String> {
        self.share_facts(from, to).map_err(|e| format!("{e:#}"))
    }
}
