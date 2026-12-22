//! Read client for a P2Poolv2 node's JSON API (v0.16.2, ADR-005 step 3). It fills
//! a [`ShareIndex`] with the confirmed chain from `/shares` (share hashes) and
//! `/share_headers` (headers with the Bitcoin header), and fetches uncles from
//! `/share?hash=`. Hashes come in display order and are stored internally.
//! A HashBridge node also gives each share's payee list (TDR 05) in `/shares`
//! and `/share`; a P2Poolv2 node gives none, and its shares have empty lists.
//! A share's miner address may be on any network and in any form a peer chose;
//! one this hub cannot read leaves that share unreadable, never the whole read.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use fed_sidecar::network::BuiltRules;
use fed_sidecar::p2pool::{NodeShare, ShareIndex};
use fed_sidecar::payee::{check_list, Limits, Payee};
use hubledger::btc::{any_address_to_script, from_display_hex, Header};
use hubledger::split_auto::{ShareFacts, ShareSource};
use hubledger::Key32;
use serde_json::Value;
use std::collections::HashMap;
use std::io::Read as _;

/// `MAX_NUM_SHARES_IN_RESPONSE` in P2Poolv2's API.
const PAGE: u32 = 100;
/// Heights below the tip fetched again on every sync, so a sharechain reorg
/// (uncles are at most 3 deep) replaces what was indexed.
pub const REORG_DEPTH: u32 = 10;

/// How many payee addresses are remembered. Peers choose them, and a hub runs for months.
const ADDRESSES: usize = 200_000;

pub struct NodeApi {
    base: String,
    auth: Option<String>,
    chain: String,
    /// The share chain's: a share that breaks them is unreadable.
    limits: Limits,
    /// Each payee address read so far, `None` for one that could not be decoded.
    scripts: HashMap<String, Option<Vec<u8>>>,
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
/// node has not stored the share's body (an error: the window needs the list,
/// and the node will have it). `Ok(Err(why))` for a list that cannot be used: one
/// entry unreadable, or a rule the node's `check_payees` would have refused it by
/// broken. That share alone is then unreadable ([`NodeApi::fallback`]).
fn payees(
    v: &Value,
    what: &str,
    limits: &Limits,
) -> Result<std::result::Result<Vec<Payee>, String>> {
    let list = match v.get("payees") {
        None => return Ok(Ok(vec![])),
        Some(Value::Null) => bail!("{what}: the node has no payee list for it"),
        Some(list) => list,
    };
    let Some(entries) = list.as_array() else {
        return Ok(Err("payees is not a list".into()));
    };
    let read = |p: &Value| -> Option<Payee> {
        Some(Payee {
            script: hex::decode(p["script"].as_str()?).ok()?,
            part: u32::try_from(p["part"].as_u64()?).ok()?,
        })
    };
    let Some(list) = entries.iter().map(read).collect::<Option<Vec<Payee>>>() else {
        return Ok(Err("a payee is not a hex script and a part".into()));
    };
    Ok(check_list(&list, limits)
        .map(|()| list)
        .map_err(|e| e.to_string()))
}

/// The uncles a share names. More than the chain allows make the share unreadable, as
/// the list `payees` read would be, and none of them is fetched.
fn uncles(
    v: &Value,
    payees: &mut std::result::Result<Vec<Payee>, String>,
    limits: &Limits,
) -> Result<Vec<Key32>> {
    let named = v["uncles"].as_array().map_or(&[][..], Vec::as_slice);
    if named.len() > limits.max_uncles {
        *payees = Err(format!(
            "{} uncles, more than {}",
            named.len(),
            limits.max_uncles
        ));
        return Ok(vec![]);
    }
    named.iter().map(|u| key(u, "uncle")).collect()
}

/// What a node says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    Well,
    /// And why, in the node's words.
    Unwell(String),
    /// A P2Poolv2 node may have no `/health`.
    Unknown,
}

/// An answer to `/health` is a line of JSON.
const HEALTH_BYTES: u64 = 4096;

fn read_health(body: &str) -> Result<(Health, BuiltRules)> {
    if body.trim().eq_ignore_ascii_case("ok") {
        return Ok((Health::Well, BuiltRules::default()));
    }
    let v: Value = serde_json::from_str(body).context("/health is not JSON")?;
    let health = match v["ok"].as_bool().context("/health has no ok")? {
        true => Health::Well,
        false => Health::Unwell(v["reason"].as_str().unwrap_or("no reason given").into()),
    };
    let rules = serde_json::from_value(v).context("the rules /health gives")?;
    Ok((health, rules))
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
            limits: Limits::for_chain(chain),
            scripts: HashMap::new(),
        }
    }

    /// For a share chain with other limits than this build starts one with.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Whether the node follows the share chain, and the rules it was built with. The answer is small and wanted soon, so
    /// a node that hangs is given up on in seconds.
    pub fn health(&self) -> Result<(Health, BuiltRules)> {
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(5))
            .build();
        let mut req = agent.get(&format!("{}/health", self.base));
        if let Some(a) = &self.auth {
            req = req.set("Authorization", a);
        }
        let answer = match req.call() {
            Ok(r) | Err(ureq::Error::Status(503, r)) => r,
            Err(ureq::Error::Status(404, _)) => {
                return Ok((Health::Unknown, BuiltRules::default()))
            }
            Err(e) => return Err(anyhow!("p2pool api /health: {e}")),
        };
        let mut body = String::new();
        let mut reader = answer.into_reader().take(HEALTH_BYTES);
        reader.read_to_string(&mut body)?;
        read_health(&body)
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

    /// The script of a share's `miner_bitcoin_address`. The node prints it as the
    /// peer that mined the share named it, so on any network and in any form; its
    /// window names it again on its own network, from the script alone, as the
    /// payout rule here does. `None` for one this hub cannot decode, said once.
    fn script(&mut self, addr: &str) -> Option<Vec<u8>> {
        if let Some(s) = self.scripts.get(addr) {
            return s.clone();
        }
        let s = any_address_to_script(addr)
            .map_err(|e| tracing::warn!("the node names a share's payee {addr:?}: {e}"))
            .ok();
        if self.scripts.len() >= ADDRESSES {
            self.scripts.clear();
        }
        self.scripts.insert(addr.to_string(), s.clone());
        s
    }

    /// A share's fallback script and list, or none when either cannot be read.
    /// An empty fallback marks the share unreadable: every window holding it is
    /// refused (`AttributionError::Unreadable`) and the block watcher alerts on
    /// each such block, while the rest of the chain is read and paid as usual.
    fn fallback(
        &mut self,
        addr: &Value,
        list: std::result::Result<Vec<Payee>, String>,
        what: &str,
    ) -> (Vec<u8>, Vec<Payee>) {
        let script = self.script(addr.as_str().unwrap_or(""));
        match (script, list) {
            (Some(script), Ok(list)) => (script, list),
            (_, Err(why)) => {
                tracing::warn!("{what}: the node's payee list cannot be used: {why}");
                (vec![], vec![])
            }
            (None, _) => (vec![], vec![]),
        }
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

    /// Summary statistics from the sharechain node: tip height, peer count,
    /// estimated federation hashrate from recent share difficulties and elapsed
    /// timestamps, and distinct active hubs / payees in the recent share sample.
    /// Uses a short-timeout HTTP agent so a slow node never parks API threads.
    pub fn federation_stats(&self, share_interval_secs: u64) -> Result<Value> {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(std::time::Duration::from_secs(3))
            .timeout_read(std::time::Duration::from_secs(5))
            .build();
        let get_short = |path: &str| -> Result<Value> {
            let mut req = agent.get(&format!("{}{path}", self.base));
            if let Some(a) = &self.auth {
                req = req.set("Authorization", a);
            }
            match req.call() {
                Ok(r) => Ok(r.into_json()?),
                Err(ureq::Error::Status(404, _)) => Ok(Value::Null),
                Err(e) => Err(anyhow!("p2pool api {path}: {e}")),
            }
        };

        let info = get_short("/chain_info")?;
        let height = info["chain_tip_height"].as_u64().unwrap_or(0);
        let peers = get_short("/peers")
            .ok()
            .and_then(|v| v.as_array().map(|a| a.len()))
            .unwrap_or(0);
        let sample = get_short("/shares?num=60")?;
        let shares = sample["shares"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let mut hubs: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut miners: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut diff_sum = 0.0_f64;
        let mut diff_n = 0u64;
        let mut min_ts = u64::MAX;
        let mut max_ts = 0u64;
        for s in shares {
            if let Ok(bits) = num(&s["bits"], "bits") {
                let target = hubledger::target::from_compact(bits as u32);
                let d = hubledger::target::difficulty_from_target(target);
                if d.is_finite() && d > 0.0 {
                    diff_sum += d;
                    diff_n += 1;
                }
            }
            if let Some(ts) = s["timestamp"].as_u64() {
                min_ts = min_ts.min(ts);
                max_ts = max_ts.max(ts);
            }
            let hub_addr = s["miner_bitcoin_address"].as_str().unwrap_or("");
            if !hub_addr.is_empty() {
                hubs.insert(hub_addr.to_string());
            }
            let mut counted_payee = false;
            if let Some(arr) = s["payees"].as_array() {
                for p in arr {
                    if let Some(script) = p["script"].as_str() {
                        if !script.is_empty() {
                            miners.insert(script.to_string());
                            counted_payee = true;
                        }
                    }
                }
            }
            if !counted_payee && !hub_addr.is_empty() {
                miners.insert(hub_addr.to_string());
            }
        }
        // Use actual elapsed timestamps when >= 2 shares span > 0 s so low-hash
        // floor networks are not inflated by assuming exact target spacing.
        let hashrate = if diff_n >= 2 && max_ts > min_ts {
            diff_sum * 4_294_967_296.0 / (max_ts - min_ts) as f64
        } else if diff_n > 0 {
            (diff_sum / diff_n as f64) * 4_294_967_296.0 / share_interval_secs.max(1) as f64
        } else {
            0.0
        };
        Ok(serde_json::json!({
            "height": height,
            "peers": peers,
            "hashrate": hashrate,
            "active_hubs": hubs.len(),
            "active_miners": miners.len(),
            "sample_shares": shares.len(),
        }))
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
        let mut list = payees(s, &path, &self.limits)?;
        let uncles = uncles(s, &mut list, &self.limits)?;
        let (payee, payees) = self.fallback(&s["miner_bitcoin_address"], list, &path);
        Ok(Some(NodeShare {
            hash: key(&s["blockhash"], "blockhash")?,
            prev: key(&s["parent"], "parent")?,
            // Only uncles are fetched this way, and the window never walks them.
            height: s["height"].as_u64().unwrap_or(0) as u32,
            bits: num(&s["bits"], "bits")? as u32,
            payee,
            payees,
            uncles,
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
        type Listed = (Key32, std::result::Result<Vec<Payee>, String>);
        let mut hash_at: HashMap<u32, Listed> = HashMap::new();
        for s in shares["shares"].as_array().into_iter().flatten() {
            let h = s["height"].as_u64().unwrap_or(u64::MAX) as u32;
            let what = format!("/shares{q} at {h}");
            let list = payees(s, &what, &self.limits)?;
            hash_at.insert(h, (key(&s["blockhash"], "blockhash")?, list));
        }
        let mut out = Vec::new();
        for (i, h) in headers["headers"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let height = from + i as u32;
            let (hash, mut list) = hash_at
                .remove(&height)
                .ok_or_else(|| anyhow!("/shares{q} has no share at {height}"))?;
            let what = format!("/shares{q} at {height}");
            let uncles = uncles(h, &mut list, &self.limits)?;
            let (payee, payees) = self.fallback(&h["miner_bitcoin_address"], list, &what);
            out.push(NodeShare {
                hash,
                prev: key(&h["prev_share_blockhash"], "prev_share_blockhash")?,
                height,
                bits: num(&h["bits"], "bits")? as u32,
                payee,
                payees,
                uncles,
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
    /// (lab, 2026-11-03). So it goes on down until the chain joins what is indexed as
    /// confirmed: a share that had left the chain before, and is back, joins nothing. `from`
    /// is as far down as it goes, after the first sync the lowest height indexed.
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
            if index.is_confirmed(&bottom.prev) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::address::NetworkUnchecked;
    use bdk_wallet::bitcoin::{Address, Network, ScriptBuf};
    use hubledger::btc;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};
    use serde_json::json;

    const NETWORKS: [(&str, Network); 4] = [
        ("mainnet", Network::Bitcoin),
        ("testnet4", Network::Testnet4),
        ("signet", Network::Signet),
        ("regtest", Network::Regtest),
    ];

    /// A script of each kind `Address::from_script` takes, and near misses of them.
    fn some_script(rng: &mut StdRng) -> Vec<u8> {
        let bytes = |rng: &mut StdRng, n: usize| -> Vec<u8> { (0..n).map(|_| rng.gen()).collect() };
        let mut s = match rng.gen_range(0..9) {
            0 => [&[0x76, 0xa9, 0x14][..], &bytes(rng, 20)[..], &[0x88, 0xac]].concat(),
            1 => [&[0xa9, 0x14][..], &bytes(rng, 20)[..], &[0x87]].concat(),
            2 => [&[0x00, 0x14][..], &bytes(rng, 20)[..]].concat(),
            3 => [&[0x00, 0x20][..], &bytes(rng, 32)[..]].concat(),
            4 => [&[0x51, 0x20][..], &bytes(rng, 32)[..]].concat(),
            // Any version, any length, some past what a witness program can be.
            5 | 6 => {
                let version = match rng.gen_range(0..17u8) {
                    0 => 0,
                    v => 0x50 + v,
                };
                let len = rng.gen_range(0..42);
                [&[version, len as u8][..], &bytes(rng, len)[..]].concat()
            }
            7 => {
                let len = rng.gen_range(0..40);
                bytes(rng, len)
            }
            _ => [&[0x76, 0xa9, 0x14][..], &bytes(rng, 20)[..], &[0x88, 0xac]].concat(),
        };
        // Now and then one byte off: a push length, an opcode, a length.
        if rng.gen_range(0..6) == 0 && !s.is_empty() {
            match rng.gen_range(0..3) {
                0 => {
                    s.pop();
                }
                1 => s.push(rng.gen()),
                _ => {
                    let i = rng.gen_range(0..s.len());
                    s[i] = rng.gen();
                }
            }
        }
        s
    }

    /// The node names a payee `Address::from_script(script, network).to_string()`
    /// and sorts its window by that string; it takes a list entry only if its
    /// script is a P2PKH, P2SH, P2WPKH, P2WSH or P2TR one. The wallet's rust-bitcoin
    /// is the release the node builds with, so each of these is held against it.
    #[test]
    fn payees_are_named_read_and_listed_as_the_node_does() {
        let mut rng = StdRng::seed_from_u64(0x4842_0f1c);
        let mut named = 0;
        for _ in 0..20_000 {
            let script = some_script(&mut rng);
            let node_script = ScriptBuf::from_bytes(script.clone());
            let payee_script = node_script.len() <= 34
                && (node_script.is_p2pkh()
                    || node_script.is_p2sh()
                    || node_script.is_p2wpkh()
                    || node_script.is_p2wsh()
                    || node_script.is_p2tr());
            assert_eq!(
                btc::is_standard_payout_script(&script),
                payee_script,
                "{}",
                hex::encode(&script)
            );
            for (chain, network) in NETWORKS {
                let ours = btc::script_to_address(&script, chain).ok();
                let node = Address::from_script(&node_script, network)
                    .ok()
                    .map(|a| a.to_string());
                assert_eq!(ours, node, "{} on {chain}", hex::encode(&script));
                let Some(address) = node else { continue };
                named += 1;
                // Read back from any network, as a peer's share names it.
                assert_eq!(any_address_to_script(&address).unwrap(), script);
                let parsed: Address<NetworkUnchecked> = address.parse().unwrap();
                assert_eq!(parsed.assume_checked().script_pubkey(), node_script);
            }
        }
        assert!(named > 40_000, "{named}");
    }

    /// Strings that are no address the node would print are refused, and never
    /// read as one: rust-bitcoin refuses them too, or reads them to another script.
    #[test]
    fn strings_are_read_as_rust_bitcoin_reads_them() {
        let mut rng = StdRng::seed_from_u64(0x4842_0f1d);
        for _ in 0..20_000 {
            let script = some_script(&mut rng);
            let (chain, _) = NETWORKS[rng.gen_range(0..4)];
            let Ok(good) = btc::script_to_address(&script, chain) else {
                continue;
            };
            let mut chars: Vec<char> = good.chars().collect();
            let i = rng.gen_range(0..chars.len());
            chars[i] = "123456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ0l"
                .chars()
                .nth(rng.gen_range(0..60))
                .unwrap();
            let s: String = chars.into_iter().collect();
            let theirs = s
                .parse::<Address<NetworkUnchecked>>()
                .ok()
                .map(|a| a.assume_checked().script_pubkey().into_bytes());
            assert_eq!(any_address_to_script(&s).ok(), theirs, "{s}");
        }
    }

    /// A payee address or list the hub cannot read marks its share alone: an
    /// empty fallback, which every window holding it refuses (fed_sidecar's
    /// `p2pool` tests), while the page it came in reads on.
    #[test]
    fn an_unreadable_payee_marks_only_its_share() {
        let mut api = NodeApi::new("127.0.0.1:9", None, None, "regtest");
        let genesis = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let (script, list) = api.fallback(&json!(genesis), Ok(vec![]), "t");
        assert_eq!(script, any_address_to_script(genesis).unwrap());
        assert!(list.is_empty());
        let (script, _) = api.fallback(&json!("not an address"), Ok(vec![]), "t");
        assert!(script.is_empty());
        let (script, _) = api.fallback(&Value::Null, Ok(vec![]), "t");
        assert!(script.is_empty());

        // A list the node's check_payees refuses: a version 2 program.
        let v2 = format!("5220{}", "07".repeat(32));
        let read = |payees: Value| payees_of(&json!({ "payees": payees }));
        assert!(read(json!([{ "script": v2, "part": 1 }])).unwrap().is_err());
        assert!(read(json!([{ "script": "zz", "part": 1 }]))
            .unwrap()
            .is_err());
        assert!(read(json!("nope")).unwrap().is_err());
        let wpkh = format!("0014{}", "07".repeat(20));
        let over = json!([{ "script": wpkh, "part": u64::from(u32::MAX) + 1 }]);
        assert!(read(over).unwrap().is_err());
        let good = read(json!([{ "script": wpkh, "part": 7 }]))
            .unwrap()
            .unwrap();
        let (script, list) = api.fallback(&json!(genesis), Ok(good.clone()), "t");
        assert!(!script.is_empty() && list == good);
        let bad = read(json!([{ "script": v2, "part": 1 }])).unwrap();
        let (script, list) = api.fallback(&json!(genesis), bad, "t");
        assert!(script.is_empty() && list.is_empty());
        // No body yet is the node's to fix: the read fails, and is tried again.
        assert!(read(Value::Null).is_err());
        assert!(payees_of(&json!({})).unwrap().unwrap().is_empty());
    }

    fn payees_of(v: &Value) -> Result<std::result::Result<Vec<Payee>, String>> {
        payees(v, "t", &Limits::for_chain("regtest"))
    }

    /// A list or uncles past the share chain's own limits make the share unreadable, and
    /// the limits are the chain's: a legacy one still takes 256 payees.
    #[test]
    fn a_share_is_held_to_its_chains_limits() {
        let list = |n: u32| -> Value {
            let mut scripts: Vec<String> = (0..n)
                .map(|i| format!("0014{:08x}{}", i, "07".repeat(16)))
                .collect();
            scripts.sort();
            let entries = scripts.iter().map(|s| json!({ "script": s, "part": 1 }));
            json!({ "payees": entries.collect::<Vec<_>>() })
        };
        let (now, legacy) = (Limits::for_chain("regtest"), Limits::legacy("regtest"));
        assert!(payees(&list(16), "t", &now).unwrap().is_ok());
        assert!(payees(&list(17), "t", &now).unwrap().is_err());
        assert!(payees(&list(256), "t", &legacy).unwrap().is_ok());

        let named = |n: usize| json!({ "uncles": vec!["11".repeat(32); n] });
        let read = |n: usize, limits: &Limits| {
            let mut list = Ok(vec![]);
            let uncles = uncles(&named(n), &mut list, limits).unwrap();
            (uncles.len(), list.is_ok())
        };
        assert_eq!(read(3, &now), (3, true));
        assert_eq!(read(4, &now), (0, false));
        let none = Limits {
            max_uncles: 0,
            ..now
        };
        assert_eq!(read(0, &none), (0, true));
        assert_eq!(read(1, &none), (0, false));
        assert!(uncles(&json!({}), &mut Ok(vec![]), &none)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_nodes_health_is_read_in_every_form_it_takes() {
        let silent = BuiltRules::default();
        assert_eq!(read_health("OK").unwrap(), (Health::Well, silent));
        assert_eq!(
            read_health(r#"{"ok":true,"reason":null}"#).unwrap(),
            (Health::Well, silent)
        );
        // A node that is not well says its rules too.
        let forked = r#"{"ok":false,"reason":"unresolvable_heavier_fork","ruleset_version":2,
                         "max_payees":16,"max_uncles":3}"#;
        let rules = BuiltRules {
            ruleset_version: Some(2),
            max_payees: Some(16),
            max_uncles: Some(3),
        };
        assert_eq!(
            read_health(forked).unwrap(),
            (Health::Unwell("unresolvable_heavier_fork".into()), rules)
        );
        assert!(matches!(
            read_health(r#"{"ok":false,"reason":null}"#).unwrap(),
            (Health::Unwell(_), _)
        ));
        for bad in [
            "",
            "<html>",
            "{}",
            r#"{"ok":"yes"}"#,
            r#"{"ok":true,"ruleset_version":"2"}"#,
        ] {
            read_health(bad).unwrap_err();
        }
    }
}
