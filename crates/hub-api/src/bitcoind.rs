//! Bitcoin Core / Knots JSON-RPC backend: `getblocktemplate`, `submitblock`, and
//! mode A distribution through a bitcoind wallet, signed (`walletcreatefundedpsbt`,
//! `walletprocesspsbt`, `finalizepsbt`) for the hub to record before it is sent
//! (`sendrawtransaction`). With `[wallet] descriptor_file` the hub pays through
//! [`crate::wallet`] instead.

use crate::chain::{ChainBackend, PaymentState, Template};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use hubledger::btc::{display_hex, from_display_hex, TxOut};
use hubledger::Hash32;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub struct BitcoindRpc {
    url: String,
    auth: String,
    wallet: Option<String>,
    chain: String,
}

impl BitcoindRpc {
    pub fn new(cfg: &crate::config::BitcoindCfg, chain: &str) -> Result<Self> {
        let creds = match (&cfg.rpc_cookie, &cfg.rpc_user, &cfg.rpc_password) {
            (Some(c), _, _) => std::fs::read_to_string(c)
                .with_context(|| format!("reading cookie {c}"))?
                .trim()
                .to_string(),
            (None, Some(u), Some(p)) => format!("{u}:{p}"),
            _ => bail!("set bitcoind.rpc_cookie or rpc_user + rpc_password"),
        };
        Ok(Self {
            url: cfg.rpc_url.trim_end_matches('/').to_string(),
            auth: format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(creds)
            ),
            wallet: cfg.wallet.clone(),
            chain: chain.to_string(),
        })
    }

    /// The display hash of the main-chain block at `height`, `None` above the tip.
    pub fn block_hash(&self, height: u32) -> Result<Option<String>> {
        match self.call("getblockhash", json!([height]), false) {
            Ok(h) => Ok(Some(
                h.as_str()
                    .ok_or_else(|| anyhow!("getblockhash: not a string"))?
                    .to_string(),
            )),
            // -8: block height out of range.
            Err(e) if e.to_string().contains("-8") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// A node-level RPC call (no wallet), for read-only clients such as the auditor.
    pub fn query(&self, method: &str, params: Value) -> Result<Value> {
        self.call(method, params, false)
    }

    /// Send a signed transaction (hex) to the network. One the node has already, in its
    /// mempool or a block, counts as sent.
    pub fn send_raw(&self, raw: &str) -> Result<()> {
        match self.call("sendrawtransaction", json!([raw]), false) {
            Ok(_) => Ok(()),
            // Sent before, as a restart or a rebroadcast finds.
            Err(e) if already_sent(&e.to_string()) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The txid and network serialization of a funded PSBT, signed and finalized by the wallet.
    fn sign_psbt(&self, psbt: &str) -> Result<(Hash32, Vec<u8>)> {
        let processed = self.call("walletprocesspsbt", json!([psbt]), true)?;
        let fin = self.call("finalizepsbt", json!([processed["psbt"]]), false)?;
        let raw = match (fin["complete"].as_bool(), fin["hex"].as_str()) {
            (Some(true), Some(raw)) => raw,
            _ => bail!("bitcoind's wallet could not sign the distribution"),
        };
        let tx = self.call("decoderawtransaction", json!([raw]), false)?;
        let txid = tx["txid"]
            .as_str()
            .ok_or_else(|| anyhow!("decoderawtransaction returned no txid"))?;
        Ok((from_display_hex(txid)?, hex::decode(raw)?))
    }

    /// Unlock the coins a decoded transaction (`decoderawtransaction`'s, or `decodepsbt`'s
    /// `tx`) spends.
    fn unlock_inputs(&self, tx: &Value) -> Result<()> {
        let coins: Vec<Value> = tx["vin"]
            .as_array()
            .ok_or_else(|| anyhow!("a decoded transaction with no vin"))?
            .iter()
            .map(|i| json!({ "txid": i["txid"], "vout": i["vout"] }))
            .collect();
        self.call("lockunspent", json!([true, coins]), true)?;
        Ok(())
    }

    fn call(&self, method: &str, params: Value, use_wallet: bool) -> Result<Value> {
        let url = match (&self.wallet, use_wallet) {
            (Some(w), true) => format!("{}/wallet/{}", self.url, w),
            _ => self.url.clone(),
        };
        let body = json!({ "jsonrpc": "1.0", "id": "hb", "method": method, "params": params });
        let resp = crate::http()
            .post(&url)
            .set("Authorization", &self.auth)
            .send_json(body);
        let v: Value = match resp {
            Ok(r) => r.into_json()?,
            Err(ureq::Error::Status(_, r)) => {
                r.into_json().map_err(|e| anyhow!("{method}: {e}"))?
            }
            Err(e) => return Err(anyhow!("{method}: {e}")),
        };
        if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
            bail!("{method}: {e}");
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }
}

fn already_sent(error: &str) -> bool {
    ["already in", "txn-already-known", "already-in-mempool"]
        .iter()
        .any(|m| error.contains(m))
}

pub use hubledger::btc::script_to_address;

fn u32_field(v: &Value, k: &str) -> Result<u32> {
    v.get(k)
        .and_then(|x| x.as_u64())
        .map(|x| x as u32)
        .ok_or_else(|| anyhow!("template missing {k}"))
}

impl ChainBackend for BitcoindRpc {
    fn template(&self) -> Result<Template> {
        // Signet nodes refuse templates unless the client acknowledges the signet rule.
        let rules = if self.chain == "signet" {
            json!(["segwit", "signet"])
        } else {
            json!(["segwit"])
        };
        let t = self.call("getblocktemplate", json!([{ "rules": rules }]), false)?;
        let mut txids = Vec::new();
        let mut wtxids = Vec::new();
        let mut txs = Vec::new();
        for tx in t["transactions"].as_array().cloned().unwrap_or_default() {
            let txid = from_display_hex(
                tx["txid"]
                    .as_str()
                    .ok_or_else(|| anyhow!("tx without txid"))?,
            )?;
            txids.push(txid);
            // `hash` is the wtxid (Core 0.13 and later); a transaction
            // without a witness has wtxid = txid.
            wtxids.push(match tx["hash"].as_str() {
                Some(h) => from_display_hex(h)?,
                None => txid,
            });
            txs.push(hex::decode(
                tx["data"]
                    .as_str()
                    .ok_or_else(|| anyhow!("tx without data"))?,
            )?);
        }
        // Core sends `default_witness_commitment` whenever segwit is active;
        // compute it from the wtxids when a node does not, so every template
        // carries one (an SV2 coinbase is SegWit-serialized, TDR 06a §0).
        let witness_commitment = match t["default_witness_commitment"].as_str() {
            Some(h) => hex::decode(h)?,
            None => crate::chain::witness_commitment_script(&wtxids),
        };
        Ok(Template {
            height: u32_field(&t, "height")?,
            prev_hash: from_display_hex(
                t["previousblockhash"]
                    .as_str()
                    .ok_or_else(|| anyhow!("no previousblockhash"))?,
            )?,
            version: u32_field(&t, "version")?,
            bits: u32::from_str_radix(t["bits"].as_str().unwrap_or(""), 16).context("bits")?,
            curtime: u32_field(&t, "curtime")?,
            mintime: u32_field(&t, "mintime")?,
            coinbase_value: t["coinbasevalue"]
                .as_u64()
                .ok_or_else(|| anyhow!("no coinbasevalue"))?,
            txids,
            wtxids,
            txs,
            witness_commitment: Some(witness_commitment),
        })
    }

    fn tip(&self) -> Result<(u32, Hash32)> {
        let h = self
            .call("getblockcount", json!([]), false)?
            .as_u64()
            .ok_or_else(|| anyhow!("getblockcount"))? as u32;
        let hash = self.call("getbestblockhash", json!([]), false)?;
        Ok((h, from_display_hex(hash.as_str().unwrap_or(""))?))
    }

    fn coinbase_at(&self, height: u32) -> Result<Option<(Hash32, Vec<TxOut>)>> {
        let hash = match self.call("getblockhash", json!([height]), false) {
            Ok(h) => h,
            // -8: block height out of range.
            Err(e) if e.to_string().contains("-8") => return Ok(None),
            Err(e) => return Err(e),
        };
        let hash = hash.as_str().unwrap_or("").to_string();
        let raw = self.call("getblock", json!([hash, 0]), false)?;
        let raw = hex::decode(raw.as_str().unwrap_or(""))?;
        let (_, txs) =
            hubledger::btc::parse_block(&raw).map_err(|e| anyhow!("block {hash}: {e:?}"))?;
        let cb = txs
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("block {hash} has no coinbase"))?;
        Ok(Some((from_display_hex(&hash)?, cb.outputs)))
    }

    fn prune_height(&self) -> Result<Option<u32>> {
        let info = self.call("getblockchaininfo", json!([]), false)?;
        if info["pruned"].as_bool() != Some(true) {
            return Ok(None);
        }
        Ok(info["pruneheight"].as_u64().map(|h| h as u32))
    }

    fn header_at(&self, height: u32) -> Result<Option<crate::chain::HeaderInfo>> {
        let Some(hash) = self.block_hash(height)? else {
            return Ok(None);
        };
        let h = self.call("getblockheader", json!([hash, true]), false)?;
        let n = |k: &str| {
            h[k].as_u64()
                .map(|v| v as u32)
                .ok_or_else(|| anyhow!("getblockheader {hash}: no {k}"))
        };
        let bits = u32::from_str_radix(h["bits"].as_str().unwrap_or(""), 16)
            .with_context(|| format!("getblockheader {hash}: bits"))?;
        Ok(Some(crate::chain::HeaderInfo {
            hash: from_display_hex(&hash)?,
            facts: hubledger::fpps::BlockFacts {
                height,
                time: n("time")?,
                mediantime: n("mediantime")?,
                bits,
            },
        }))
    }

    fn reward_at(&self, height: u32) -> Result<(u64, u64)> {
        let s = self.call(
            "getblockstats",
            json!([height, ["subsidy", "totalfee"]]),
            false,
        )?;
        let n = |k: &str| {
            s[k].as_u64()
                .ok_or_else(|| anyhow!("getblockstats {height}: no {k}"))
        };
        Ok((n("subsidy")?, n("totalfee")?))
    }

    fn block_txs_at(&self, height: u32) -> Result<Option<(Hash32, Vec<hubledger::btc::BlockTx>)>> {
        let Some(hash) = self.block_hash(height)? else {
            return Ok(None);
        };
        let raw = self.call("getblock", json!([hash, 0]), false)?;
        let raw = hex::decode(raw.as_str().unwrap_or(""))?;
        let (_, txs) =
            hubledger::btc::parse_block(&raw).map_err(|e| anyhow!("block {hash}: {e:?}"))?;
        Ok(Some((from_display_hex(&hash)?, txs)))
    }

    fn submit_block(&self, block: &[u8]) -> Result<Option<String>> {
        let r = self.call("submitblock", json!([hex::encode(block)]), false)?;
        Ok(match r {
            Value::Null => None,
            Value::String(s) if s == "duplicate" => None,
            other => Some(other.to_string()),
        })
    }

    /// Funded and signed by the wallet as `sendmany` would, and not sent. Its coins are locked
    /// (in the wallet's memory, until `bitcoind` restarts) so that nothing spends them first.
    fn sign_payments(&self, _from_script: &[u8], outputs: &[TxOut]) -> Result<(Hash32, Vec<u8>)> {
        if self.wallet.is_none() {
            bail!("no bitcoind wallet configured for distribution (bitcoind.wallet)");
        }
        let mut amounts: BTreeMap<String, u64> = BTreeMap::new();
        for o in outputs {
            *amounts
                .entry(script_to_address(&o.script, &self.chain)?)
                .or_default() += o.value;
        }
        let obj: serde_json::Map<String, Value> = amounts
            .into_iter()
            .map(|(a, s)| (a, json!(s as f64 / 100_000_000.0)))
            .collect();
        let funded = self.call(
            "walletcreatefundedpsbt",
            json!([[], obj, 0, { "lockUnspents": true }]),
            true,
        )?;
        let psbt = funded["psbt"]
            .as_str()
            .ok_or_else(|| anyhow!("walletcreatefundedpsbt returned no psbt"))?;
        let signed = self.sign_psbt(psbt);
        if signed.is_err() {
            let unlocked = self
                .call("decodepsbt", json!([psbt]), false)
                .and_then(|p| self.unlock_inputs(&p["tx"]));
            if let Err(e) = unlocked {
                tracing::warn!("unlocking the coins of a distribution not signed: {e:#}");
            }
        }
        signed
    }

    fn broadcast_payment(&self, raw: &[u8]) -> Result<()> {
        self.send_raw(&hex::encode(raw))
    }

    fn release_payment(&self, raw: &[u8]) -> Result<()> {
        let tx = self.call("decoderawtransaction", json!([hex::encode(raw)]), false)?;
        self.unlock_inputs(&tx)
    }

    /// The wallet keeps what it sent, and Core resends it by itself only every 12 to 36
    /// hours: a transaction the node lost (killed before relaying it, its chain rewound
    /// under it, so that its inputs were missing when it was loaded again) waits that long.
    /// One signed and never sent the wallet has no copy of: `raw` is sent, and from then on
    /// the wallet holds it as its own.
    fn resend_payment(&self, txid: &Hash32, raw: Option<&[u8]>) -> Result<PaymentState> {
        let id = display_hex(txid);
        let t = match (self.call("gettransaction", json!([id]), true), raw) {
            (Ok(t), _) => t,
            // -5: not the wallet's transaction.
            (Err(e), Some(raw)) if e.to_string().contains("-5") => {
                self.send_raw(&hex::encode(raw))?;
                return Ok(PaymentState::Pending);
            }
            (Err(e), _) => return Err(e),
        };
        let confirmations = t["confirmations"].as_i64().unwrap_or(0);
        if confirmations > 0 {
            let height = t["blockheight"]
                .as_u64()
                .ok_or_else(|| anyhow!("gettransaction {id}: no blockheight"))?;
            return Ok(PaymentState::Confirmed(height as u32));
        }
        if confirmations < 0 {
            return Ok(PaymentState::Conflicted);
        }
        let raw = t["hex"]
            .as_str()
            .ok_or_else(|| anyhow!("gettransaction {id}: no hex"))?;
        self.send_raw(raw)?;
        Ok(PaymentState::Pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_round_trip() {
        let a = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let s = hubledger::btc::address_to_script(a, Some("mainnet")).unwrap();
        assert_eq!(script_to_address(&s, "mainnet").unwrap(), a);
    }

    #[test]
    fn an_already_sent_transaction_is_not_an_error() {
        assert!(already_sent(
            "sendrawtransaction: -27 Transaction already in block chain"
        ));
        assert!(already_sent("sendrawtransaction: -26 txn-already-known"));
        assert!(!already_sent(
            "sendrawtransaction: -25 bad-txns-inputs-missingorspent"
        ));
    }
}
