//! Bitcoin Core / Knots JSON-RPC backend: `getblocktemplate`, `submitblock`, and
//! mode A distribution through a bitcoind wallet, signed (`createrawtransaction`,
//! `fundrawtransaction`, `signrawtransactionwithwallet`) for the hub to record before it is
//! sent (`sendrawtransaction`); for one that needs more of the wallet's coins than a
//! transaction can spend, the merges it waits for. With `[wallet] descriptor_file` the hub
//! pays through [`crate::wallet`] instead.

use crate::chain::{
    Bump, ChainBackend, Consolidation, PaidFee, PaymentState, Template, TooManyInputs,
    CONSOLIDATION_MAX_INPUTS,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use hubledger::btc::{display_hex, from_display_hex, TxOut};
use hubledger::Hash32;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

/// The fees of the transactions this client funded, by txid: the hub records each one's fee
/// rate, from which its fee bumps step up. Only the newest few are kept.
const FEES_KEPT: usize = 4_096;

pub struct BitcoindRpc {
    url: String,
    auth: String,
    wallet: Option<String>,
    chain: String,
    fees: Mutex<HashMap<Hash32, PaidFee>>,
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
            fees: Mutex::new(HashMap::new()),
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

    /// `inputs` (none: the wallet's choice) paying `outputs`, funded by the wallet as
    /// `options` say, with its coins locked, then signed: the txid and network serialization.
    /// Raw transactions and not PSBTs: a PSBT carries each input's whole previous transaction,
    /// and one spending hundreds of coins paid by large ones (a pool's batched payouts, a
    /// wallet's own funding) outgrows the 32 MiB a node takes in a request. The 2,000-coin
    /// regtest's merges did, at 41 MB each. One that needs more coins than a transaction can
    /// spend fails with [`TooManyInputs`].
    fn fund_and_sign(
        &self,
        inputs: Value,
        outputs: Value,
        options: Value,
    ) -> Result<(Hash32, Vec<u8>)> {
        self.fund_and_sign_keeping(inputs, outputs, options, None)
    }

    /// [`Self::fund_and_sign`]; a transaction not signed has its coins unlocked, but for those
    /// `replaced` (a decoded transaction a fee bump was to replace) spends, which stay its own.
    fn fund_and_sign_keeping(
        &self,
        inputs: Value,
        outputs: Value,
        options: Value,
        replaced: Option<&Value>,
    ) -> Result<(Hash32, Vec<u8>)> {
        // BIP-125: every payment the hub signs can be replaced by one paying more fee.
        let unfunded = self.call(
            "createrawtransaction",
            json!([inputs, outputs, 0, true]),
            false,
        )?;
        let funded = match self.call("fundrawtransaction", json!([unfunded, options]), true) {
            Ok(funded) => funded,
            Err(e) if too_many_inputs(&e.to_string()) => {
                return Err(TooManyInputs(e.to_string()).into())
            }
            Err(e) => return Err(e),
        };
        let fee = rpc_sats(&funded["fee"]);
        let funded = funded["hex"]
            .as_str()
            .ok_or_else(|| anyhow!("fundrawtransaction returned no hex"))?;
        let signed = self.sign_funded(funded);
        if let (Ok((txid, _, vsize)), Some(fee)) = (&signed, fee) {
            let mut fees = self.fees.lock().unwrap();
            if fees.len() >= FEES_KEPT {
                fees.clear();
            }
            fees.insert(
                *txid,
                PaidFee {
                    fee_sats: fee,
                    feerate_sat_vb: fee as f64 / (*vsize).max(1) as f64,
                },
            );
        }
        let signed = signed.map(|(txid, raw, _)| (txid, raw));
        if signed.is_err() {
            let unlocked = self
                .call("decoderawtransaction", json!([funded]), false)
                .and_then(|tx| self.unlock_inputs_but(&tx, replaced));
            if let Err(e) = unlocked {
                tracing::warn!("unlocking the coins of a transaction not signed: {e:#}");
            }
        }
        signed
    }

    /// A funded raw transaction, signed by the wallet: its txid, network serialization and
    /// virtual size.
    fn sign_funded(&self, funded: &str) -> Result<(Hash32, Vec<u8>, u64)> {
        let signed = self.call("signrawtransactionwithwallet", json!([funded]), true)?;
        let raw = match (signed["complete"].as_bool(), signed["hex"].as_str()) {
            (Some(true), Some(raw)) => raw,
            _ => bail!("bitcoind's wallet could not sign the transaction"),
        };
        let tx = self.call("decoderawtransaction", json!([raw]), false)?;
        let txid = tx["txid"]
            .as_str()
            .ok_or_else(|| anyhow!("decoderawtransaction returned no txid"))?;
        let vsize = tx["vsize"].as_u64().unwrap_or(0);
        Ok((from_display_hex(txid)?, hex::decode(raw)?, vsize))
    }

    /// `outputs` by address, as `createrawtransaction` takes them: each address once, paid
    /// what all its outputs add up to.
    fn outputs_by_address(&self, outputs: &[TxOut]) -> Result<BTreeMap<String, u64>> {
        let mut amounts: BTreeMap<String, u64> = BTreeMap::new();
        for o in outputs {
            *amounts
                .entry(script_to_address(&o.script, &self.chain)?)
                .or_default() += o.value;
        }
        Ok(amounts)
    }

    /// One transaction of [`ChainBackend::sign_consolidation`]: `coins`, `listunspent`'s
    /// outpoints with their amounts, spent in full to a new change address, which pays the fee.
    fn sign_merge(&self, coins: &[(Value, u64)], avoid_script: &[u8]) -> Result<Consolidation> {
        let address = self.call("getrawchangeaddress", json!([]), true)?;
        let address = address
            .as_str()
            .ok_or_else(|| anyhow!("getrawchangeaddress: not a string"))?;
        let script = hubledger::btc::address_to_script(address, Some(&self.chain))
            .map_err(|e| anyhow!("getrawchangeaddress {address}: {e:?}"))?;
        if script == avoid_script {
            bail!("bitcoind's wallet gave the payout address {address} as a change address");
        }
        let inputs: Vec<&Value> = coins.iter().map(|(c, _)| c).collect();
        let mut output = serde_json::Map::new();
        output.insert(
            address.to_string(),
            rpc_btc(coins.iter().map(|(_, s)| s).sum()),
        );
        let options = json!({
            "add_inputs": false,
            "subtractFeeFromOutputs": [0],
            "lockUnspents": true,
            "replaceable": true,
        });
        let (txid, raw) = self.fund_and_sign(json!(inputs), json!([output]), options)?;
        Ok(Consolidation {
            txid,
            raw,
            inputs: coins.len(),
        })
    }

    /// Unlock the coins a decoded transaction (`decoderawtransaction`'s) spends.
    fn unlock_inputs(&self, tx: &Value) -> Result<()> {
        self.unlock_inputs_but(tx, None)
    }

    /// Unlock the coins a decoded transaction spends, but for those `kept` (another decoded
    /// transaction) spends too: a fee bump not sent gives back only what it added, and the
    /// transaction it was to replace keeps its own coins locked.
    fn unlock_inputs_but(&self, tx: &Value, kept: Option<&Value>) -> Result<()> {
        let outpoint = |i: &Value| {
            (
                i["txid"].as_str().unwrap_or("").to_string(),
                i["vout"].as_u64(),
            )
        };
        let keep: std::collections::HashSet<(String, Option<u64>)> = kept
            .and_then(|k| k["vin"].as_array())
            .into_iter()
            .flatten()
            .map(outpoint)
            .collect();
        let coins: Vec<Value> = tx["vin"]
            .as_array()
            .ok_or_else(|| anyhow!("a decoded transaction with no vin"))?
            .iter()
            .filter(|i| !keep.contains(&outpoint(i)))
            .map(|i| json!({ "txid": i["txid"], "vout": i["vout"] }))
            .collect();
        if coins.is_empty() {
            return Ok(());
        }
        self.call("lockunspent", json!([true, coins]), true)?;
        Ok(())
    }

    /// One try of [`ChainBackend::bump_payment`] at `rate` sat/vB, for the decoded `tx` it
    /// replaces, which paid `prev_fee`.
    fn bump_at(
        &self,
        bump: &Bump<'_>,
        tx: &Value,
        rate: f64,
        prev_fee: u64,
    ) -> Result<(Hash32, Vec<u8>)> {
        let inputs: Vec<Value> = tx["vin"]
            .as_array()
            .ok_or_else(|| anyhow!("a decoded transaction with no vin"))?
            .iter()
            .map(|i| json!({ "txid": i["txid"], "vout": i["vout"], "sequence": 0xffff_fffdu32 }))
            .collect();
        let (outputs, options, kept) = if bump.payouts.is_empty() {
            let out = tx["vout"]
                .as_array()
                .and_then(|v| v.first())
                .ok_or_else(|| anyhow!("a coin merge with no output"))?;
            let address = out["scriptPubKey"]["address"]
                .as_str()
                .ok_or_else(|| anyhow!("a coin merge to no address"))?
                .to_string();
            let value = rpc_sats(&out["value"]).ok_or_else(|| anyhow!("a coin merge's value"))?;
            let all = value.saturating_add(prev_fee);
            let mut o = serde_json::Map::new();
            o.insert(address, rpc_btc(all));
            let options = json!({
                "add_inputs": false,
                "subtractFeeFromOutputs": [0],
                "lockUnspents": true,
                "replaceable": true,
                "fee_rate": rate,
            });
            (Value::Object(o), options, BTreeMap::new())
        } else {
            let kept = self.outputs_by_address(bump.payouts)?;
            let o: serde_json::Map<String, Value> =
                kept.iter().map(|(a, s)| (a.clone(), rpc_btc(*s))).collect();
            // Coins it adds for the higher fee are confirmed ones (BIP-125 rule 2): the change
            // of another payment still in no block can vanish with it, as when a block takes a
            // transaction this one's bump had replaced in this node's mempool, and a bump
            // spending it could then never be signed again. Its own inputs, preset, are kept
            // whatever their depth: a payment spending the one before it in its round.
            let options = json!({
                "add_inputs": true,
                "minconf": 1,
                "lockUnspents": true,
                "replaceable": true,
                "fee_rate": rate,
            });
            (Value::Object(o), options, kept)
        };
        let (new_txid, raw) =
            self.fund_and_sign_keeping(json!(inputs), outputs, options, Some(tx))?;
        // What was signed pays each payout exactly, and its change, if any, not to the payout
        // address.
        let signed = self.call("decoderawtransaction", json!([hex::encode(&raw)]), false)?;
        let mut paid: BTreeMap<String, u64> = BTreeMap::new();
        for o in signed["vout"].as_array().into_iter().flatten() {
            let a = o["scriptPubKey"]["address"]
                .as_str()
                .unwrap_or("")
                .to_string();
            *paid.entry(a).or_default() += rpc_sats(&o["value"]).unwrap_or(0);
        }
        let avoid = script_to_address(bump.avoid_script, &self.chain).ok();
        let extra: Vec<&String> = paid.keys().filter(|a| !kept.contains_key(*a)).collect();
        let wrong = kept.iter().any(|(a, s)| paid.get(a) != Some(s))
            || (!kept.is_empty() && extra.len() > 1)
            || extra.iter().any(|a| Some(a.as_str()) == avoid.as_deref());
        if wrong {
            if let Err(e) = self.unlock_inputs_but(&signed, Some(tx)) {
                tracing::warn!("unlocking the coins of a fee bump refused: {e:#}");
            }
            bail!("bitcoind's wallet signed a fee bump that does not pay what the original paid");
        }
        Ok((new_txid, raw))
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

/// The wallet found the coins and could not fit them in one transaction: Core 26 and later
/// say the inputs exceed the maximum weight, earlier ones that the transaction is too large.
fn too_many_inputs(error: &str) -> bool {
    error.contains("maximum weight") || error.contains("Transaction too large")
}

/// A JSON-RPC amount in BTC, in sats.
fn rpc_sats(btc: &Value) -> Option<u64> {
    btc.as_f64()
        .filter(|b| *b >= 0.0)
        .map(|b| (b * 100_000_000.0).round() as u64)
}

/// A JSON-RPC amount in BTC.
fn rpc_btc(sats: u64) -> Value {
    json!(sats as f64 / 100_000_000.0)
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
        let obj: serde_json::Map<String, Value> = self
            .outputs_by_address(outputs)?
            .into_iter()
            .map(|(a, s)| (a, rpc_btc(s)))
            .collect();
        self.fund_and_sign(
            json!([]),
            json!(obj),
            json!({ "lockUnspents": true, "replaceable": true }),
        )
    }

    /// From `listunspent`: confirmed, spendable and unlocked coins, immature coinbases left out.
    fn sign_consolidation(&self, sats: u64, avoid_script: &[u8]) -> Result<Vec<Consolidation>> {
        if self.wallet.is_none() {
            bail!("no bitcoind wallet configured for distribution (bitcoind.wallet)");
        }
        let listed = self.call("listunspent", json!([1, 9_999_999, [], false]), true)?;
        let mut coins: Vec<(Value, u64)> = listed
            .as_array()
            .ok_or_else(|| anyhow!("listunspent: not a list"))?
            .iter()
            .filter(|c| c["spendable"].as_bool() == Some(true))
            .filter_map(|c| {
                let outpoint = json!({ "txid": c["txid"], "vout": c["vout"] });
                Some((outpoint, rpc_sats(&c["amount"])?))
            })
            .collect();
        coins.sort_by(|a, b| b.1.cmp(&a.1));
        let (mut needed, mut covered) = (0, 0u64);
        for (_, s) in &coins {
            if covered >= sats {
                break;
            }
            covered = covered.saturating_add(*s);
            needed += 1;
        }
        if needed <= 1 {
            return Ok(Vec::new());
        }
        let mut signed: Vec<Consolidation> = Vec::new();
        for batch in coins[..needed].chunks(CONSOLIDATION_MAX_INPUTS) {
            if batch.len() < 2 {
                continue;
            }
            match self.sign_merge(batch, avoid_script) {
                Ok(c) => signed.push(c),
                Err(e) => {
                    for c in &signed {
                        if let Err(e) = self.release_payment(&c.raw) {
                            tracing::warn!("unlocking the coins of a merge not sent: {e:#}");
                        }
                    }
                    return Err(e);
                }
            }
        }
        Ok(signed)
    }

    fn broadcast_payment(&self, raw: &[u8]) -> Result<()> {
        self.send_raw(&hex::encode(raw))
    }

    fn release_payment(&self, raw: &[u8]) -> Result<()> {
        let tx = self.call("decoderawtransaction", json!([hex::encode(raw)]), false)?;
        self.unlock_inputs(&tx)
    }

    fn payment_status(&self, txid: &Hash32) -> Result<PaymentState> {
        let id = display_hex(txid);
        let t = match self.call("gettransaction", json!([id]), true) {
            Ok(t) => t,
            // -5: not the wallet's: never sent, or not yet seen.
            Err(e) if e.to_string().contains("-5") => return Ok(PaymentState::Pending),
            Err(e) => return Err(e),
        };
        let confirmations = t["confirmations"].as_i64().unwrap_or(0);
        if confirmations > 0 {
            let height = t["blockheight"]
                .as_u64()
                .ok_or_else(|| anyhow!("gettransaction {id}: no blockheight"))?;
            return Ok(PaymentState::Confirmed(height as u32));
        }
        Ok(if confirmations < 0 {
            PaymentState::Conflicted
        } else {
            PaymentState::Pending
        })
    }

    fn payment_fee(&self, raw: &[u8]) -> Result<Option<PaidFee>> {
        let Some(tx) = crate::chain::tx_of(raw) else {
            return Ok(None);
        };
        Ok(self.fees.lock().unwrap().get(&tx.txid).copied())
    }

    /// The same inputs, so that it conflicts with the transaction it replaces, and for a
    /// distribution the same payouts by address, with `fundrawtransaction` adding coins and
    /// change as the higher fee needs; for a merge, its one output, less the higher fee. A
    /// transaction with descendants in the mempool (a later payment spending its change) is
    /// not replaced, which would evict them: they are bumped instead, which pulls it along.
    fn bump_payment(&self, bump: &Bump<'_>) -> Result<(Hash32, Vec<u8>)> {
        if self.wallet.is_none() {
            bail!("no bitcoind wallet configured for distribution (bitcoind.wallet)");
        }
        let tx = self.call(
            "decoderawtransaction",
            json!([hex::encode(bump.raw)]),
            false,
        )?;
        let txid = tx["txid"].as_str().unwrap_or_default().to_string();
        if let Ok(entry) = self.call("getmempoolentry", json!([txid]), false) {
            if entry["descendantcount"].as_u64().unwrap_or(1) > 1 {
                bail!("{txid} has descendants in the mempool: they are bumped instead");
            }
        }
        // BIP-125's rules are reckoned from the fee it replaces: not known, no bump. (A merge's
        // fee comes from its one output: taking it as 0 would pay the new fee twice.)
        let prev_fee = bump
            .prev_fee_sats
            .ok_or_else(|| anyhow!("the fee of {txid} is not known: it is not bumped"))?;
        let mut rate = (bump.feerate_sat_vb * 1000.0).ceil() / 1000.0;
        if rate > bump.max_feerate_sat_vb as f64 {
            bail!(
                "a fee bump of {txid} at {rate} sat/vB is over wallet.max_feerate_sat_vb ({})",
                bump.max_feerate_sat_vb
            );
        }
        for _ in 0..3 {
            let (new_txid, raw) = self.bump_at(bump, &tx, rate, prev_fee)?;
            let fee = self.fees.lock().unwrap().get(&new_txid).copied();
            let Some(fee) = fee else {
                return Ok((new_txid, raw));
            };
            let vsize =
                (fee.fee_sats as f64 / fee.feerate_sat_vb.max(f64::MIN_POSITIVE)).round() as u64;
            if crate::chain::pays_for_replacement(prev_fee, fee.fee_sats, vsize) {
                return Ok((new_txid, raw));
            }
            // A smaller transaction than the one it replaces (no change, say): the rate that
            // pays the old fee and 1 sat/vB of its own size more.
            self.release_bump(&raw, bump.raw)?;
            rate = crate::chain::rule4_retry_rate(prev_fee, vsize, rate, bump.max_feerate_sat_vb)
                .ok_or_else(|| {
                anyhow!(
                    "a fee bump of {txid} that pays its old fee and 1 sat/vB of its own size \
                         more would be over wallet.max_feerate_sat_vb ({})",
                    bump.max_feerate_sat_vb
                )
            })?;
        }
        bail!("no fee bump of {txid} pays its old fee and 1 sat/vB of its own size more")
    }

    fn release_bump(&self, raw: &[u8], replaced: &[u8]) -> Result<()> {
        let tx = self.call("decoderawtransaction", json!([hex::encode(raw)]), false)?;
        let old = self.call(
            "decoderawtransaction",
            json!([hex::encode(replaced)]),
            false,
        )?;
        self.unlock_inputs_but(&tx, Some(&old))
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

    /// As the miner lab's Core 28.1 refused a distribution on 2026-11-07, and as earlier
    /// versions word it; not for want of funds.
    #[test]
    fn too_many_coins_is_told_from_too_little_money() {
        assert!(too_many_inputs(
            r#"walletcreatefundedpsbt: {"code":-4,"message":"The inputs size exceeds the maximum weight. Please try sending a smaller amount or manually consolidating your wallet's UTXOs"}"#
        ));
        assert!(too_many_inputs(
            r#"walletcreatefundedpsbt: {"code":-4,"message":"Transaction too large"}"#
        ));
        assert!(!too_many_inputs(
            r#"walletcreatefundedpsbt: {"code":-4,"message":"Insufficient funds"}"#
        ));
    }

    #[test]
    fn rpc_amounts_are_exact() {
        assert_eq!(rpc_sats(&json!(0.3)), Some(30_000_000));
        assert_eq!(rpc_sats(&json!(62051.12345678)), Some(6_205_112_345_678));
        assert_eq!(rpc_sats(&json!(-1.0)), None);
        assert_eq!(rpc_btc(30_000_000).to_string(), "0.3");
        assert_eq!(rpc_btc(6_205_112_345_678).to_string(), "62051.12345678");
    }
}
