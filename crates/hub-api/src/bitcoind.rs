//! Bitcoin Core / Knots JSON-RPC backend: `getblocktemplate`, `submitblock`, and
//! mode A distribution through a bitcoind wallet, signed (`createrawtransaction`,
//! `fundrawtransaction`, `signrawtransactionwithwallet`) for the hub to record before it is
//! sent (`sendrawtransaction`); for one that needs more of the wallet's coins than a
//! transaction can spend, the merges it waits for. With `[wallet] descriptor_file` the hub
//! pays through [`crate::wallet`] instead.

use crate::chain::{
    anchor_outputs, tx_inputs, AnchorSeen, AnchorSpend, Bump, ChainBackend, Consolidation,
    OutPoint, PaidFee, PaymentState, ScanAsk, Template, TooManyInputs, WalletBalances, WalletScan,
    WalletSpend, ANCHOR_SATS, CONSOLIDATION_MAX_INPUTS,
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
    /// The `Authorization` header.
    auth: Mutex<String>,
    /// Where `auth` was read from, if from a cookie: `bitcoind` writes a new one at each start.
    cookie: Option<String>,
    wallet: Option<String>,
    chain: String,
    fees: Mutex<HashMap<Hash32, PaidFee>>,
    /// The wallet's anchor script, once derived.
    anchor: Mutex<Option<Vec<u8>>>,
    /// The wallet is only looked at: nothing is asked of it that changes it.
    inspecting: bool,
}

/// `scantxoutset` reads every unspent output there is: minutes on mainnet.
const UTXO_SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1_800);

/// The most outpoints asked of `gettxspendingprevout` at once.
const PREVOUTS_PER_CALL: usize = 1_000;

impl BitcoindRpc {
    pub fn new(cfg: &crate::config::BitcoindCfg, chain: &str) -> Result<Self> {
        let auth = match (&cfg.rpc_cookie, &cfg.rpc_user, &cfg.rpc_password) {
            (Some(c), _, _) => cookie_auth(c)?,
            (None, Some(u), Some(p)) => basic_auth(&format!("{u}:{p}")),
            _ => bail!("set bitcoind.rpc_cookie or rpc_user + rpc_password"),
        };
        Ok(Self {
            url: cfg.rpc_url.trim_end_matches('/').to_string(),
            auth: Mutex::new(auth),
            cookie: cfg.rpc_cookie.clone(),
            wallet: cfg.wallet.clone(),
            chain: chain.to_string(),
            fees: Mutex::new(HashMap::new()),
            anchor: Mutex::new(None),
            inspecting: false,
        })
    }

    /// This client, for a dry run: it takes no address from the wallet, not even the anchor's.
    pub fn inspecting(self) -> Self {
        Self {
            inspecting: true,
            ..self
        }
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
        let funded = match self.call_amounts("fundrawtransaction", json!([unfunded, options]), true)
        {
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
        if script == self.anchor_address()?.0 {
            bail!("bitcoind's wallet gave the anchor address {address} as a change address");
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

    /// Where the anchor output `a` stands: in the UTXO set or the mempool, spent by
    /// `in_mempool` or by one of the wallet's `spends`, or neither.
    fn anchor_seen(
        &self,
        a: &OutPoint,
        in_mempool: Option<Hash32>,
        spends: &BTreeMap<Hash32, Option<u32>>,
    ) -> Result<AnchorSeen> {
        if let Some(by) = in_mempool {
            return Ok(AnchorSeen::SpentBy(by));
        }
        let out = self.call(
            "gettxout",
            json!([display_hex(&a.txid), a.vout, true]),
            false,
        )?;
        if !out.is_null() {
            return Ok(AnchorSeen::Unspent);
        }
        for txid in spends.keys() {
            let t = match self.call("gettransaction", json!([display_hex(txid)]), true) {
                Ok(t) => t,
                Err(e) if e.to_string().contains("-5") => continue,
                Err(e) => return Err(e),
            };
            let raw = hex::decode(t["hex"].as_str().unwrap_or("")).unwrap_or_default();
            if tx_inputs(&raw).is_some_and(|i| i.contains(a)) {
                return Ok(AnchorSeen::SpentBy(*txid));
            }
        }
        Ok(AnchorSeen::Missing)
    }

    /// The mempool's transactions spending any of `coins` (`{"txid", "vout"}`), with the coin.
    fn spending_of(&self, coins: &[Value]) -> Result<Vec<(OutPoint, Hash32)>> {
        let mut out = Vec::new();
        for some in coins.chunks(PREVOUTS_PER_CALL) {
            let r = self.call("gettxspendingprevout", json!([some]), false)?;
            for s in r
                .as_array()
                .ok_or_else(|| anyhow!("gettxspendingprevout: not a list"))?
            {
                let Some(by) = s["spendingtxid"].as_str() else {
                    continue;
                };
                let of = OutPoint {
                    txid: from_display_hex(s["txid"].as_str().unwrap_or(""))?,
                    vout: s["vout"].as_u64().unwrap_or(0) as u32,
                };
                out.push((of, from_display_hex(by)?));
            }
        }
        Ok(out)
    }

    /// The mempool's transactions spending any of `coins`, with the coin.
    pub fn spending(&self, coins: &[OutPoint]) -> Result<Vec<(OutPoint, Hash32)>> {
        let coins: Vec<Value> = coins
            .iter()
            .map(|c| json!({ "txid": display_hex(&c.txid), "vout": c.vout }))
            .collect();
        self.spending_of(&coins)
    }

    /// A transaction the wallet knows, or the node still finds, and its block's height.
    pub fn wallet_tx(&self, txid: &Hash32) -> Result<Option<(Vec<u8>, Option<u32>)>> {
        let id = display_hex(txid);
        let (raw, height) = match self.call("gettransaction", json!([id]), true) {
            Ok(t) => {
                let mined = t["confirmations"].as_i64().unwrap_or(0) > 0;
                let height = t["blockheight"].as_u64().filter(|_| mined);
                (t["hex"].as_str().map(str::to_string), height)
            }
            Err(e) if e.to_string().contains("-5") => {
                match self.call("getrawtransaction", json!([id, 0]), false) {
                    Ok(t) => (t.as_str().map(str::to_string), None),
                    Err(e) if e.to_string().contains("-5") => return Ok(None),
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        };
        let raw = raw.ok_or_else(|| anyhow!("{id}: no transaction"))?;
        Ok(Some((hex::decode(raw)?, height.map(|h| h as u32))))
    }

    /// Whether the wallet can spend an output paying `script`.
    pub fn script_is_mine(&self, script: &[u8]) -> Result<bool> {
        let Ok(address) = script_to_address(script, &self.chain) else {
            return Ok(false);
        };
        let info = self.call("getaddressinfo", json!([address]), true)?;
        Ok(info["ismine"].as_bool() == Some(true))
    }

    /// The transactions with an unspent output paying `script` (`scantxoutset`).
    pub fn paying_txids(&self, script: &[u8]) -> Result<Vec<Hash32>> {
        let found = self.call_for(
            "scantxoutset",
            json!(["start", [format!("raw({})", hex::encode(script))]]),
            false,
            Some(UTXO_SCAN_TIMEOUT),
            false,
        )?;
        found["unspents"]
            .as_array()
            .ok_or_else(|| anyhow!("scantxoutset: no unspents"))?
            .iter()
            .map(|u| Ok(from_display_hex(u["txid"].as_str().unwrap_or(""))?))
            .collect()
    }

    /// The wallet's anchor script and address: `Internal, 0` of its active P2WPKH descriptor
    /// (P2TR where it has none). An index the wallet has yet to give out is taken here, so
    /// that it is never a payment's change (a dry run leaves it).
    fn anchor_address(&self) -> Result<(Vec<u8>, String)> {
        if let Some(s) = self.anchor.lock().unwrap().clone() {
            let a = script_to_address(&s, &self.chain)?;
            return Ok((s, a));
        }
        let listed = self.call("listdescriptors", json!([false]), true)?;
        let internal: Vec<&Value> = listed["descriptors"]
            .as_array()
            .ok_or_else(|| anyhow!("listdescriptors: no descriptors"))?
            .iter()
            .filter(|d| {
                d["active"].as_bool() == Some(true) && d["internal"].as_bool() == Some(true)
            })
            .collect();
        let of = |kind: &str| {
            internal
                .iter()
                .find(|d| d["desc"].as_str().is_some_and(|s| s.starts_with(kind)))
        };
        let (d, change) = match (of("wpkh("), of("tr(")) {
            (Some(d), _) => (d, "bech32"),
            (None, Some(d)) => (d, "bech32m"),
            _ => bail!(
                "bitcoind's wallet has no active internal wpkh or tr descriptor to derive the \
                 payment anchor from"
            ),
        };
        let derived = self.call("deriveaddresses", json!([d["desc"], [0, 0]]), false)?;
        let address = derived[0]
            .as_str()
            .ok_or_else(|| anyhow!("deriveaddresses returned no address"))?
            .to_string();
        let script = hubledger::btc::address_to_script(&address, Some(&self.chain))
            .map_err(|e| anyhow!("deriveaddresses {address}: {e:?}"))?;
        if !self.inspecting && d["next_index"].as_u64().or(d["next"].as_u64()) == Some(0) {
            self.call("getrawchangeaddress", json!([change]), true)?;
        }
        *self.anchor.lock().unwrap() = Some(script.clone());
        Ok((script, address))
    }

    /// Lock every coin at the anchor's address, so that `fundrawtransaction` never picks one:
    /// a distribution names the one it spends itself. The wallet's locks are in its memory, so
    /// they are put back before each transaction it funds.
    fn lock_anchor_coins(&self) -> Result<()> {
        let (_, address) = self.anchor_address()?;
        let coins = self.coins_at(&address, 0)?;
        if !coins.is_empty() {
            self.call("lockunspent", json!([false, coins]), true)?;
        }
        Ok(())
    }

    /// What `getbalances` counts as trusted of the coins at the anchor's address: the wallet's, and
    /// no payment's to spend but the anchor's own. They are locked, which `listunspent` leaves
    /// out and `listaddressgroupings`, an address's part of the trusted balance, does not.
    fn anchor_sats(&self) -> Result<u64> {
        let (_, address) = self.anchor_address()?;
        let groups = self.call_amounts("listaddressgroupings", json!([]), true)?;
        groups
            .as_array()
            .ok_or_else(|| anyhow!("listaddressgroupings: not a list"))?
            .iter()
            .flat_map(|g| g.as_array().into_iter().flatten())
            .find(|a| a[0].as_str() == Some(&address))
            .map_or(Ok(0), |a| {
                rpc_sats(&a[1]).ok_or_else(|| anyhow!("listaddressgroupings: no amount"))
            })
    }

    /// The wallet's unlocked coins at `address`, `minconf` deep.
    fn coins_at(&self, address: &str, minconf: u32) -> Result<Vec<Value>> {
        let listed = self.call(
            "listunspent",
            json!([minconf, 9_999_999, [address], true]),
            true,
        )?;
        Ok(listed
            .as_array()
            .ok_or_else(|| anyhow!("listunspent: not a list"))?
            .iter()
            .map(|c| json!({ "txid": c["txid"], "vout": c["vout"] }))
            .collect())
    }

    /// Pay [`ANCHOR_SATS`] to the anchor at output 0 and `payouts` after it, spending
    /// `inputs` and what else it needs, its change last.
    fn fund_anchored(
        &self,
        inputs: Vec<Value>,
        payouts: &BTreeMap<String, u64>,
        avoid_script: &[u8],
        extra: Value,
        replaced: Option<&Value>,
    ) -> Result<(Hash32, Vec<u8>)> {
        self.lock_anchor_coins()?;
        let (anchor, address) = self.anchor_address()?;
        if payouts.contains_key(&address) {
            bail!("a payout to the wallet's own anchor address {address}");
        }
        let one = |a: &String, s: u64| {
            let mut o = serde_json::Map::new();
            o.insert(a.clone(), rpc_btc(s));
            Value::Object(o)
        };
        let mut outputs = vec![one(&address, ANCHOR_SATS)];
        outputs.extend(payouts.iter().map(|(a, s)| one(a, *s)));
        let mut options = json!({
            "add_inputs": true,
            "changePosition": outputs.len(),
            "lockUnspents": true,
            "replaceable": true,
        });
        for (k, v) in extra.as_object().into_iter().flatten() {
            options[k] = v.clone();
        }
        let n = outputs.len();
        let first = inputs.first().cloned();
        let (txid, raw) =
            self.fund_and_sign_keeping(json!(inputs), json!(outputs), options, replaced)?;
        // The anchor first, spent and made, and at most one output more than was asked for,
        // the change, to neither the anchor nor the payout script.
        let tx = crate::chain::tx_of(&raw).ok_or_else(|| anyhow!("signed bytes not a tx"))?;
        let spent = tx_inputs(&raw).unwrap_or_default();
        let spends_first = first.is_none_or(|f| {
            spent.first().is_some_and(|i| {
                f["txid"].as_str() == Some(&display_hex(&i.txid))
                    && f["vout"].as_u64() == Some(u64::from(i.vout))
            })
        });
        let good = anchor_outputs(&raw, &anchor) == [0]
            && tx.outputs.iter().filter(|o| o.script == anchor).count() == 1
            && tx.outputs.len() <= n + 1
            && tx.outputs.iter().skip(n).all(|o| o.script != avoid_script)
            && spends_first;
        if !good {
            let undone = self
                .call("decoderawtransaction", json!([hex::encode(&raw)]), false)
                .and_then(|t| self.unlock_inputs_but(&t, replaced));
            if let Err(e) = undone {
                tracing::warn!("unlocking the coins of a payment refused: {e:#}");
            }
            bail!("bitcoind's wallet signed a payment that does not keep the anchor");
        }
        Ok((txid, raw))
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
        if bump.anchor.is_some() {
            let kept = self.outputs_by_address(bump.payouts)?;
            // As below: coins it adds are confirmed ones.
            let (txid, raw) = self.fund_anchored(
                inputs,
                &kept,
                bump.avoid_script,
                json!({ "minconf": 1, "fee_rate": rate }),
                Some(tx),
            )?;
            let signed = crate::chain::tx_of(&raw)
                .map(|t| t.outputs)
                .unwrap_or_default();
            if !crate::chain::outputs_cover_distribution(&signed, bump.payouts)
                && !bump.payouts.is_empty()
            {
                if let Err(e) = self.release_bump(&raw, bump.raw) {
                    tracing::warn!("unlocking the coins of a fee bump refused: {e:#}");
                }
                bail!(
                    "bitcoind's wallet signed a fee bump that does not pay what the original paid"
                );
            }
            return Ok((txid, raw));
        }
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
        let signed =
            self.call_amounts("decoderawtransaction", json!([hex::encode(&raw)]), false)?;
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
        self.call_for(method, params, use_wallet, None, false)
    }

    /// [`Self::call`] for an answer with amounts in it: every number of its that is no integer is
    /// the string it was written as, for [`rpc_sats`].
    fn call_amounts(&self, method: &str, params: Value, use_wallet: bool) -> Result<Value> {
        self.call_for(method, params, use_wallet, None, true)
    }

    /// [`Self::call`], given `timeout` in all where one is named, its decimals kept as strings
    /// with `amounts`.
    fn call_for(
        &self,
        method: &str,
        params: Value,
        use_wallet: bool,
        timeout: Option<std::time::Duration>,
        amounts: bool,
    ) -> Result<Value> {
        let url = match (&self.wallet, use_wallet) {
            (Some(w), true) => format!("{}/wallet/{}", self.url, w),
            _ => self.url.clone(),
        };
        let body = json!({ "jsonrpc": "1.0", "id": "hb", "method": method, "params": params });
        // The process's agent gives up on a read after two minutes.
        let slow;
        let agent = match timeout {
            Some(t) => {
                slow = ureq::AgentBuilder::new()
                    .timeout_connect(crate::HTTP_CONNECT_TIMEOUT)
                    .timeout_read(t)
                    .build();
                &slow
            }
            None => crate::http(),
        };
        let ask = |auth: &str| {
            agent
                .post(&url)
                .set("Authorization", auth)
                .send_json(body.clone())
        };
        let auth = self.auth.lock().unwrap().clone();
        let mut resp = ask(&auth);
        // Refused with a cookie: the node restarted, and wrote another. A request refused did
        // nothing, so it is made once more, whatever it was.
        if let (Err(ureq::Error::Status(status @ (401 | 403), _)), Some(path)) =
            (&resp, &self.cookie)
        {
            let new = cookie_auth(path)
                .with_context(|| format!("{method}: refused with status {status}"))?;
            self.auth.lock().unwrap().clone_from(&new);
            resp = ask(&new);
        }
        let v: Value = match resp {
            Err(ureq::Error::Status(status @ (401 | 403), _)) => {
                bail!("{method}: bitcoind refused the hub's credentials (status {status})")
            }
            Ok(r) if amounts => {
                let mut text = String::new();
                r.into_reader().read_to_string(&mut text)?;
                serde_json::from_str(&quote_decimals(&text))?
            }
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

fn basic_auth(credentials: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(credentials)
    )
}

fn cookie_auth(path: &str) -> Result<String> {
    let cookie = std::fs::read_to_string(path).with_context(|| format!("reading cookie {path}"))?;
    Ok(basic_auth(cookie.trim()))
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

/// `text`, a JSON document, with every number that is no integer in quotes, as it was written:
/// `serde_json` would read it as a float.
fn quote_decimals(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len() + text.len() / 8);
    let (mut at, mut kept) = (0, 0);
    while at < b.len() {
        match b[at] {
            b'"' => {
                at += 1;
                while at < b.len() && b[at] != b'"' {
                    at += if b[at] == b'\\' { 2 } else { 1 };
                }
                at += 1;
            }
            b'-' | b'0'..=b'9' => {
                let from = at;
                while at < b.len()
                    && matches!(b[at], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                {
                    at += 1;
                }
                if b[from..at].iter().any(|c| matches!(c, b'.' | b'e' | b'E')) {
                    out.push_str(&text[kept..from]);
                    out.push('"');
                    out.push_str(&text[from..at]);
                    out.push('"');
                    kept = at;
                }
            }
            _ => at += 1,
        }
    }
    out.push_str(&text[kept..]);
    out
}

/// A decimal number of BTC, such as `0.00001000` or `1e-5`, in sats, by integers alone. `None`
/// for one below zero, finer than a satoshi, or no number.
fn btc_sats(s: &str) -> Option<u64> {
    let (mantissa, exp) = match s.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().ok()?),
        None => (s, 0),
    };
    let (whole, part) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{part}");
    if digits.is_empty() || digits.len() > 30 || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n: u128 = digits.parse().ok()?;
    if n == 0 {
        return Some(0);
    }
    let shift = exp
        .checked_add(8)?
        .checked_sub(i32::try_from(part.len()).ok()?)?;
    let by = 10u128.checked_pow(shift.unsigned_abs())?;
    let sats = if shift >= 0 {
        n.checked_mul(by)?
    } else {
        (n % by == 0).then_some(n / by)?
    };
    u64::try_from(sats).ok()
}

/// A JSON-RPC amount in BTC, in sats: an integer, or a decimal as [`BitcoindRpc::call_amounts`]
/// keeps it. A float is none.
fn rpc_sats(btc: &Value) -> Option<u64> {
    match btc {
        Value::String(s) => btc_sats(s),
        Value::Number(n) => n.as_u64()?.checked_mul(100_000_000),
        _ => None,
    }
}

/// A JSON-RPC amount in BTC, which Bitcoin Core takes as a string too, to the satoshi.
fn rpc_btc(sats: u64) -> Value {
    json!(format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000))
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
        self.lock_anchor_coins()?;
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

    fn anchor_script(&self) -> Result<Option<Vec<u8>>> {
        if self.wallet.is_none() {
            bail!("no bitcoind wallet configured for distribution (bitcoind.wallet)");
        }
        Ok(Some(self.anchor_address()?.0))
    }

    fn sign_anchored(
        &self,
        from_script: &[u8],
        outputs: &[TxOut],
        anchor: &AnchorSpend<'_>,
    ) -> Result<(Hash32, Vec<u8>)> {
        if self.anchor_address()?.0 != anchor.script {
            bail!("bitcoind's wallet is not the one whose anchor the hub holds");
        }
        let o = anchor.outpoint;
        let input = json!({ "txid": display_hex(&o.txid), "vout": o.vout });
        let payouts = self.outputs_by_address(outputs)?;
        self.fund_anchored(vec![input], &payouts, from_script, json!({}), None)
    }

    fn sign_anchor_init(
        &self,
        anchor_script: &[u8],
        avoid_script: &[u8],
    ) -> Result<(Hash32, Vec<u8>)> {
        let (script, address) = self.anchor_address()?;
        if script != anchor_script {
            bail!("bitcoind's wallet is not the one whose anchor the hub holds");
        }
        // Coins already there were locked by an earlier try; they are this one's to spend.
        let locked: Vec<Value> = self
            .call("listlockunspent", json!([]), true)?
            .as_array()
            .cloned()
            .unwrap_or_default();
        for l in &locked {
            let out = self.call("gettxout", json!([l["txid"], l["vout"], true]), false)?;
            if out["scriptPubKey"]["address"].as_str() == Some(&address) {
                self.call("lockunspent", json!([true, [l]]), true)?;
            }
        }
        let coins = self.coins_at(&address, 1)?;
        self.fund_anchored(coins, &BTreeMap::new(), avoid_script, json!({}), None)
    }

    /// The wallet's own record of its transactions (`listsinceblock`), which its chain scan and
    /// the mempool feed, with each unspent coin checked for a spender in the mempool
    /// (`gettxspendingprevout`) and the anchor looked up in the UTXO set.
    fn scan_wallet(&self, ask: &ScanAsk) -> Result<WalletScan> {
        let info = self.call("getblockchaininfo", json!([]), false)?;
        let (blocks, headers) = (
            info["blocks"].as_u64().unwrap_or(0),
            info["headers"].as_u64().unwrap_or(0),
        );
        if blocks < headers
            || (self.chain == "mainnet" && info["initialblockdownload"].as_bool() != Some(false))
        {
            bail!("bitcoind is still reading the chain ({blocks} of {headers} blocks)");
        }
        let wallet = self.call("getwalletinfo", json!([]), true)?;
        if wallet["scanning"].is_object() {
            bail!("bitcoind's wallet is still scanning the chain");
        }
        let tip = blocks as u32;
        let tip_hash = from_display_hex(info["bestblockhash"].as_str().unwrap_or(""))
            .context("getblockchaininfo: bestblockhash")?;
        let from = match ask.since {
            Some(h) => self
                .block_hash(h.min(tip))?
                .ok_or_else(|| anyhow!("no block at height {h}"))?,
            None => String::new(),
        };
        let (script, address) = self.anchor_address()?;
        if script != ask.anchor_script {
            bail!("bitcoind's wallet is not the one whose anchor the hub holds");
        }
        // include_watchonly, include_removed, include_change: a transfer to the wallet itself
        // is a spend too.
        let listed = self.call("listsinceblock", json!([from, 1, true, false, true]), true)?;
        let mut spends: BTreeMap<Hash32, Option<u32>> = BTreeMap::new();
        let mut touched: std::collections::BTreeSet<Hash32> = Default::default();
        for t in listed["transactions"]
            .as_array()
            .ok_or_else(|| anyhow!("listsinceblock: no transactions"))?
        {
            let txid = from_display_hex(t["txid"].as_str().unwrap_or(""))
                .context("listsinceblock: a txid")?;
            if t["address"].as_str() == Some(&address) {
                touched.insert(txid);
            }
            // One a block's transaction conflicts with spends nothing.
            let confirmations = t["confirmations"].as_i64().unwrap_or(0);
            if t["category"].as_str() == Some("send") && confirmations >= 0 {
                let height = t["blockheight"].as_u64().map(|h| h as u32);
                spends.insert(txid, height.filter(|_| confirmations > 0));
            }
        }
        let unspent = self.call("listunspent", json!([0, 9_999_999, [], true]), true)?;
        let mut coins: Vec<Value> = unspent
            .as_array()
            .into_iter()
            .flatten()
            .map(|c| json!({ "txid": c["txid"], "vout": c["vout"] }))
            .collect();
        if let Some(a) = ask.anchor {
            coins.push(json!({ "txid": display_hex(&a.txid), "vout": a.vout }));
        }
        let mut anchor_spender = None;
        for (of, by) in self.spending_of(&coins)? {
            spends.entry(by).or_insert(None);
            if Some(of) == ask.anchor {
                anchor_spender = Some(by);
            }
        }
        if ask.history {
            // What pays the script now, whatever the wallet's birthday made it miss: each
            // distribution leaves an anchor behind it, so the chain of them always ends in one.
            touched.extend(self.paying_txids(&script)?);
        }
        let anchor = match ask.anchor {
            None => None,
            Some(a) => Some(self.anchor_seen(&a, anchor_spender, &spends)?),
        };
        Ok(WalletScan {
            tip,
            tip_hash,
            spends: spends
                .into_iter()
                .map(|(txid, height)| WalletSpend { txid, height })
                .collect(),
            touched: touched.into_iter().collect(),
            anchor,
        })
    }

    fn wallet_balances(&self) -> Result<Option<WalletBalances>> {
        if self.wallet.is_none() {
            return Ok(None);
        }
        let b = self.call_amounts("getbalances", json!([]), true)?;
        let sats =
            |k: &str| rpc_sats(&b["mine"][k]).ok_or_else(|| anyhow!("getbalances: no mine.{k}"));
        let trusted = sats("trusted")?;
        Ok(Some(WalletBalances {
            total: trusted
                .saturating_add(sats("untrusted_pending")?)
                .saturating_add(sats("immature")?),
            spendable: trusted.saturating_sub(self.anchor_sats()?),
            coinbases_to: b["lastprocessedblock"]["height"]
                .as_u64()
                .and_then(|h| u32::try_from(h).ok())
                .map(|h| h.saturating_sub(100)),
        }))
    }

    /// From `listunspent`: confirmed, spendable and unlocked coins, immature coinbases left out.
    fn sign_consolidation(&self, sats: u64, avoid_script: &[u8]) -> Result<Vec<Consolidation>> {
        if self.wallet.is_none() {
            bail!("no bitcoind wallet configured for distribution (bitcoind.wallet)");
        }
        self.lock_anchor_coins()?;
        let anchor = self.anchor_address()?.1;
        let listed = self.call_amounts("listunspent", json!([1, 9_999_999, [], false]), true)?;
        let mut coins: Vec<(Value, u64)> = listed
            .as_array()
            .ok_or_else(|| anyhow!("listunspent: not a list"))?
            .iter()
            .filter(|c| c["spendable"].as_bool() == Some(true))
            .filter(|c| c["address"].as_str() != Some(&anchor))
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

    fn check_replacement(
        &self,
        txid: &Hash32,
        expected: &[TxOut],
    ) -> Result<crate::chain::ReplacementCheck> {
        use crate::chain::{outputs_cover_distribution, ReplacementCheck, PAYMENT_FINALITY};
        let id = display_hex(txid);
        let t = match self.call("gettransaction", json!([id]), true) {
            Ok(t) => t,
            Err(e) if e.to_string().contains("-5") => return Ok(ReplacementCheck::Pending),
            Err(e) => return Err(e),
        };
        let confirmations = t["confirmations"].as_i64().unwrap_or(0);
        if confirmations >= 0 {
            return Ok(ReplacementCheck::Pending);
        }
        // Check every wallet conflict first: if a confirmed replacement (e.g. an operator
        // `bumpfee`) paid every expected output, record it as the payment instead of re-crediting!
        // R2: Never return `NotPaid` unless `walletconflicts` is present AND every conflict was
        // read and parsed cleanly without paying `expected`. Any RPC error propagates as `Err`,
        // and any unreadable/malformed conflict keeps the distribution `Pending`.
        let Some(conflicts) = t["walletconflicts"].as_array() else {
            return Ok(ReplacementCheck::Pending);
        };
        // The anchor the recorded transaction spends, if it is one that does.
        let script = self.anchor_address()?.0;
        let anchor_in = t["hex"]
            .as_str()
            .and_then(|h| hex::decode(h).ok())
            .filter(|raw| !anchor_outputs(raw, &script).is_empty())
            .and_then(|raw| tx_inputs(&raw)?.first().copied());
        let mut unreadable = false;
        for cid_val in conflicts {
            let Some(cid) = cid_val.as_str() else {
                unreadable = true;
                continue;
            };
            let ct = self.call("gettransaction", json!([cid]), true)?;
            if ct["confirmations"].as_i64().unwrap_or(0) <= 0 {
                continue;
            }
            let Some(height) = ct["blockheight"].as_u64() else {
                unreadable = true;
                continue;
            };
            let Some(hex_s) = ct["hex"].as_str() else {
                unreadable = true;
                continue;
            };
            let Ok(raw) = hex::decode(hex_s) else {
                unreadable = true;
                continue;
            };
            let Some(parsed) = crate::chain::tx_of(&raw) else {
                unreadable = true;
                continue;
            };
            let spends_anchor =
                anchor_in.is_some_and(|a| tx_inputs(&raw).is_none_or(|inputs| inputs.contains(&a)));
            if spends_anchor || parsed.outputs.iter().any(|o| o.script == script) {
                return Ok(ReplacementCheck::Anchored {
                    txid: parsed.txid,
                    raw,
                    height: height as u32,
                });
            }
            if outputs_cover_distribution(&parsed.outputs, expected) {
                return Ok(ReplacementCheck::PaidByReplacement {
                    txid: parsed.txid,
                    raw,
                    height: height as u32,
                });
            }
        }
        if unreadable {
            return Ok(ReplacementCheck::Pending);
        }
        // Only declare NotPaid once every conflict was verified non-paying AND the conflict
        // is at least PAYMENT_FINALITY (6) blocks deep.
        let depth = (-confirmations) as u32;
        if depth < PAYMENT_FINALITY {
            Ok(ReplacementCheck::Pending)
        } else {
            Ok(ReplacementCheck::NotPaid)
        }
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
        let tx = self.call_amounts(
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
        self.lock_anchor_coins()?;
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
        for (text, sats) in [
            ("0.30000000", Some(30_000_000)),
            ("0.3", Some(30_000_000)),
            ("1e-08", Some(1)),
            ("1.5E+2", Some(15_000_000_000)),
            ("0E-8", Some(0)),
            // More digits than a float holds.
            ("90071992.54740993", Some(9_007_199_254_740_993)),
            ("20999999.97690001", Some(2_099_999_997_690_001)),
            // No amount of satoshis: refused, not rounded.
            ("0.000000015", None),
            ("-1.00000000", None),
            ("1e99", None),
            ("1e-400", None),
            ("", None),
            (".", None),
            ("1.2.3", None),
            ("NaN", None),
            ("184467440738.00000000", None),
        ] {
            assert_eq!(rpc_sats(&json!(text)), sats, "{text}");
        }
        assert_eq!(rpc_sats(&json!(2)), Some(200_000_000));
        assert_eq!(rpc_sats(&json!(0.3)), None, "a float is not read");
        for sats in [0, 1, 30_000_000, 6_205_112_345_678, 9_007_199_254_740_993] {
            assert_eq!(rpc_sats(&rpc_btc(sats)), Some(sats));
        }
        assert_eq!(rpc_btc(30_000_001), json!("0.30000001"));
        // What the answer says in strings, escapes and all, is left alone.
        let raw = r#"{"a":90071992.54740993,"b":[-1.5,2,1e-8],"c":"x \\\" 1.5 {","d":7}"#;
        let v: Value = serde_json::from_str(&quote_decimals(raw)).unwrap();
        assert_eq!(v["a"], "90071992.54740993");
        assert_eq!(v["b"], json!(["-1.5", 2, "1e-8"]));
        assert_eq!(v["c"], "x \\\" 1.5 {");
        assert_eq!(v["d"], 7);
    }

    /// R2: If `bitcoind` fails or returns unparseable data when looking up a transaction in
    /// `walletconflicts`, `BitcoindRpc::check_replacement` must NEVER return `Ok(NotPaid)`
    /// even when `-confirmations >= PAYMENT_FINALITY` (6).
    #[test]
    fn r2_check_replacement_fail_closed_on_rpc_error_or_unreadable_conflict() {
        use crate::chain::ReplacementCheck;
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        // Build a minimal valid legacy transaction paying 100_000 sats to `miner_script`.
        let miner_script = vec![
            0x00, 0x14, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        ];
        let mut paying_tx = Vec::new();
        paying_tx.extend_from_slice(&2u32.to_le_bytes()); // version
        paying_tx.push(1); // 1 input
        paying_tx.extend_from_slice(&[0xaa; 32]); // prevout txid
        paying_tx.extend_from_slice(&0u32.to_le_bytes()); // prevout vout
        paying_tx.push(0); // scriptSig len
        paying_tx.extend_from_slice(&0xffff_fffdu32.to_le_bytes()); // sequence
        paying_tx.push(1); // 1 output
        paying_tx.extend_from_slice(&100_000u64.to_le_bytes());
        paying_tx.push(miner_script.len() as u8);
        paying_tx.extend_from_slice(&miner_script);
        paying_tx.extend_from_slice(&0u32.to_le_bytes()); // locktime
        let paying_hex = hex::encode(&paying_tx);

        // Mode 0 = paying conflict, 1 = HTTP 503 on conflict lookup, 2 = malformed hex on conflict.
        let mode = Arc::new(AtomicUsize::new(0));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mode_srv = mode.clone();
        let paying_hex_srv = paying_hex.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut s = stream;
                let mut req_bytes = Vec::new();
                let mut buf = [0u8; 4096];
                let mut content_len: Option<usize> = None;
                let mut hdr_end: Option<usize> = None;
                loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req_bytes.extend_from_slice(&buf[..n]);
                    if hdr_end.is_none() {
                        if let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            hdr_end = Some(pos + 4);
                            let hdr = String::from_utf8_lossy(&req_bytes[..pos]);
                            for line in hdr.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().ok();
                                    }
                                }
                            }
                        }
                    }
                    if let (Some(he), Some(cl)) = (hdr_end, content_len) {
                        if req_bytes.len() >= he + cl {
                            break;
                        }
                    }
                }
                let req = String::from_utf8_lossy(&req_bytes);
                let orig_id = "11".repeat(32);
                let conf_id = "22".repeat(32);
                let m = mode_srv.load(Ordering::SeqCst);
                let wpkh = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202";
                let (status, body) = if req.contains("listdescriptors") {
                    let d = json!({ "desc": "wpkh(x)#y", "active": true, "internal": true,
                        "next_index": 1 });
                    let r = json!({ "result": { "descriptors": [d] }, "error": null, "id": 1 });
                    ("200 OK", r.to_string())
                } else if req.contains("deriveaddresses") {
                    let r = json!({ "result": [wpkh], "error": null, "id": 1 });
                    ("200 OK", r.to_string())
                } else if req.contains(&orig_id) {
                    (
                        "200 OK",
                        json!({
                            "result": {
                                "confirmations": -7,
                                "walletconflicts": [conf_id]
                            },
                            "error": null,
                            "id": 1
                        })
                        .to_string(),
                    )
                } else if m == 1 {
                    (
                        "503 Service Unavailable",
                        "work queue depth exceeded".into(),
                    )
                } else if m == 2 {
                    (
                        "200 OK",
                        json!({
                            "result": {
                                "confirmations": 7,
                                "blockheight": 100,
                                "hex": "not-valid-hex!!"
                            },
                            "error": null,
                            "id": 1
                        })
                        .to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        json!({
                            "result": {
                                "confirmations": 7,
                                "blockheight": 100,
                                "hex": paying_hex_srv
                            },
                            "error": null,
                            "id": 1
                        })
                        .to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let cfg = crate::config::BitcoindCfg {
            rpc_url: format!("http://{addr}"),
            rpc_user: Some("u".into()),
            rpc_password: Some("p".into()),
            wallet: Some("hub".into()),
            ..Default::default()
        };
        let rpc = BitcoindRpc::new(&cfg, "regtest").unwrap();
        let orig = [0x11; 32];
        let expected = vec![TxOut {
            value: 100_000,
            script: miner_script,
        }];

        // Mode 0: valid paying replacement -> PaidByReplacement.
        mode.store(0, Ordering::SeqCst);
        let r0 = rpc.check_replacement(&orig, &expected).unwrap();
        assert!(
            matches!(r0, ReplacementCheck::PaidByReplacement { height: 100, .. }),
            "expected PaidByReplacement, got {r0:?}"
        );

        // Mode 1: HTTP 503 on conflict lookup -> MUST NOT return Ok(NotPaid)!
        mode.store(1, Ordering::SeqCst);
        let r1 = rpc.check_replacement(&orig, &expected);
        assert!(
            !matches!(r1, Ok(ReplacementCheck::NotPaid)),
            "HTTP 503 on conflict lookup must never return NotPaid, got {r1:?}"
        );
        assert!(r1.is_err(), "expected Err on HTTP 503, got {r1:?}");

        // Mode 2: malformed conflict hex -> MUST return Pending (never NotPaid)!
        mode.store(2, Ordering::SeqCst);
        let r2 = rpc.check_replacement(&orig, &expected).unwrap();
        assert_eq!(
            r2,
            ReplacementCheck::Pending,
            "unreadable conflict hex must return Pending"
        );
    }

    /// A node answering each request with `answer`'s result, as JSON, for its method and params.
    fn node(answer: impl Fn(&str, &Value) -> String + Send + 'static) -> BitcoindRpc {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let mut r = BufReader::new(s);
                let mut len = 0;
                loop {
                    let mut line = String::new();
                    r.read_line(&mut line).unwrap();
                    let l = line.trim().to_ascii_lowercase();
                    if let Some(n) = l.strip_prefix("content-length:") {
                        len = n.trim().parse().unwrap();
                    }
                    if l.is_empty() {
                        break;
                    }
                }
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap();
                let q: Value = serde_json::from_slice(&body).unwrap();
                let result = answer(q["method"].as_str().unwrap(), &q["params"]);
                let body = format!(r#"{{"result":{result},"error":null,"id":"hb"}}"#);
                let _ = write!(
                    r.get_mut(),
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let cfg = crate::config::BitcoindCfg {
            rpc_url: format!("http://{addr}"),
            rpc_user: Some("u".into()),
            rpc_password: Some("p".into()),
            wallet: Some("hub".into()),
            ..Default::default()
        };
        BitcoindRpc::new(&cfg, "regtest").unwrap()
    }

    /// A wallet of more coins than fit in twenty calls: every one is asked about, and the spend
    /// of the last is found. A dry run takes no address from the wallet to read it.
    #[test]
    fn a_wallet_of_many_coins_is_scanned_whole() {
        use std::sync::{Arc, Mutex};
        const COINS: usize = 20_501;
        let asked: Arc<Mutex<Vec<String>>> = Default::default();
        let log = asked.clone();
        let rpc = node(move |method, params| {
            log.lock().unwrap().push(method.to_string());
            let result: Value = match method {
                "getblockchaininfo" => {
                    json!({ "blocks": 9, "headers": 9, "bestblockhash": "0b".repeat(32) })
                }
                "getwalletinfo" => json!({ "scanning": false }),
                "listdescriptors" => json!({ "descriptors": [{ "desc": "wpkh(x)#y",
                    "active": true, "internal": true, "next_index": 0 }] }),
                "deriveaddresses" => json!(["bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"]),
                "listsinceblock" => json!({ "transactions": [] }),
                "listunspent" => (0..COINS)
                    .map(|n| json!({ "txid": "0c".repeat(32), "vout": n }))
                    .collect(),
                "gettxspendingprevout" => params[0]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| {
                        let mut c = c.clone();
                        if c["vout"].as_u64() == Some(COINS as u64 - 1) {
                            c["spendingtxid"] = json!("0d".repeat(32));
                        }
                        c
                    })
                    .collect(),
                other => panic!("{other}"),
            };
            result.to_string()
        })
        .inspecting();
        let (script, _) = rpc.anchor_address().unwrap();
        let scan = rpc
            .scan_wallet(&ScanAsk {
                anchor_script: script,
                since: None,
                anchor: None,
                history: false,
            })
            .unwrap();
        assert_eq!((scan.tip, scan.tip_hash), (9, [0x0b; 32]));
        assert_eq!(scan.spends.len(), 1);
        assert_eq!(scan.spends[0].txid, [0x0d; 32]);
        let asked = asked.lock().unwrap();
        let calls = asked.iter().filter(|m| *m == "gettxspendingprevout");
        assert_eq!(calls.count(), 21);
        assert!(!asked.iter().any(|m| m == "getrawchangeaddress"));
    }

    /// Bitcoin Core writes another cookie each time it starts: a hub that outlives one reads the
    /// new one when the old is refused. A user's password is not read again, and a cookie still
    /// refused after that is an error.
    #[test]
    fn a_new_cookie_is_read_when_the_old_is_refused() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::sync::{Arc, Mutex};
        let b64 = |s: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(s)
            )
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        // What the node takes, the status it refuses others with, and what it was asked with.
        let takes = Arc::new(Mutex::new((b64("__cookie__:one"), 401)));
        let asked: Arc<Mutex<Vec<String>>> = Default::default();
        let (t, a) = (takes.clone(), asked.clone());
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let mut r = BufReader::new(s);
                let (mut len, mut auth) = (0, String::new());
                loop {
                    let mut line = String::new();
                    r.read_line(&mut line).unwrap();
                    let line = line.trim();
                    let Some((name, value)) = line.split_once(": ") else {
                        if line.is_empty() {
                            break;
                        }
                        continue;
                    };
                    match name.to_ascii_lowercase().as_str() {
                        "content-length" => len = value.parse().unwrap(),
                        "authorization" => auth = value.to_string(),
                        _ => {}
                    }
                }
                r.read_exact(&mut vec![0; len]).unwrap();
                a.lock().unwrap().push(auth.clone());
                let (takes, refusal) = t.lock().unwrap().clone();
                // Bitcoin Core refuses with no body.
                let (status, body) = if auth == takes {
                    (200, r#"{"result":7,"error":null,"id":"hb"}"#)
                } else {
                    (refusal, "")
                };
                let _ = write!(
                    r.get_mut(),
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let path = std::env::temp_dir().join(format!("hb-cookie-{}", std::process::id()));
        std::fs::write(&path, "__cookie__:one\n").unwrap();
        let cfg = crate::config::BitcoindCfg {
            rpc_url: url.clone(),
            rpc_cookie: Some(path.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let rpc = BitcoindRpc::new(&cfg, "regtest").unwrap();
        let ask = || rpc.query("getblockcount", json!([]));
        assert_eq!(ask().unwrap(), json!(7));
        for (n, refusal) in [("two", 401), ("three", 403)] {
            let cookie = format!("__cookie__:{n}");
            *takes.lock().unwrap() = (b64(&cookie), refusal);
            std::fs::write(&path, &cookie).unwrap();
            asked.lock().unwrap().clear();
            assert_eq!(ask().unwrap(), json!(7), "{refusal}");
            assert_eq!(asked.lock().unwrap().len(), 2);
            // And kept.
            assert_eq!(ask().unwrap(), json!(7));
            assert_eq!(asked.lock().unwrap().len(), 3);
        }
        // The file is not the node's: asked twice, no more.
        *takes.lock().unwrap() = (b64("__cookie__:four"), 401);
        asked.lock().unwrap().clear();
        assert!(ask().is_err());
        assert_eq!(asked.lock().unwrap().len(), 2);
        // Nor there, as while the node starts: tried again at the next call.
        std::fs::remove_file(&path).unwrap();
        assert!(ask().is_err());
        std::fs::write(&path, "__cookie__:four").unwrap();
        assert_eq!(ask().unwrap(), json!(7));
        std::fs::remove_file(&path).unwrap();

        let cfg = crate::config::BitcoindCfg {
            rpc_url: url,
            rpc_user: Some("u".into()),
            rpc_password: Some("p".into()),
            ..Default::default()
        };
        asked.lock().unwrap().clear();
        let rpc = BitcoindRpc::new(&cfg, "regtest").unwrap();
        assert!(rpc.query("getblockcount", json!([])).is_err());
        assert_eq!(*asked.lock().unwrap(), vec![b64("u:p")]);
    }

    /// The balances as the node wrote them, to the satoshi, past what a float holds.
    #[test]
    fn balances_are_read_to_the_satoshi() {
        let script = [&[0x00, 0x14][..], &[7; 20]].concat();
        let answers = std::sync::Arc::new(std::sync::Mutex::new("[]".to_string()));
        let groups = answers.clone();
        let rpc = node(move |method, _| match method {
            "getbalances" => r#"{ "mine": { "trusted": 90071992.54740993,
                "untrusted_pending": 1e-8, "immature": 6.25000000 },
                "lastprocessedblock": { "height": 200 } }"#
                .to_string(),
            "listaddressgroupings" => groups.lock().unwrap().clone(),
            m => panic!("{m}"),
        });
        *rpc.anchor.lock().unwrap() = Some(script.clone());
        let b = rpc.wallet_balances().unwrap().unwrap();
        assert_eq!(b.coinbases_to, Some(100));
        assert_eq!(b.spendable, 9_007_199_254_740_993);
        assert_eq!(b.total - b.spendable, 625_000_001);
        // The anchor, and what others sent to its address, are no payment's to spend.
        let anchor = script_to_address(&script, &rpc.chain).unwrap();
        *answers.lock().unwrap() =
            format!(r#"[[["other", 5.00000000, ""]], [["a", 1.0], ["{anchor}", 0.00001546]]]"#);
        let b = rpc.wallet_balances().unwrap().unwrap();
        assert_eq!(b.spendable, 9_007_199_254_740_993 - 1_546);
        assert_eq!(b.total - b.spendable, 625_000_001 + 1_546);
    }
}
