//! The hub's wallet with `[wallet] descriptor_file` (phase plan 1.7): BDK on a descriptor
//! of its own, so that the hub's funds are not in `bitcoind`'s wallet and its hot key is a
//! mounted secret. Without that key `bitcoind`'s wallet signs ([`crate::bitcoind`]).
//!
//! It reads blocks from the node itself, one at a time, rather than through
//! `bdk_bitcoind_rpc`: the hub already has an RPC client, and a test can then drive it
//! with blocks it builds.
//!
//! A payment is recorded before it leaves ([`cycle`]): signed, written to the hub's
//! database with the ledger entries that pay it, then applied to the wallet, then
//! broadcast. A crash anywhere after that write leaves a transaction the next start
//! broadcasts again, and never a second one for the same balances.

use crate::chain::CONSOLIDATION_MAX_INPUTS;
use crate::config::WalletCfg;
use crate::engine::{DistributionPlan, Engine};
use anyhow::{anyhow, bail, Context, Result};
use bdk_wallet::bitcoin::bip32::Xpriv;
use bdk_wallet::bitcoin::consensus::encode::{deserialize, serialize};
use bdk_wallet::bitcoin::constants::COINBASE_MATURITY;
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::{
    Amount, Block, BlockHash, FeeRate, Network, OutPoint, Psbt, ScriptBuf, Transaction, Txid,
};
use bdk_wallet::chain::{BlockId, ChainPosition};
use bdk_wallet::coin_selection::{
    CoinSelectionAlgorithm, LargestFirstCoinSelection, OldestFirstCoinSelection,
};
use bdk_wallet::file_store::Store as FileStore;
use bdk_wallet::miniscript::descriptor::{Descriptor, KeyMapWrapper};
use bdk_wallet::{ChangeSet, KeychainKind, PersistedWallet, SignOptions, TxOrdering, Wallet};
use hubledger::btc::TxOut;
use serde_json::json;
use std::sync::{Arc, Mutex};

const STATE_MAGIC: &[u8] = b"hashbridge-wallet-1";

/// How far along the external keychain the upstream pool's payout address is looked for.
const UPSTREAM_ADDRESS_LOOKUP: u32 = 1_000;

/// A coinbase this many blocks past maturity is left out of a sweep. The ledger credits it
/// at maturity, a little later on a federated block, and until then what is owed from it
/// looks like money nobody is owed.
const SWEEP_AFTER_MATURITY: u32 = 144;

/// Bitcoin Core relays nothing heavier, and a wallet of small coinbases can reach it.
const MAX_STANDARD_TX_WEIGHT: u64 = 400_000;

/// What the wallet needs from a node.
pub trait WalletNode: Send + Sync {
    fn tip(&self) -> Result<u32>;
    /// Whether the node is still catching up with the chain.
    fn syncing(&self) -> Result<bool>;
    fn block_hash(&self, height: u32) -> Result<BlockHash>;
    fn block(&self, hash: &BlockHash) -> Result<Block>;
    /// sat/vB for confirmation within `target_blocks`, if the node has an estimate.
    fn fee_rate(&self, target_blocks: u32) -> Result<Option<f64>>;
    fn broadcast(&self, tx: &Transaction) -> Result<()>;
    /// The lowest height whose block the node still holds, if it prunes.
    fn prune_height(&self) -> Result<Option<u32>> {
        Ok(None)
    }
}

/// The wallet has blocks still to read that the node has pruned. It cannot skip them, or it
/// would miss its own transactions.
#[derive(Debug)]
pub struct PrunedBehind {
    pub height: u32,
    pub pruned_to: u32,
}

impl std::fmt::Display for PrunedBehind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the wallet has not read block {} and the node has pruned blocks below {}: \
             the wallet cannot pay until a node that holds them serves it (a larger prune \
             target, or a node synced again)",
            self.height, self.pruned_to
        )
    }
}

impl std::error::Error for PrunedBehind {}

impl WalletNode for crate::bitcoind::BitcoindRpc {
    fn tip(&self) -> Result<u32> {
        let t = self.query("getblockcount", json!([]))?;
        t.as_u64()
            .map(|h| h as u32)
            .context("getblockcount: not a number")
    }

    fn syncing(&self) -> Result<bool> {
        let v = self.query("getblockchaininfo", json!([]))?;
        Ok(v["initialblockdownload"].as_bool().unwrap_or(true))
    }

    fn block_hash(&self, height: u32) -> Result<BlockHash> {
        let hash = crate::bitcoind::BitcoindRpc::block_hash(self, height)?
            .with_context(|| format!("no block at height {height}"))?;
        hash.parse().context("getblockhash: not a block hash")
    }

    fn block(&self, hash: &BlockHash) -> Result<Block> {
        let raw = self.query("getblock", json!([hash.to_string(), 0]))?;
        let raw = hex::decode(raw.as_str().context("getblock: not a string")?)?;
        deserialize(&raw).context("getblock: not a block")
    }

    fn fee_rate(&self, target_blocks: u32) -> Result<Option<f64>> {
        let v = self.query("estimatesmartfee", json!([target_blocks]))?;
        // BTC per kvB. A node with too little to go on answers without it.
        Ok(v["feerate"].as_f64().map(|btc_kvb| btc_kvb * 100_000.0))
    }

    fn broadcast(&self, tx: &Transaction) -> Result<()> {
        self.send_raw(&hex::encode(serialize(tx)))
    }

    fn prune_height(&self) -> Result<Option<u32>> {
        crate::chain::ChainBackend::prune_height(self)
    }
}

fn network_of(chain: &str) -> Result<Network> {
    Ok(match chain {
        "mainnet" => Network::Bitcoin,
        "testnet4" => Network::Testnet4,
        "signet" => Network::Signet,
        "regtest" => Network::Regtest,
        other => bail!("no wallet network for chain {other}"),
    })
}

/// A new key's two descriptors, as `descriptor_file` holds them: BIP-84, external then change.
pub fn new_descriptors(chain: &str) -> Result<(String, String)> {
    let network = network_of(chain)?;
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let key = Xpriv::new_master(network, &seed).map_err(|e| anyhow!("{e}"))?;
    let coin = if network == Network::Bitcoin { 0 } else { 1 };
    Ok((
        format!("wpkh({key}/84'/{coin}'/0'/0/*)"),
        format!("wpkh({key}/84'/{coin}'/0'/1/*)"),
    ))
}

/// The address a descriptor pays first, which is the hub's `payout_address`.
pub fn first_address(external: &str, change: &str, chain: &str) -> Result<String> {
    let wallet = Wallet::create(external.to_string(), change.to_string())
        .network(network_of(chain)?)
        .create_wallet_no_persist()
        .map_err(|e| anyhow!("{e}"))?;
    Ok(wallet
        .peek_address(KeychainKind::External, 0)
        .address
        .to_string())
}

/// `descriptor_file`: the external descriptor, then the change one, on lines of their own.
fn read_descriptors(file: &str) -> Result<(String, String)> {
    let text = std::fs::read_to_string(file).with_context(|| format!("reading {file}"))?;
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    match (lines.next(), lines.next(), lines.next()) {
        (Some(external), Some(change), None) => Ok((external.to_string(), change.to_string())),
        _ => bail!("{file}: two descriptors, external then change, one per line"),
    }
}

/// What to sweep to cold storage: all that is not owed and not kept for fees, or nothing
/// if that is under the minimum.
pub fn sweep_amount(spendable: u64, owed: u64, keep: u64, min: u64) -> Option<u64> {
    let excess = spendable.checked_sub(owed)?.checked_sub(keep)?;
    (excess > 0 && excess >= min).then_some(excess)
}

/// A transaction no node would relay.
#[derive(Debug)]
struct TooHeavy(usize);

impl std::fmt::Display for TooHeavy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "it needs {} inputs, too heavy to relay", self.0)
    }
}

impl std::error::Error for TooHeavy {}

pub struct HubWallet {
    wallet: PersistedWallet<FileStore<ChangeSet>>,
    db: FileStore<ChangeSet>,
    /// The hot key, from the descriptors.
    keys: KeyMapWrapper,
    node: Arc<dyn WalletNode>,
    cfg: WalletCfg,
    cold_script: Option<ScriptBuf>,
    /// Whether [`cycle`] has run since this wallet was opened.
    cycled: bool,
    /// The node's tip when what the hub recorded was last sent again while the wallet
    /// could not read the chain.
    resent_at: Option<u32>,
}

impl HubWallet {
    /// Open the wallet, or create it. `payout_script` is what the hub's coinbases pay, which
    /// must be this descriptor's first address, or the wallet would not see the hub's money.
    pub fn open(
        cfg: &WalletCfg,
        chain: &str,
        payout_script: &[u8],
        upstream_script: Option<&[u8]>,
        node: Arc<dyn WalletNode>,
    ) -> Result<Self> {
        let descriptor_file = cfg
            .descriptor_file
            .as_deref()
            .context("wallet.descriptor_file is not set")?;
        let state_file = cfg
            .state_file
            .as_deref()
            .context("wallet.state_file is not set")?;
        let (external, change) = read_descriptors(descriptor_file)?;
        let network = network_of(chain)?;
        let genesis = node.block_hash(0)?;
        let (mut db, _) = FileStore::<ChangeSet>::load_or_create(STATE_MAGIC, state_file)
            .map_err(|e| anyhow!("{state_file}: {e}"))?;
        let loaded = Wallet::load()
            .descriptor(KeychainKind::External, Some(external.clone()))
            .descriptor(KeychainKind::Internal, Some(change.clone()))
            .check_network(network)
            .check_genesis_hash(genesis)
            .load_wallet(&mut db)
            .map_err(|e| anyhow!("{state_file}: not this descriptor's wallet: {e}"))?;
        let mut wallet = match loaded {
            Some(wallet) => wallet,
            None => Wallet::create(external.clone(), change.clone())
                .network(network)
                .genesis_hash(genesis)
                .create_wallet(&mut db)
                .map_err(|e| anyhow!("creating {state_file}: {e}"))?,
        };
        let keys = {
            let secp = wallet.secp_ctx();
            let (_, mut keys) = Descriptor::parse_descriptor(secp, &external)
                .map_err(|e| anyhow!("{descriptor_file}: {e}"))?;
            let (_, change_keys) = Descriptor::parse_descriptor(secp, &change)
                .map_err(|e| anyhow!("{descriptor_file}: {e}"))?;
            keys.extend(change_keys);
            KeyMapWrapper::from(keys)
        };
        let first = wallet.peek_address(KeychainKind::External, 0);
        if first.script_pubkey().as_bytes() != payout_script {
            bail!(
                "{descriptor_file}: its first address is {}, which is not identity.payout_address",
                first.address
            );
        }
        let _ = wallet.reveal_addresses_to(KeychainKind::External, 0);
        if let Some(script) = upstream_script {
            let index = (0..UPSTREAM_ADDRESS_LOOKUP).find(|i| {
                wallet
                    .peek_address(KeychainKind::External, *i)
                    .script_pubkey()
                    .as_bytes()
                    == script
            });
            match index {
                Some(i) => {
                    let _ = wallet.reveal_addresses_to(KeychainKind::External, i);
                }
                None => tracing::warn!(
                    "upstream.payout_address is not in this wallet: what the pool pays will \
                     not fund distributions"
                ),
            }
        }
        wallet.persist(&mut db).map_err(|e| anyhow!("{e}"))?;
        let cold_script = cfg
            .cold_sweep_address
            .as_deref()
            .map(|a| hubledger::btc::address_to_script(a, Some(chain)))
            .transpose()
            .map_err(|e| anyhow!("wallet.cold_sweep_address: {e:?}"))?
            .map(ScriptBuf::from_bytes);
        Ok(Self {
            wallet,
            db,
            keys,
            node,
            cfg: cfg.clone(),
            cold_script,
            cycled: false,
            resent_at: None,
        })
    }

    fn persist(&mut self) -> Result<()> {
        self.wallet
            .persist(&mut self.db)
            .map_err(|e| anyhow!("wallet state: {e}"))?;
        Ok(())
    }

    /// Read the blocks since the wallet last looked, from where it and the node agree.
    /// How many there were.
    pub fn sync(&mut self) -> Result<u32> {
        let tip = self.node.tip()?;
        let mut agreed = self.wallet.latest_checkpoint();
        while agreed.height() > 0
            && self.node.block_hash(agreed.height()).ok() != Some(agreed.hash())
        {
            agreed = agreed.prev().context("the wallet has no checkpoint at 0")?;
        }
        let mut connected_to = agreed.block_id();
        let next = connected_to.height + 1;
        let start = match self.cfg.birth_height {
            Some(birth) => next.max(birth),
            None if next > 1 => next,
            // A new wallet holds nothing yet, and the hub mines nothing while the node syncs.
            None if self.node.syncing()? => return Ok(0),
            None => tip,
        };
        let mut read = 0;
        for height in start..=tip {
            let hash = self.node.block_hash(height)?;
            let block = match self.node.block(&hash) {
                Ok(b) => b,
                Err(e) => {
                    if let Ok(Some(pruned_to)) = self.node.prune_height() {
                        if height < pruned_to {
                            return Err(PrunedBehind { height, pruned_to }.into());
                        }
                    }
                    return Err(e);
                }
            };
            read += 1;
            self.wallet
                .apply_block_connected_to(&block, height, connected_to)
                .map_err(|e| anyhow!("block {height}: {e}"))?;
            connected_to = BlockId { height, hash };
            if height % 500 == 0 {
                self.persist()?;
            }
        }
        self.persist()?;
        Ok(read)
    }

    /// Confirmed and our own change: what a transaction can spend now. Coinbases count
    /// only once mature.
    pub fn spendable(&self) -> u64 {
        self.wallet.balance().trusted_spendable().to_sat()
    }

    /// Everything the wallet tracks, immature and unconfirmed included.
    pub fn total(&self) -> u64 {
        self.wallet.balance().total().to_sat()
    }

    fn fee_rate(&self) -> Result<FeeRate> {
        let rate = self
            .node
            .fee_rate(self.cfg.fee_target_blocks)
            .unwrap_or_else(|e| {
                tracing::warn!("fee estimate: {e:#}");
                None
            })
            .unwrap_or(self.cfg.fallback_fee_sat_vb);
        if rate > self.cfg.max_fee_sat_vb {
            bail!(
                "the fee estimate is {rate} sat/vB, over wallet.max_fee_sat_vb ({})",
                self.cfg.max_fee_sat_vb
            );
        }
        // sat/kwu; never below the relay minimum of 1 sat/vB.
        let sat_kwu = (rate.max(1.0) * 250.0).ceil() as u64;
        Ok(FeeRate::from_sat_per_kwu(sat_kwu))
    }

    /// A signed transaction paying exactly `outputs`, in order, with the change last and
    /// the fee from what is left. Nothing happens to the wallet's view until
    /// [`Self::sent`]: dropped here, the coins stay free.
    pub fn build(&mut self, outputs: &[TxOut]) -> Result<Transaction> {
        // Its default looks for an exact match among the coins, which is slow over thousands
        // of coinbases and never changes what is paid. Oldest first also spends them down.
        self.build_with(outputs, OldestFirstCoinSelection)
    }

    /// A distribution of `outputs`, as [`Self::build`] makes it; if its oldest coins are too
    /// many for one transaction, from its largest. If those are too, [`TooHeavy`]: its coins
    /// are merged first ([`Self::build_consolidations`]).
    fn build_distribution(&mut self, outputs: &[TxOut]) -> Result<Transaction> {
        match self.build(outputs) {
            Err(e) if e.is::<TooHeavy>() => self.build_with(outputs, LargestFirstCoinSelection),
            built => built,
        }
    }

    fn build_with<Cs: CoinSelectionAlgorithm>(
        &mut self,
        outputs: &[TxOut],
        coin_selection: Cs,
    ) -> Result<Transaction> {
        let rate = self.fee_rate()?;
        let mut builder = self.wallet.build_tx().coin_selection(coin_selection);
        builder.ordering(TxOrdering::Untouched).fee_rate(rate);
        for o in outputs {
            builder.add_recipient(
                ScriptBuf::from_bytes(o.script.clone()),
                Amount::from_sat(o.value),
            );
        }
        let psbt = builder.finish().map_err(|e| anyhow!("{e}"))?;
        self.sign(psbt)
    }

    /// For a distribution of `sats` whose coins one transaction cannot spend: the wallet's
    /// largest confirmed coins until they cover it, merged at most [`CONSOLIDATION_MAX_INPUTS`]
    /// to a transaction, each paying all it spends, less its fee, to a new change address.
    /// Each with how many coins it merges. None when merging would not help: the coins it
    /// needs fit in one transaction already. Like [`Self::build`], nothing happens to the
    /// wallet's view until [`Self::sent`].
    fn build_consolidations(&mut self, sats: u64) -> Result<Vec<(Transaction, usize)>> {
        let rate = self.fee_rate()?;
        let tip = self.wallet.latest_checkpoint().height();
        // A coin chosen by hand is spent even if immature: the builder does not check.
        let mut coins: Vec<(OutPoint, u64)> = self
            .wallet
            .list_unspent()
            .filter(|utxo| match utxo.chain_position {
                ChainPosition::Confirmed { anchor, .. } => {
                    let coinbase = self
                        .wallet
                        .get_tx(utxo.outpoint.txid)
                        .is_some_and(|t| t.tx_node.tx.is_coinbase());
                    !coinbase || tip.saturating_sub(anchor.block_id.height) + 1 >= COINBASE_MATURITY
                }
                ChainPosition::Unconfirmed { .. } => false,
            })
            .map(|utxo| (utxo.outpoint, utxo.txout.value.to_sat()))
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
        let mut merges = Vec::new();
        for batch in coins[..needed].chunks(CONSOLIDATION_MAX_INPUTS) {
            if batch.len() < 2 {
                continue;
            }
            // The change keychain: never the payout address, where the hub would read a
            // payment that is no coinbase as one from the upstream pool.
            let to = self
                .wallet
                .reveal_next_address(KeychainKind::Internal)
                .script_pubkey();
            let outpoints: Vec<OutPoint> = batch.iter().map(|(o, _)| *o).collect();
            let mut builder = self.wallet.build_tx();
            builder
                .add_utxos(&outpoints)
                .map_err(|e| anyhow!("{e}"))?
                .manually_selected_only()
                .drain_to(to)
                .fee_rate(rate);
            let psbt = builder.finish().map_err(|e| anyhow!("{e}"))?;
            merges.push((self.sign(psbt)?, batch.len()));
        }
        Ok(merges)
    }

    /// Signed with the hot key and finalized: refused if no node would relay it.
    fn sign(&mut self, mut psbt: Psbt) -> Result<Transaction> {
        psbt.sign(&self.keys, self.wallet.secp_ctx())
            .map_err(|(_, errors)| anyhow!("signing: {errors:?}"))?;
        let finalized = self
            .wallet
            .finalize_psbt(&mut psbt, SignOptions::default())
            .map_err(|e| anyhow!("finalizing: {e}"))?;
        if !finalized {
            bail!("not fully signed: is the private key in wallet.descriptor_file?");
        }
        let tx = psbt.extract_tx().map_err(|e| anyhow!("{e}"))?;
        if tx.weight().to_wu() > MAX_STANDARD_TX_WEIGHT {
            return Err(TooHeavy(tx.input.len()).into());
        }
        Ok(tx)
    }

    /// `tx` is on its way: the wallet must not spend its inputs again.
    pub fn sent(&mut self, tx: &Transaction) -> Result<()> {
        let now = hubledger::util::now_ms() / 1000;
        self.wallet.apply_unconfirmed_txs([(tx.clone(), now)]);
        self.persist()
    }

    fn broadcast(&self, tx: &Transaction) -> Result<()> {
        self.node.broadcast(tx)
    }

    fn is_confirmed(&self, txid: Txid) -> bool {
        self.wallet
            .get_tx(txid)
            .is_some_and(|t| t.chain_position.is_confirmed())
    }

    /// The height of the block that has `txid`, if one does.
    fn confirmed_height(&self, txid: Txid) -> Option<u32> {
        match self.wallet.get_tx(txid)?.chain_position {
            ChainPosition::Confirmed { anchor, .. } => Some(anchor.block_id.height),
            ChainPosition::Unconfirmed { .. } => None,
        }
    }

    /// Mature coinbases the ledger may not have credited yet.
    fn recently_matured(&self) -> u64 {
        let tip = self.wallet.latest_checkpoint().height();
        let settled = self
            .cfg
            .coinbase_maturity
            .saturating_add(SWEEP_AFTER_MATURITY);
        self.wallet
            .list_unspent()
            .filter(|utxo| {
                let confirmed_at = match utxo.chain_position {
                    ChainPosition::Confirmed { anchor, .. } => anchor.block_id.height,
                    ChainPosition::Unconfirmed { .. } => return false,
                };
                tip.saturating_sub(confirmed_at) < settled
                    && self
                        .wallet
                        .get_tx(utxo.outpoint.txid)
                        .is_some_and(|t| t.tx_node.tx.is_coinbase())
            })
            .map(|utxo| utxo.txout.value.to_sat())
            .sum()
    }

    /// How much [`cycle`] would sweep now, with `owed` held for the ledger's accounts and the
    /// days not settled yet ([`Engine::sweep_reserve_sats`]).
    fn sweep(&self, owed: u64) -> Option<(ScriptBuf, u64)> {
        let script = self.cold_script.clone()?;
        let amount = sweep_amount(
            self.spendable().saturating_sub(self.recently_matured()),
            owed,
            self.cfg.cold_keep_sats,
            self.cfg.cold_sweep_min_sats,
        )?;
        Some((script, amount))
    }

    /// The sweep as a transaction. If that much takes too many small coins for one, or a fee
    /// more than what is kept for fees, half as much, down to what is worth sweeping: the
    /// next round takes the rest.
    fn build_sweep(&mut self, owed: u64) -> Result<Option<(Transaction, u64)>> {
        let Some((script, mut sats)) = self.sweep(owed) else {
            return Ok(None);
        };
        loop {
            let out = TxOut {
                value: sats,
                script: script.clone().into_bytes(),
            };
            match self.build(std::slice::from_ref(&out)) {
                Ok(tx) => return Ok(Some((tx, sats))),
                Err(e)
                    if (e.is::<TooHeavy>() || e.to_string().contains("Insufficient funds"))
                        && sats / 2 >= self.cfg.cold_sweep_min_sats =>
                {
                    sats /= 2;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Once around: read the chain, see to the transactions still unconfirmed, pay what is
/// due, sweep what is not owed. The engine's lock is held only to read and record.
pub fn cycle(engine: &Mutex<Engine>, wallet: &mut HubWallet) -> Result<()> {
    // With no new block, what was sent is still sent and what can be spent has not changed:
    // only a distribution that has come due is worth the wallet's walk over its coins.
    let new_blocks = match wallet.sync() {
        Ok(n) => n,
        Err(e) => {
            // It cannot pay until it reads the chain, as behind a pruned node, but what it
            // recorded is signed: the network should have it, as at each new block.
            resend_recorded(engine, wallet);
            return Err(e);
        }
    };
    let first = !std::mem::replace(&mut wallet.cycled, true);
    let moved = new_blocks > 0 || first;

    if moved {
        let pending = engine.lock().unwrap().unconfirmed_wallet_txs();
        for (txid, raw) in pending {
            let tx: Transaction = deserialize(&raw).context("a recorded wallet transaction")?;
            let id = Txid::from_byte_array(txid.0);
            if wallet.is_confirmed(id) {
                let height = wallet.confirmed_height(id);
                engine.lock().unwrap().wallet_tx_confirmed(&txid, height);
                continue;
            }
            wallet.sent(&tx)?;
            if let Err(e) = wallet.broadcast(&tx) {
                tracing::warn!(tx = %id, "broadcast: {e:#}");
            }
        }
    }

    let plan = engine.lock().unwrap().plan_distribution();
    let paying = plan.is_some();
    if let Some(plan) = plan {
        pay(engine, wallet, plan)?;
    }
    if !moved && !paying {
        return Ok(());
    }

    {
        let mut e = engine.lock().unwrap();
        e.metrics.wallet_spendable_sats = wallet.spendable();
        e.metrics.wallet_total_sats = wallet.total();
    }

    // Without its node the hub can't credit federated blocks, so its ledger is behind.
    let (owed, ledger_current) = {
        let e = engine.lock().unwrap();
        (
            e.sweep_reserve_sats(),
            e.cfg.sidecar.node_url.is_none() || e.node_live,
        )
    };
    if !ledger_current {
        return Ok(());
    }
    match wallet.build_sweep(owed) {
        Ok(None) => {}
        Ok(Some((tx, sats))) => {
            let txid = hubledger::Key32(tx.compute_txid().to_byte_array());
            let recorded = engine
                .lock()
                .unwrap()
                .record_wallet_tx(&txid, &serialize(&tx), "sweep");
            // Not recorded, not sent: nothing would follow it onto the chain.
            if !recorded {
                return Ok(());
            }
            wallet.sent(&tx)?;
            if let Err(e) = wallet.broadcast(&tx) {
                tracing::warn!(tx = %tx.compute_txid(), "broadcast: {e:#}");
            }
            tracing::info!(tx = %tx.compute_txid(), sats, "swept to cold storage");
        }
        Err(e) => engine
            .lock()
            .unwrap()
            .alert_once(format!("cold sweep not sent: {e:#}")),
    }
    Ok(())
}

/// Send again what the hub recorded and the chain has not confirmed, once for each tip the
/// node reaches while the wallet cannot read the chain.
fn resend_recorded(engine: &Mutex<Engine>, wallet: &mut HubWallet) {
    let tip = wallet.node.tip().ok();
    if tip.is_none() || wallet.resent_at == tip {
        return;
    }
    wallet.resent_at = tip;
    let pending = engine.lock().unwrap().unconfirmed_wallet_txs();
    for (txid, raw) in pending {
        let id = Txid::from_byte_array(txid.0);
        match deserialize::<Transaction>(&raw) {
            Ok(tx) => {
                if let Err(e) = wallet.broadcast(&tx) {
                    tracing::warn!(tx = %id, "broadcast: {e:#}");
                }
            }
            Err(e) => tracing::warn!(tx = %id, "a recorded wallet transaction: {e:#}"),
        }
    }
}

/// Pay `plan`; or, if one transaction cannot spend the coins it needs, merge them first, and
/// pay it once a block has the merges; or say why it cannot be paid.
fn pay(engine: &Mutex<Engine>, wallet: &mut HubWallet, plan: DistributionPlan) -> Result<()> {
    // Signed before a block has its merged coins, it could spend them unconfirmed, and chain
    // onto transactions of hundreds of inputs past what a node's mempool takes.
    let merging = engine.lock().unwrap().unconfirmed_consolidations();
    if !merging.is_empty() {
        engine.lock().unwrap().awaiting_consolidations(&merging);
        return Ok(());
    }
    let why = match wallet.build_distribution(&plan.txouts) {
        Ok(tx) => return send_distribution(engine, wallet, plan, &tx),
        Err(e) if e.is::<TooHeavy>() => e,
        Err(e) => {
            let msg = format!("distribution not sent: {e:#}");
            engine.lock().unwrap().distribution_failing(msg);
            return Ok(());
        }
    };
    let sats = plan.txouts.iter().map(|o| o.value).sum();
    let merges = match wallet.build_consolidations(sats) {
        Ok(m) if m.is_empty() => {
            engine.lock().unwrap().cannot_consolidate(&why, None);
            return Ok(());
        }
        Ok(m) => m,
        Err(e) => {
            engine.lock().unwrap().cannot_consolidate(&why, Some(&e));
            return Ok(());
        }
    };
    let raws: Vec<(hubledger::Key32, Vec<u8>)> = merges
        .iter()
        .map(|(tx, _)| {
            let txid = hubledger::Key32(tx.compute_txid().to_byte_array());
            (txid, serialize(tx))
        })
        .collect();
    let rows: Vec<(hubledger::Key32, &[u8])> = raws.iter().map(|(t, r)| (*t, &r[..])).collect();
    // Not recorded, not sent: nothing would follow them onto the chain.
    if !engine.lock().unwrap().record_consolidations(&rows) {
        return Ok(());
    }
    for (tx, _) in &merges {
        wallet.sent(tx)?;
        if let Err(e) = wallet.broadcast(tx) {
            tracing::warn!(tx = %tx.compute_txid(), "broadcast: {e:#}");
        }
    }
    let coins = merges.iter().map(|(_, n)| n).sum();
    let txids: Vec<hubledger::Key32> = raws.iter().map(|(t, _)| *t).collect();
    engine
        .lock()
        .unwrap()
        .consolidations_sent(sats, coins, &txids);
    Ok(())
}

fn send_distribution(
    engine: &Mutex<Engine>,
    wallet: &mut HubWallet,
    plan: DistributionPlan,
    tx: &Transaction,
) -> Result<()> {
    let txid = hubledger::Key32(tx.compute_txid().to_byte_array());
    let recorded = {
        let mut e = engine.lock().unwrap();
        e.distribution_resumed();
        e.apply_distribution(plan, txid, &serialize(tx))
    };
    // Not recorded, not sent: the ledger still owes it, and a restart would pay it again.
    if !recorded {
        return Ok(());
    }
    wallet.sent(tx)?;
    match wallet.broadcast(tx) {
        Ok(()) => tracing::info!(tx = %tx.compute_txid(), "distribution sent"),
        Err(e) => tracing::warn!(tx = %tx.compute_txid(), "broadcast: {e:#}"),
    }
    Ok(())
}

/// Run the wallet until the process ends.
pub fn run(engine: Arc<Mutex<Engine>>, mut wallet: HubWallet) {
    loop {
        if let Err(e) = cycle(&engine, &mut wallet) {
            if e.downcast_ref::<PrunedBehind>().is_some() {
                engine.lock().unwrap().alert_once(format!("wallet: {e}"));
            }
            tracing::warn!("wallet: {e:#}");
        }
        std::thread::sleep(std::time::Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::block::{Header, Version};
    use bdk_wallet::bitcoin::{
        absolute, transaction, CompactTarget, OutPoint, Sequence, TxIn, Witness,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A chain of coinbases; a test mines on it and reads what it was sent.
    #[derive(Default)]
    struct MockNode {
        blocks: Mutex<Vec<Block>>,
        reads: AtomicU64,
        syncing: std::sync::atomic::AtomicBool,
        sent: Mutex<Vec<Transaction>>,
        fee: Mutex<Option<f64>>,
    }

    fn coinbase(height: u32, script: &ScriptBuf, sats: u64) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(height.to_le_bytes().to_vec()),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![bdk_wallet::bitcoin::TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: script.clone(),
            }],
        }
    }

    impl MockNode {
        fn with_genesis() -> Arc<Self> {
            let node = Arc::new(Self::default());
            node.mine(&ScriptBuf::new(), 0, vec![]);
            node
        }

        /// A block paying `script`, with `txs` in it.
        fn mine(&self, script: &ScriptBuf, sats: u64, txs: Vec<Transaction>) {
            let mut blocks = self.blocks.lock().unwrap();
            let height = blocks.len() as u32;
            let prev = blocks
                .last()
                .map_or(BlockHash::all_zeros(), |b| b.block_hash());
            let mut txdata = vec![coinbase(height, script, sats)];
            txdata.extend(txs);
            let mut block = Block {
                header: Header {
                    version: Version::TWO,
                    prev_blockhash: prev,
                    merkle_root: bdk_wallet::bitcoin::TxMerkleNode::all_zeros(),
                    time: 1_700_000_000 + height,
                    bits: CompactTarget::from_consensus(0x207f_ffff),
                    nonce: 0,
                },
                txdata,
            };
            block.header.merkle_root = block.compute_merkle_root().unwrap();
            blocks.push(block);
        }

        fn mine_many(&self, n: u32, script: &ScriptBuf, sats: u64) {
            for _ in 0..n {
                self.mine(script, sats, vec![]);
            }
        }

        fn rewind(&self, n: usize) {
            let mut blocks = self.blocks.lock().unwrap();
            let keep = blocks.len() - n;
            blocks.truncate(keep);
        }
    }

    impl WalletNode for MockNode {
        fn tip(&self) -> Result<u32> {
            Ok(self.blocks.lock().unwrap().len() as u32 - 1)
        }
        fn syncing(&self) -> Result<bool> {
            Ok(self.syncing.load(Ordering::Relaxed))
        }
        fn block_hash(&self, height: u32) -> Result<BlockHash> {
            self.blocks
                .lock()
                .unwrap()
                .get(height as usize)
                .map(Block::block_hash)
                .context("no such block")
        }
        fn block(&self, hash: &BlockHash) -> Result<Block> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.blocks
                .lock()
                .unwrap()
                .iter()
                .find(|b| &b.block_hash() == hash)
                .cloned()
                .context("no such block")
        }
        fn fee_rate(&self, _target_blocks: u32) -> Result<Option<f64>> {
            Ok(*self.fee.lock().unwrap())
        }
        fn broadcast(&self, tx: &Transaction) -> Result<()> {
            self.sent.lock().unwrap().push(tx.clone());
            Ok(())
        }
    }

    struct Fixture {
        dir: std::path::PathBuf,
        cfg: WalletCfg,
        payout: ScriptBuf,
        node: Arc<MockNode>,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "hb-wallet-{name}-{}-{}",
                std::process::id(),
                hubledger::util::now_ms()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let (external, change) = new_descriptors("regtest").unwrap();
            let descriptor_file = dir.join("wallet.desc");
            std::fs::write(&descriptor_file, format!("# hub\n{external}\n{change}\n")).unwrap();
            let address = first_address(&external, &change, "regtest").unwrap();
            let payout = ScriptBuf::from_bytes(
                hubledger::btc::address_to_script(&address, Some("regtest")).unwrap(),
            );
            let cfg = WalletCfg {
                descriptor_file: Some(descriptor_file.to_str().unwrap().into()),
                state_file: Some(dir.join("wallet.db").to_str().unwrap().into()),
                birth_height: Some(0),
                ..WalletCfg::default()
            };
            Self {
                dir,
                cfg,
                payout,
                node: MockNode::with_genesis(),
            }
        }

        fn wallet(&self) -> HubWallet {
            HubWallet::open(
                &self.cfg,
                "regtest",
                self.payout.as_bytes(),
                None,
                self.node.clone(),
            )
            .unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn out(byte: u8, sats: u64) -> TxOut {
        TxOut {
            value: sats,
            script: {
                let mut s = vec![0x00, 0x14];
                s.extend([byte; 20]);
                s
            },
        }
    }

    #[test]
    fn a_descriptor_that_does_not_pay_the_hub_is_refused() {
        let f = Fixture::new("refused");
        let other = ScriptBuf::from_bytes(out(9, 0).script);
        let err = HubWallet::open(&f.cfg, "regtest", other.as_bytes(), None, f.node.clone())
            .err()
            .unwrap();
        assert!(err.to_string().contains("payout_address"), "{err}");
    }

    #[test]
    fn a_coinbase_is_spent_only_once_mature() {
        let f = Fixture::new("maturity");
        let mut w = f.wallet();
        f.node.mine(&f.payout, 5_000_000_000, vec![]);
        let elsewhere = ScriptBuf::from_bytes(out(8, 0).script);
        // 99 blocks on top: one confirmation short of the 100 a coinbase needs.
        f.node.mine_many(98, &elsewhere, 1);
        w.sync().unwrap();
        assert_eq!(w.spendable(), 0);
        assert_eq!(w.total(), 5_000_000_000);
        assert!(w.build(&[out(1, 1_000_000)]).is_err());
        f.node.mine_many(1, &elsewhere, 1);
        w.sync().unwrap();
        assert_eq!(w.spendable(), 5_000_000_000);
        assert!(w.build(&[out(1, 1_000_000)]).is_ok());
    }

    #[test]
    fn a_payment_pays_exactly_its_outputs_in_order_and_the_change_comes_back() {
        let f = Fixture::new("payment");
        let mut w = f.wallet();
        f.node.mine(&f.payout, 5_000_000_000, vec![]);
        f.node.mine_many(100, &ScriptBuf::new(), 0);
        w.sync().unwrap();
        *f.node.fee.lock().unwrap() = Some(10.0);
        let outs = [out(1, 1_000_000), out(2, 2_000_000), out(3, 546)];
        let tx = w.build(&outs).unwrap();
        for (o, want) in tx.output.iter().zip(&outs) {
            assert_eq!(o.value.to_sat(), want.value);
            assert_eq!(o.script_pubkey.as_bytes(), &want.script[..]);
        }
        assert_eq!(tx.output.len(), 4, "three payments and the change");
        let change = tx.output[3].value.to_sat();
        let fee = 5_000_000_000 - 3_000_546 - change;
        let vsize = tx.vsize() as u64;
        assert!(
            fee >= vsize * 9 && fee <= vsize * 11,
            "{fee} sats for {vsize} vbytes"
        );

        // Building reserved nothing. Having sent it, its inputs are gone.
        assert_eq!(w.spendable(), 5_000_000_000);
        w.sent(&tx).unwrap();
        assert_eq!(w.spendable(), change, "only the change is left");
        // ... and the next payment can spend that change before it confirms.
        assert!(w.build(&[out(4, 1_000_000)]).is_ok());
    }

    #[test]
    fn it_will_not_pay_more_than_its_fee_limit() {
        let f = Fixture::new("fee");
        let mut w = f.wallet();
        f.node.mine(&f.payout, 5_000_000_000, vec![]);
        f.node.mine_many(100, &ScriptBuf::new(), 0);
        w.sync().unwrap();
        *f.node.fee.lock().unwrap() = Some(f.cfg.max_fee_sat_vb + 1.0);
        let err = w.build(&[out(1, 1_000_000)]).unwrap_err();
        assert!(err.to_string().contains("max_fee_sat_vb"), "{err}");
        // No estimate at all, as a new signet gives: the fallback.
        *f.node.fee.lock().unwrap() = None;
        assert!(w.build(&[out(1, 1_000_000)]).is_ok());
    }

    #[test]
    fn a_restart_reads_only_the_new_blocks_and_keeps_what_was_sent() {
        let f = Fixture::new("restart");
        let tx = {
            let mut w = f.wallet();
            f.node.mine(&f.payout, 5_000_000_000, vec![]);
            f.node.mine_many(100, &ScriptBuf::new(), 0);
            w.sync().unwrap();
            let tx = w.build(&[out(1, 1_000_000)]).unwrap();
            w.sent(&tx).unwrap();
            tx
        };
        let before = f.node.reads.load(Ordering::Relaxed);
        f.node.mine_many(2, &ScriptBuf::new(), 0);
        let mut w = f.wallet();
        w.sync().unwrap();
        assert_eq!(f.node.reads.load(Ordering::Relaxed) - before, 2);
        assert!(w.spendable() < 5_000_000_000 - 1_000_000);
        // The change, mined.
        f.node.mine(&ScriptBuf::new(), 0, vec![tx.clone()]);
        w.sync().unwrap();
        assert!(w.is_confirmed(tx.compute_txid()));
    }

    #[test]
    fn a_coinbase_a_reorganisation_takes_away_is_no_longer_counted() {
        let f = Fixture::new("reorg");
        let mut w = f.wallet();
        f.node.mine(&f.payout, 5_000_000_000, vec![]);
        f.node.mine(&f.payout, 1_000_000_000, vec![]);
        f.node.mine_many(100, &ScriptBuf::new(), 0);
        w.sync().unwrap();
        assert_eq!(w.total(), 6_000_000_000);
        f.node.rewind(101);
        let other = ScriptBuf::from_bytes(out(8, 0).script);
        f.node.mine_many(102, &other, 1);
        w.sync().unwrap();
        assert_eq!(w.total(), 5_000_000_000);
    }

    /// A new wallet does not read a long chain it cannot have been paid on, and waits for
    /// a node still syncing to tell it where the chain is.
    #[test]
    fn a_new_wallet_starts_at_the_tip_of_a_synced_node() {
        let mut f = Fixture::new("birth");
        f.cfg.birth_height = None;
        let elsewhere = ScriptBuf::from_bytes(out(8, 0).script);
        f.node.mine_many(50, &elsewhere, 1);
        f.node.syncing.store(true, Ordering::Relaxed);
        let mut w = f.wallet();
        w.sync().unwrap();
        assert_eq!(f.node.reads.load(Ordering::Relaxed), 0);

        f.node.syncing.store(false, Ordering::Relaxed);
        w.sync().unwrap();
        assert_eq!(f.node.reads.load(Ordering::Relaxed), 1, "only the tip");
        f.node.mine(&f.payout, 5_000_000_000, vec![]);
        w.sync().unwrap();
        assert_eq!(w.total(), 5_000_000_000);
    }

    /// Just mature, it may be owed to miners the ledger has not credited yet.
    #[test]
    fn a_sweep_waits_a_day_after_a_coinbase_matures() {
        let mut f = Fixture::new("sweep-wait");
        f.cfg.cold_sweep_address =
            Some(hubledger::btc::script_to_address(&out(9, 0).script, "regtest").unwrap());
        f.cfg.cold_keep_sats = 10_000;
        f.cfg.cold_sweep_min_sats = 1_000;
        let elsewhere = ScriptBuf::from_bytes(out(8, 0).script);
        let mut w = f.wallet();
        f.node.mine(&f.payout, 5_000_000, vec![]);
        f.node.mine_many(100, &elsewhere, 1);
        w.sync().unwrap();
        assert_eq!(w.spendable(), 5_000_000);
        assert!(w.sweep(0).is_none(), "just mature");
        f.node.mine_many(SWEEP_AFTER_MATURITY, &elsewhere, 1);
        w.sync().unwrap();
        let (_, sats) = w.sweep(0).unwrap();
        assert_eq!(sats, 5_000_000 - 10_000);
    }

    /// Hundreds of small coinbases can be more than one transaction can spend.
    #[test]
    fn a_sweep_too_heavy_for_one_transaction_takes_what_fits() {
        let mut f = Fixture::new("sweep-heavy");
        f.cfg.cold_sweep_address =
            Some(hubledger::btc::script_to_address(&out(9, 0).script, "regtest").unwrap());
        f.cfg.cold_keep_sats = 10_000;
        f.cfg.cold_sweep_min_sats = 1_000;
        let elsewhere = ScriptBuf::from_bytes(out(8, 0).script);
        let mut w = f.wallet();
        // More coins than fit: an input weighs at least 272.
        let coins = 1_600u64;
        for _ in 0..coins {
            f.node.mine(&f.payout, 100_000, vec![]);
        }
        f.node.mine_many(100 + SWEEP_AFTER_MATURITY, &elsewhere, 1);
        w.sync().unwrap();
        assert_eq!(w.spendable(), coins * 100_000);
        let (tx, sats) = w.build_sweep(0).unwrap().unwrap();
        assert!(tx.weight().to_wu() <= MAX_STANDARD_TX_WEIGHT);
        assert!(sats < coins * 100_000 - 10_000, "swept {sats}");
        assert_eq!(tx.output[0].value.to_sat(), sats);
        // A payment that can't be halved says so.
        let err = w.build(&[out(1, 150_000_000)]).unwrap_err();
        assert!(err.to_string().contains("too heavy"), "{err}");
    }

    #[test]
    fn a_sweep_leaves_what_is_owed_and_what_is_kept_for_fees() {
        assert_eq!(sweep_amount(10_000, 3_000, 1_000, 500), Some(6_000));
        assert_eq!(sweep_amount(10_000, 3_000, 1_000, 6_001), None);
        // Owes more than it has: nothing to sweep, and no underflow.
        assert_eq!(sweep_amount(1_000, 3_000, 0, 1), None);
        assert_eq!(sweep_amount(3_000, 3_000, 0, 0), None);
    }
}
