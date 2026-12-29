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
//!
//! Amendment 47: every transaction signals BIP-125, and one no block has `rbf_after_blocks`
//! after it was signed is replaced by one paying the same outputs at a higher fee, from the
//! hub's coins, recorded before it is sent; whichever a block has is the payment. More payouts
//! than `max_outputs_per_tx` go in several transactions. The descriptor file may be encrypted
//! ([`crate::walletcrypt`]), and with `psbt_dir` the wallet is watch-only: each transaction is
//! recorded, written out as a PSBT for an external signer, and sent only once what comes back
//! is the transaction recorded.
//!
//! B9 (amendment 62): the change keychain's first address is the payment anchor's
//! ([`HubWallet::anchor_script`]). Each distribution spends the anchor and makes the next at its
//! output 0, one at a time, and nothing else the wallet makes touches it.

use crate::chain::{
    pays_for_replacement, rbf_next_feerate, AnchorSeen, ScanAsk, WalletScan, WalletSpend,
    ANCHOR_SATS, CONSOLIDATION_MAX_INPUTS,
};
use crate::config::WalletCfg;
use crate::engine::anchor::{GuardStep, ANCHOR_INIT};
use crate::engine::{DistributionPlan, Engine};
use crate::store::{Candidate, CandidateMeta, PendingPsbt};
use crate::walletcrypt::{read_descriptor_text, WalletSecret};
use anyhow::{anyhow, bail, Context, Result};
use bdk_wallet::bitcoin::bip32::Xpriv;
use bdk_wallet::bitcoin::consensus::encode::{deserialize, serialize};
use bdk_wallet::bitcoin::constants::COINBASE_MATURITY;
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::{
    Amount, Block, BlockHash, FeeRate, Network, OutPoint, Psbt, ScriptBuf, Sequence, Transaction,
    Txid,
};
use bdk_wallet::chain::{BlockId, ChainPosition};
use bdk_wallet::coin_selection::{
    CoinSelectionAlgorithm, LargestFirstCoinSelection, OldestFirstCoinSelection,
};
use bdk_wallet::file_store::Store as FileStore;
use bdk_wallet::miniscript::descriptor::{Descriptor, KeyMapWrapper};
use bdk_wallet::{ChangeSet, KeychainKind, PersistedWallet, SignOptions, TxOrdering, Wallet};
use hubledger::btc::TxOut;
use hubledger::Key32;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const STATE_MAGIC: &[u8] = b"hashbridge-wallet-1";

/// How far along the external keychain the upstream pool's payout address is looked for.
const UPSTREAM_ADDRESS_LOOKUP: u32 = 1_000;

/// A coinbase this many blocks past maturity is left out of a sweep. The ledger credits it
/// at maturity, a little later on a federated block, and until then what is owed from it
/// looks like money nobody is owed.
const SWEEP_AFTER_MATURITY: u32 = 144;

/// Bitcoin Core relays nothing heavier, and a wallet of small coinbases can reach it.
const MAX_STANDARD_TX_WEIGHT: u64 = 400_000;

/// The most of a signer's answer read: a PSBT of hundreds of inputs is a few megabytes, and a
/// file larger than this in `psbt_dir` must not exhaust the hub's memory.
const MAX_ANSWER_BYTES: u64 = 32 << 20;

/// What a P2WPKH input's witness adds once signed, for a PSBT not yet signed: a 72-byte
/// signature, a 33-byte key and their lengths, with the item count.
const WPKH_WITNESS_WEIGHT: u64 = 108;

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
    /// The transactions in the node's mempool that spend any of `coins`, each with the coin.
    fn mempool_spends(&self, coins: &[OutPoint]) -> Result<Vec<(OutPoint, Txid)>>;
    /// The transactions with an unspent output paying `script`, whatever the wallet has read.
    fn paying(&self, script: &ScriptBuf) -> Result<Vec<Txid>>;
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

    fn mempool_spends(&self, coins: &[OutPoint]) -> Result<Vec<(OutPoint, Txid)>> {
        let ours: Vec<crate::chain::OutPoint> = coins.iter().map(outpoint_out).collect();
        Ok(self
            .spending(&ours)?
            .into_iter()
            .map(|(o, t)| {
                let coin = OutPoint::new(Txid::from_byte_array(o.txid), o.vout);
                (coin, Txid::from_byte_array(t))
            })
            .collect())
    }

    fn paying(&self, script: &ScriptBuf) -> Result<Vec<Txid>> {
        Ok(self
            .paying_txids(script.as_bytes())?
            .into_iter()
            .map(Txid::from_byte_array)
            .collect())
    }

    fn prune_height(&self) -> Result<Option<u32>> {
        crate::chain::ChainBackend::prune_height(self)
    }
}

fn outpoint_out(o: &OutPoint) -> crate::chain::OutPoint {
    crate::chain::OutPoint {
        txid: o.txid.to_byte_array(),
        vout: o.vout,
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
/// Held in [`Zeroizing`] buffers, as is the seed, so that neither outlives its use in memory.
pub fn new_descriptors(chain: &str) -> Result<(Zeroizing<String>, Zeroizing<String>)> {
    let network = network_of(chain)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed[..]);
    let key = Xpriv::new_master(network, &seed[..]).map_err(|e| anyhow!("{e}"))?;
    let coin = if network == Network::Bitcoin { 0 } else { 1 };
    Ok((
        Zeroizing::new(format!("wpkh({key}/84'/{coin}'/0'/0/*)")),
        Zeroizing::new(format!("wpkh({key}/84'/{coin}'/0'/1/*)")),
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

/// `descriptor_file`'s text: the external descriptor, then the change one, on lines of their
/// own. Each may hold private keys (a hot wallet) or public ones (watch-only, with `psbt_dir`).
fn parse_descriptors(text: &str, file: &str) -> Result<(Zeroizing<String>, Zeroizing<String>)> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    match (lines.next(), lines.next(), lines.next()) {
        (Some(external), Some(change), None) => Ok((
            Zeroizing::new(external.to_string()),
            Zeroizing::new(change.to_string()),
        )),
        _ => bail!("{file}: two descriptors, external then change, one per line"),
    }
}

/// The descriptors `[wallet] descriptor_file` holds, decrypted if it is encrypted
/// ([`crate::walletcrypt`]).
pub fn load_descriptors(cfg: &WalletCfg) -> Result<(Zeroizing<String>, Zeroizing<String>)> {
    let file = cfg
        .descriptor_file
        .as_deref()
        .context("wallet.descriptor_file is not set")?;
    let secret = WalletSecret::from_config(
        cfg.descriptor_key_file.as_deref(),
        cfg.descriptor_passphrase_env.as_deref(),
    )?;
    let text = read_descriptor_text(file, secret.as_ref())?;
    parse_descriptors(&text, file)
}

/// A wallet's descriptors with their private keys taken out, for a watch-only hub
/// (`psbt_dir`): each key as the extended public key below its hardened path, with its origin,
/// so that a signer holding the private ones finds its keys in the PSBTs.
pub fn public_descriptors(external: &str, change: &str, chain: &str) -> Result<(String, String)> {
    let wallet = Wallet::create(external.to_string(), change.to_string())
        .network(network_of(chain)?)
        .create_wallet_no_persist()
        .map_err(|e| anyhow!("{e}"))?;
    Ok((
        wallet.public_descriptor(KeychainKind::External).to_string(),
        wallet.public_descriptor(KeychainKind::Internal).to_string(),
    ))
}

/// The private keys two descriptors hold, and whether there are any (none in public ones).
fn descriptor_keys(external: &str, change: &str) -> Result<(KeyMapWrapper, bool)> {
    let secp = Secp256k1::new();
    let (_, mut keys) =
        Descriptor::parse_descriptor(&secp, external).map_err(|e| anyhow!("{e}"))?;
    let (_, change_keys) =
        Descriptor::parse_descriptor(&secp, change).map_err(|e| anyhow!("{e}"))?;
    keys.extend(change_keys);
    let any = keys.iter().next().is_some();
    Ok((KeyMapWrapper::from(keys), any))
}

/// `hb-hub sign-psbt`: sign a PSBT the hub wrote (`unsigned`, binary or base64) with the
/// private keys of `descriptors`, a descriptor file's text. It is not finalized: the hub checks
/// it against what it recorded, finalizes and sends it.
pub fn sign_psbt(descriptors: &str, unsigned: &[u8]) -> Result<Vec<u8>> {
    let (external, change) = parse_descriptors(descriptors, "the wallet")?;
    let (keys, any) = descriptor_keys(&external, &change)?;
    if !any {
        bail!("these descriptors hold no private keys");
    }
    let mut psbt = read_psbt(unsigned)?;
    let secp = Secp256k1::new();
    let signed = psbt
        .sign(&keys, &secp)
        .map_err(|(_, errors)| anyhow!("signing: {errors:?}"))?;
    if signed.len() < psbt.inputs.len() {
        bail!(
            "signed {} of its {} inputs: are these the keys of the hub's wallet?",
            signed.len(),
            psbt.inputs.len()
        );
    }
    Ok(psbt.serialize())
}

/// A PSBT, binary or base64.
fn read_psbt(bytes: &[u8]) -> Result<Psbt> {
    if let Ok(p) = Psbt::deserialize(bytes) {
        return Ok(p);
    }
    let text = std::str::from_utf8(bytes)
        .map(str::trim)
        .context("not a PSBT")?;
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(text)
        .context("not a PSBT, binary or base64")?;
    Psbt::deserialize(&raw).map_err(|e| anyhow!("not a PSBT: {e}"))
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

/// What the wallet built: signed with its hot key, or for the external signer (`psbt_dir`).
pub enum Built {
    Signed(Transaction),
    Unsigned(Psbt),
}

impl Built {
    /// The transaction, signed or not: its txid is the same either way (P2WPKH).
    pub fn tx(&self) -> &Transaction {
        match self {
            Built::Signed(tx) => tx,
            Built::Unsigned(p) => &p.unsigned_tx,
        }
    }

    pub fn txid(&self) -> Key32 {
        Key32(self.tx().compute_txid().to_byte_array())
    }
}

/// A file the external signer answered with.
enum Answer {
    Psbt(PathBuf, Vec<u8>),
    Raw(PathBuf, Vec<u8>),
    /// Larger than [`MAX_ANSWER_BYTES`]: not read.
    Oversized(PathBuf),
}

impl Answer {
    fn path(&self) -> &Path {
        match self {
            Answer::Psbt(p, _) | Answer::Raw(p, _) | Answer::Oversized(p) => p,
        }
    }
}

/// `path`'s bytes, if it exists: [`Answer::Oversized`] past [`MAX_ANSWER_BYTES`], however the
/// file grows while it is read.
fn read_answer(path: PathBuf, psbt: bool) -> Option<Answer> {
    use std::io::Read;
    let f = std::fs::File::open(&path).ok()?;
    if f.metadata().ok()?.len() > MAX_ANSWER_BYTES {
        return Some(Answer::Oversized(path));
    }
    let mut bytes = Vec::new();
    f.take(MAX_ANSWER_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_ANSWER_BYTES {
        return Some(Answer::Oversized(path));
    }
    Some(if psbt {
        Answer::Psbt(path, bytes)
    } else {
        Answer::Raw(path, bytes)
    })
}

/// Each input of `tx` spends a P2WPKH coin of `prevouts` with a signature (SIGHASH_ALL) that
/// verifies under the key the coin pays: checked before a signer's answer is recorded, so that
/// a corrupt one is refused rather than recorded and then refused by the network.
fn verify_signatures(tx: &Transaction, prevouts: &[bdk_wallet::bitcoin::TxOut]) -> Result<()> {
    use bdk_wallet::bitcoin::secp256k1::Message;
    use bdk_wallet::bitcoin::sighash::{EcdsaSighashType, SighashCache};
    use bdk_wallet::bitcoin::{ecdsa, PublicKey};
    if prevouts.len() != tx.input.len() {
        bail!("{} inputs, {} coins known", tx.input.len(), prevouts.len());
    }
    let secp = Secp256k1::verification_only();
    let mut cache = SighashCache::new(tx);
    for (i, (input, prev)) in tx.input.iter().zip(prevouts).enumerate() {
        if !prev.script_pubkey.is_p2wpkh() {
            bail!("input {i} spends a coin that is not P2WPKH, which the hub cannot check");
        }
        let items: Vec<&[u8]> = input.witness.iter().collect();
        let [sig, key] = items[..] else {
            bail!("input {i}: not a P2WPKH witness");
        };
        let sig = ecdsa::Signature::from_slice(sig).map_err(|e| anyhow!("input {i}: {e}"))?;
        if sig.sighash_type != EcdsaSighashType::All {
            bail!("input {i}: signed {:?}, not SIGHASH_ALL", sig.sighash_type);
        }
        let key = PublicKey::from_slice(key).map_err(|e| anyhow!("input {i}: {e}"))?;
        let hash = key
            .wpubkey_hash()
            .map_err(|_| anyhow!("input {i}: an uncompressed key"))?;
        if ScriptBuf::new_p2wpkh(&hash) != prev.script_pubkey {
            bail!("input {i}: signed with a key its coin does not pay");
        }
        let sighash = cache
            .p2wpkh_signature_hash(i, &prev.script_pubkey, prev.value, sig.sighash_type)
            .map_err(|e| anyhow!("input {i}: {e}"))?;
        secp.verify_ecdsa(
            &Message::from_digest(sighash.to_byte_array()),
            &sig.signature,
            &key.inner,
        )
        .map_err(|_| anyhow!("input {i}: its signature does not verify"))?;
    }
    Ok(())
}

pub struct HubWallet {
    wallet: PersistedWallet<FileStore<ChangeSet>>,
    db: FileStore<ChangeSet>,
    /// The hot key, from the descriptors; none for a watch-only wallet.
    keys: Option<KeyMapWrapper>,
    /// Where an external signer reads and answers PSBTs (`psbt_dir`).
    psbt_dir: Option<PathBuf>,
    node: Arc<dyn WalletNode>,
    cfg: WalletCfg,
    cold_script: Option<ScriptBuf>,
    /// Whether [`cycle`] has run since this wallet was opened.
    cycled: bool,
    /// The node's tip when what the hub recorded was last sent again while the wallet
    /// could not read the chain.
    resent_at: Option<u32>,
    /// The last "seen" time given a transaction ([`Self::sent`]), in seconds: each later one is
    /// given a later time, so that a fee bump always wins its conflict in the wallet's view.
    last_seen: u64,
    /// A block was read, or the wallet opened, and its payments not followed since.
    moved: bool,
}

/// A wallet opened to be looked at ([`HubWallet::open_inspect`]).
pub struct Inspected {
    pub wallet: HubWallet,
    /// After the wallet, whose file is in it: removed last.
    _dir: CopyDir,
}

/// A directory this process made, which goes with it.
struct CopyDir(PathBuf);

impl Drop for CopyDir {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            tracing::warn!("removing {}: {e}", self.0.display());
        }
    }
}

impl HubWallet {
    /// The wallet to look at, not to use: opened on a copy of its state file, in a directory of
    /// its own that goes with the [`Inspected`]. `open` and `sync` write what they learn, and a
    /// dry run must leave the hub's own file as it is.
    pub fn open_inspect(
        cfg: &WalletCfg,
        chain: &str,
        payout_script: &[u8],
        upstream_script: Option<&[u8]>,
        node: Arc<dyn WalletNode>,
    ) -> Result<Inspected> {
        let state_file = cfg
            .state_file
            .as_deref()
            .context("wallet.state_file is not set")?;
        let path = PathBuf::from(format!("{state_file}.dry-run-{}", std::process::id()));
        std::fs::create_dir(&path).with_context(|| format!("creating {}", path.display()))?;
        // Removed when this goes, so only once it is known to be this one's.
        let dir = CopyDir(path);
        let copy = dir.0.join("wallet");
        if Path::new(state_file).exists() {
            std::fs::copy(state_file, &copy)
                .with_context(|| format!("copying {state_file} to {}", copy.display()))?;
        }
        let mut cfg = cfg.clone();
        cfg.state_file = Some(copy.to_string_lossy().into_owned());
        if cfg.psbt_dir.is_some() {
            cfg.psbt_dir = Some(dir.0.join("psbt").to_string_lossy().into_owned());
        }
        let wallet = Self::open(&cfg, chain, payout_script, upstream_script, node)?;
        Ok(Inspected { wallet, _dir: dir })
    }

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
        let (external, change) = load_descriptors(cfg)?;
        let network = network_of(chain)?;
        let genesis = node.block_hash(0)?;
        let (mut db, _) = FileStore::<ChangeSet>::load_or_create(STATE_MAGIC, state_file)
            .map_err(|e| anyhow!("{state_file}: {e}"))?;
        let loaded = Wallet::load()
            .descriptor(KeychainKind::External, Some(external.to_string()))
            .descriptor(KeychainKind::Internal, Some(change.to_string()))
            .check_network(network)
            .check_genesis_hash(genesis)
            .load_wallet(&mut db)
            .map_err(|e| anyhow!("{state_file}: not this descriptor's wallet: {e}"))?;
        let mut wallet = match loaded {
            Some(wallet) => wallet,
            None => Wallet::create(external.to_string(), change.to_string())
                .network(network)
                .genesis_hash(genesis)
                .create_wallet(&mut db)
                .map_err(|e| anyhow!("creating {state_file}: {e}"))?,
        };
        let (keys, has_keys) =
            descriptor_keys(&external, &change).map_err(|e| anyhow!("{descriptor_file}: {e}"))?;
        drop((external, change));
        let psbt_dir = cfg.psbt_dir.as_deref().map(PathBuf::from);
        let keys = match (&psbt_dir, has_keys) {
            (None, true) => Some(keys),
            (None, false) => bail!(
                "{descriptor_file} holds public descriptors only: a watch-only wallet needs \
                 wallet.psbt_dir, where an external signer signs what it pays"
            ),
            (Some(dir), has) => {
                if has {
                    tracing::warn!(
                        "{descriptor_file} holds private keys, and wallet.psbt_dir is set: the \
                         hub does not sign with them, the external signer does"
                    );
                }
                std::fs::create_dir_all(dir)
                    .with_context(|| format!("creating wallet.psbt_dir {}", dir.display()))?;
                None
            }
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
        // The first change address is the anchor's, and never change.
        let _ = wallet.reveal_addresses_to(KeychainKind::Internal, 0);
        wallet.mark_used(KeychainKind::Internal, 0);
        wallet.persist(&mut db).map_err(|e| anyhow!("{e}"))?;
        let cold_script = cfg
            .cold_sweep_address
            .as_deref()
            .map(|a| hubledger::btc::address_to_script(a, Some(chain)))
            .transpose()
            .map_err(|e| anyhow!("wallet.cold_sweep_address: {e:?}"))?
            .map(ScriptBuf::from_bytes);
        let anchor = wallet
            .peek_address(KeychainKind::Internal, 0)
            .script_pubkey();
        if cold_script.as_ref() == Some(&anchor) {
            bail!("wallet.cold_sweep_address is the wallet's own payment anchor");
        }
        // The latest "seen" time the wallet holds, so that what it applies after a restart (a
        // fee bump moments after a burst of them) is still later than all of it.
        let last_seen = wallet
            .transactions()
            .filter_map(|t| match t.chain_position {
                ChainPosition::Unconfirmed { last_seen, .. } => last_seen,
                ChainPosition::Confirmed { .. } => None,
            })
            .max()
            .unwrap_or(0);
        Ok(Self {
            wallet,
            db,
            keys,
            psbt_dir,
            node,
            cfg: cfg.clone(),
            cold_script,
            cycled: false,
            resent_at: None,
            last_seen,
            moved: true,
        })
    }

    /// Whether an external signer signs (`psbt_dir`).
    pub fn external(&self) -> bool {
        self.keys.is_none()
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
        // A node that does not answer says nothing of its chain: the wallet keeps its place, and
        // reads on from there once it does. Taken for a reorganisation, it would go back to the
        // first checkpoint and read every block again, or, behind a pruned node, stop for good.
        while agreed.height() > 0
            && (agreed.height() > tip || self.node.block_hash(agreed.height())? != agreed.hash())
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
    /// only once mature, and the payment anchor not at all.
    pub fn spendable(&self) -> u64 {
        let anchor = self.anchor_script();
        let anchors: u64 = self
            .wallet
            .list_unspent()
            .filter(|u| u.txout.script_pubkey == anchor)
            .map(|u| u.txout.value.to_sat())
            .sum();
        let balance = self.wallet.balance().trusted_spendable().to_sat();
        balance.saturating_sub(anchors)
    }

    fn balances(&self) -> crate::chain::WalletBalances {
        crate::chain::WalletBalances {
            total: self.total(),
            spendable: self.spendable(),
            coinbases_to: Some(self.wallet.latest_checkpoint().height().saturating_sub(99)),
        }
    }

    /// What the newest of a payment's transactions `raws` (or PSBTs) takes from the wallet that its
    /// balance does not show: all of it, or, while the wallet still holds an older one of them,
    /// the difference. Nothing once a block has one of them, or something else its coins.
    fn unseen(&self, raws: &[Vec<u8>]) -> u64 {
        let txs: Vec<Transaction> = raws
            .iter()
            .filter_map(|raw| match Psbt::deserialize(raw) {
                Ok(p) => Some(p.unsigned_tx),
                Err(_) => deserialize(raw).ok(),
            })
            .collect();
        let takes = |tx: &Transaction| {
            let (sent, back) = self.wallet.sent_and_received(tx);
            sent.to_sat().saturating_sub(back.to_sat())
        };
        let Some(newest) = txs.last() else {
            return 0;
        };
        for tx in txs.iter().rev() {
            if let Some(t) = self.wallet.get_tx(tx.compute_txid()) {
                return if t.chain_position.is_confirmed() {
                    0
                } else {
                    takes(newest).saturating_sub(takes(tx))
                };
            }
        }
        let unspent: std::collections::HashSet<OutPoint> =
            self.wallet.list_unspent().map(|u| u.outpoint).collect();
        if newest
            .input
            .iter()
            .all(|i| unspent.contains(&i.previous_output))
        {
            takes(newest)
        } else {
            0
        }
    }

    /// The payment anchor's script: the change keychain's first address (B9).
    pub fn anchor_script(&self) -> ScriptBuf {
        self.wallet
            .peek_address(KeychainKind::Internal, 0)
            .script_pubkey()
    }

    /// The unspent outputs at the anchor's address but `spent`: no transaction may pick one.
    fn anchor_coins(&self, spent: Option<OutPoint>) -> Vec<OutPoint> {
        let anchor = self.anchor_script();
        self.wallet
            .list_unspent()
            .filter(|u| u.txout.script_pubkey == anchor && Some(u.outpoint) != spent)
            .map(|u| u.outpoint)
            .collect()
    }

    /// What spent the wallet's coins since `ask.since`, by the blocks it read and the node's
    /// mempool, and where the anchor stands. The wallet has read the chain ([`Self::sync`]).
    pub fn scan(&self, ask: &ScanAsk) -> Result<WalletScan> {
        let checkpoint = self.wallet.latest_checkpoint();
        let tip = checkpoint.height();
        let first_read = self
            .wallet
            .checkpoints()
            .map(|c| c.height())
            .filter(|h| *h > 0)
            .min();
        // A wallet begun again from its descriptors reads from its birth height: what it
        // spent before that and after the last scan, it does not know.
        if let (Some(since), Some(first)) = (ask.since, first_read) {
            if first > since.saturating_add(1) {
                bail!(
                    "the wallet has read the chain from block {first} only, and its spends are \
                     accounted for up to {since}: set wallet.birth_height to {since} or lower, \
                     and begin its state_file again"
                );
            }
        }
        let anchor = self.anchor_script();
        let mut spends: std::collections::BTreeMap<Txid, Option<u32>> = Default::default();
        let mut touched: std::collections::BTreeSet<Txid> = Default::default();
        let mut coins: std::collections::BTreeSet<OutPoint> =
            self.wallet.list_unspent().map(|u| u.outpoint).collect();
        let mut anchor_spent = None;
        let ask_anchor = ask
            .anchor
            .map(|a| OutPoint::new(Txid::from_byte_array(a.txid), a.vout));
        for t in self.wallet.transactions() {
            let height = match t.chain_position {
                ChainPosition::Confirmed { anchor, .. } => Some(anchor.block_id.height),
                ChainPosition::Unconfirmed { .. } => None,
            };
            let txid = t.tx_node.txid;
            let tx = &t.tx_node.tx;
            let spent: Vec<(OutPoint, bool)> = tx
                .input
                .iter()
                .filter_map(|i| {
                    let from = self.wallet.get_tx(i.previous_output.txid)?;
                    let out = from
                        .tx_node
                        .tx
                        .output
                        .get(i.previous_output.vout as usize)?;
                    self.wallet
                        .is_mine(out.script_pubkey.clone())
                        .then(|| (i.previous_output, out.script_pubkey == anchor))
                })
                .collect();
            if spent.iter().any(|(_, a)| *a) || tx.output.iter().any(|o| o.script_pubkey == anchor)
            {
                touched.insert(txid);
            }
            if spent.iter().any(|(o, _)| Some(*o) == ask_anchor) {
                anchor_spent = Some(txid);
            }
            let recent = height.is_none_or(|h| ask.since.is_none_or(|s| h > s));
            if !spent.is_empty() && recent {
                spends.insert(txid, height);
            }
            // A coin the wallet takes for spent by what it sent may be spent by another.
            if height.is_none() {
                coins.extend(spent.iter().map(|(o, _)| *o));
            }
        }
        coins.extend(ask_anchor);
        let coins: Vec<OutPoint> = coins.into_iter().collect();
        for (coin, by) in self.node.mempool_spends(&coins)? {
            spends.entry(by).or_insert(None);
            if Some(coin) == ask_anchor {
                anchor_spent = Some(by);
            }
        }
        if ask.history {
            touched.extend(self.node.paying(&anchor)?);
        }
        let seen = ask_anchor.map(|a| match anchor_spent {
            Some(by) => AnchorSeen::SpentBy(by.to_byte_array()),
            None if self.is_confirmed(a.txid) && self.wallet.get_utxo(a).is_some() => {
                AnchorSeen::Unspent
            }
            None => AnchorSeen::Missing,
        });
        Ok(WalletScan {
            tip,
            tip_hash: checkpoint.hash().to_byte_array(),
            spends: spends
                .into_iter()
                .map(|(t, height)| WalletSpend {
                    txid: t.to_byte_array(),
                    height,
                })
                .collect(),
            touched: touched.into_iter().map(|t| t.to_byte_array()).collect(),
            anchor: seen,
        })
    }

    /// A transaction the wallet has, and its block's height.
    pub fn known_tx(&self, txid: &[u8; 32]) -> Option<(Vec<u8>, Option<u32>)> {
        let t = self.wallet.get_tx(Txid::from_byte_array(*txid))?;
        let height = match t.chain_position {
            ChainPosition::Confirmed { anchor, .. } => Some(anchor.block_id.height),
            ChainPosition::Unconfirmed { .. } => None,
        };
        Some((serialize(&t.tx_node.tx), height))
    }

    /// Whether the wallet can spend an output paying `script`.
    pub fn owns(&self, script: &[u8]) -> bool {
        self.wallet.is_mine(ScriptBuf::from_bytes(script.to_vec()))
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
    /// [`Self::sent`]: dropped here, the coins stay free. A watch-only wallet signs nothing.
    pub fn build(&mut self, outputs: &[TxOut]) -> Result<Transaction> {
        match self.build_any(outputs)? {
            Built::Signed(tx) => Ok(tx),
            Built::Unsigned(_) => bail!("a watch-only wallet signs nothing: its signer does"),
        }
    }

    /// [`Self::build`], signed or for the external signer.
    fn build_any(&mut self, outputs: &[TxOut]) -> Result<Built> {
        // Its default looks for an exact match among the coins, which is slow over thousands
        // of coinbases and never changes what is paid. Oldest first also spends them down.
        self.build_with(outputs, OldestFirstCoinSelection, None)
    }

    /// A distribution of `outputs`, as [`Self::build`] makes it, spending `anchor` first and
    /// making the next at output 0; if its oldest coins are too many for one transaction, from
    /// its largest. If those are too, [`TooHeavy`]: its coins are merged first
    /// ([`Self::build_consolidations`]).
    fn build_distribution(&mut self, outputs: &[TxOut], anchor: OutPoint) -> Result<Built> {
        match self.build_with(outputs, OldestFirstCoinSelection, Some(anchor)) {
            Err(e) if e.is::<TooHeavy>() => {
                self.build_with(outputs, LargestFirstCoinSelection, Some(anchor))
            }
            built => built,
        }
    }

    /// The transaction that makes the first anchor: [`ANCHOR_SATS`] to it, the rest change.
    fn build_anchor(&mut self) -> Result<Built> {
        let out = self.anchor_out();
        self.build_any(std::slice::from_ref(&out))
    }

    fn anchor_out(&self) -> TxOut {
        TxOut {
            value: ANCHOR_SATS,
            script: self.anchor_script().into_bytes(),
        }
    }

    fn build_with<Cs: CoinSelectionAlgorithm>(
        &mut self,
        outputs: &[TxOut],
        coin_selection: Cs,
        anchor: Option<OutPoint>,
    ) -> Result<Built> {
        let rate = self.fee_rate()?;
        let next = self.anchor_out();
        let kept = self.anchor_coins(anchor);
        let mut builder = self.wallet.build_tx().coin_selection(coin_selection);
        builder
            .ordering(TxOrdering::Untouched)
            .fee_rate(rate)
            // BIP-125, so that a payment stuck under a fee spike can be bumped.
            .set_exact_sequence(Sequence::ENABLE_RBF_NO_LOCKTIME)
            .unspendable(kept);
        if let Some(a) = anchor {
            // Chosen by hand, it is the first input.
            builder
                .add_utxo(a)
                .map_err(|e| anyhow!("the anchor {a}: {e}"))?;
        }
        for o in anchor.map(|_| &next).into_iter().chain(outputs) {
            builder.add_recipient(
                ScriptBuf::from_bytes(o.script.clone()),
                Amount::from_sat(o.value),
            );
        }
        let psbt = builder.finish().map_err(|e| anyhow!("{e}"))?;
        if let Some(a) = anchor {
            self.keeps_anchor(&psbt.unsigned_tx, a, outputs)?;
        }
        self.finish(psbt)
    }

    /// A distribution spends the anchor `a` first and makes the next at output 0. After it come
    /// its `payouts`, any of which may be to the anchor's own script (a miner names what script it
    /// likes, and anyone reads that one off the chain), and at most one output more, its change,
    /// which is not the anchor's.
    fn keeps_anchor(&self, tx: &Transaction, a: OutPoint, payouts: &[TxOut]) -> Result<()> {
        let next = self.anchor_out();
        let outputs: Vec<TxOut> = tx.output.iter().map(txout_out).collect();
        let kept = match outputs.split_first() {
            Some((first, rest)) => {
                *first == next
                    && rest.starts_with(payouts)
                    && match &rest[payouts.len()..] {
                        [] => true,
                        [change] => change.script != next.script,
                        _ => false,
                    }
            }
            None => false,
        };
        if tx.input.first().map(|i| i.previous_output) != Some(a) || !kept {
            bail!("the wallet built a distribution that does not keep the payment anchor");
        }
        Ok(())
    }

    /// For a distribution of `sats` whose coins one transaction cannot spend: the wallet's
    /// largest confirmed coins until they cover it, merged at most [`CONSOLIDATION_MAX_INPUTS`]
    /// to a transaction, each paying all it spends, less its fee, to a new change address.
    /// Each with how many coins it merges. None when merging would not help: the coins it
    /// needs fit in one transaction already. Like [`Self::build`], nothing happens to the
    /// wallet's view until [`Self::sent`].
    fn build_consolidations(&mut self, sats: u64) -> Result<Vec<(Built, usize)>> {
        let rate = self.fee_rate()?;
        let tip = self.wallet.latest_checkpoint().height();
        let anchor = self.anchor_script();
        let anchors = self.anchor_coins(None);
        // A coin chosen by hand is spent even if immature: the builder does not check.
        let mut coins: Vec<(OutPoint, u64)> = self
            .wallet
            .list_unspent()
            .filter(|utxo| utxo.txout.script_pubkey != anchor)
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
                .unspendable(anchors.clone())
                .drain_to(to)
                .fee_rate(rate)
                .set_exact_sequence(Sequence::ENABLE_RBF_NO_LOCKTIME);
            let psbt = builder.finish().map_err(|e| anyhow!("{e}"))?;
            merges.push((self.finish(psbt)?, batch.len()));
        }
        Ok(merges)
    }

    /// A fee bump of `newest`, the newest transaction the hub recorded for a payment of `kind`,
    /// at `rate` sat/vB: the same inputs and the same outputs to others, the change paying the
    /// higher fee, or more of the wallet's coins if it cannot (BIP-125). A coin merge's one
    /// output pays it. `payouts`: what a distribution must pay again, exactly. The coins it adds
    /// are confirmed ones only (BDK's coin selection for a fee bump, BIP-125 rule 2): never the
    /// change of another transaction still in no block. Its own inputs are kept as they are.
    fn build_bump(
        &mut self,
        newest: &Transaction,
        kind: &str,
        rate: f64,
        payouts: &[TxOut],
    ) -> Result<Built> {
        let rate = FeeRate::from_sat_per_kwu((rate * 250.0).ceil() as u64);
        let kept = self.paid_to_others(newest);
        let anchor = self.anchor_script();
        let next = self.anchor_out();
        // The one it spends, for a distribution made since the wallet has an anchor.
        let spent = newest.input.first().map(|i| i.previous_output).filter(|_| {
            newest
                .output
                .first()
                .is_some_and(|o| o.script_pubkey == anchor)
        });
        let anchors = self.anchor_coins(spent);
        // What it pays is said again, output for output, and where its change goes: the builder
        // takes the last output to the change keychain for the change, which may be a miner's
        // payout, or the anchor.
        let distribution = kind == "distribution";
        let mut want: Vec<TxOut> = Vec::new();
        if kind == ANCHOR_INIT || (distribution && spent.is_some()) {
            want.push(next);
        }
        if distribution {
            want.extend_from_slice(payouts);
        } else if kind != ANCHOR_INIT {
            want.extend_from_slice(&kept);
        }
        let exact = distribution || kind == ANCHOR_INIT;
        let change = if exact {
            Some(match change_of(newest, &want)? {
                Some(script) if self.is_change(&script) => script,
                Some(script) if !self.wallet.is_mine(script.clone()) => {
                    bail!("the transaction to replace pays more than is recorded of it")
                }
                _ => self.fresh_change(&want),
            })
        } else {
            None
        };
        let mut builder = self
            .wallet
            .build_fee_bump(newest.compute_txid())
            .map_err(|e| anyhow!("{e}"))?;
        builder
            .ordering(TxOrdering::Untouched)
            .fee_rate(rate)
            .set_exact_sequence(Sequence::ENABLE_RBF_NO_LOCKTIME)
            .unspendable(anchors);
        if let Some(to) = change {
            builder
                .set_recipients(
                    want.iter()
                        .map(|o| {
                            (
                                ScriptBuf::from_bytes(o.script.clone()),
                                Amount::from_sat(o.value),
                            )
                        })
                        .collect(),
                )
                .drain_to(to);
        }
        if kind == "consolidation" {
            let to = newest
                .output
                .first()
                .context("a coin merge with no output")?
                .script_pubkey
                .clone();
            builder.set_recipients(Vec::new()).drain_to(to);
        }
        let psbt = builder.finish().map_err(|e| anyhow!("{e}"))?;
        // It pays what the transaction it replaces paid, to the satoshi, and its change, if
        // any, to the wallet's change keychain.
        let kept_all = if exact {
            self.pays_exactly(&psbt.unsigned_tx, &want)
        } else {
            same_outputs(&self.paid_to_others(&psbt.unsigned_tx), &want)
        };
        if !kept_all {
            bail!("the fee bump does not pay what the transaction it replaces paid");
        }
        if let Some(a) = spent.filter(|_| distribution) {
            self.keeps_anchor(&psbt.unsigned_tx, a, payouts)?;
        }
        self.finish(psbt)
    }

    /// Whether `tx` pays `want`, in order and to the satoshi, whosever the addresses are, and after
    /// that nothing but change.
    fn pays_exactly(&self, tx: &Transaction, want: &[TxOut]) -> bool {
        let outputs: Vec<TxOut> = tx.output.iter().map(txout_out).collect();
        outputs.get(..want.len()) == Some(want)
            && match &tx.output[want.len()..] {
                [] => true,
                [change] => self.is_change(&change.script_pubkey),
                _ => false,
            }
    }

    /// Whether `script` is the wallet's own change: the change keychain's addresses after its
    /// first, the anchor's.
    fn is_change(&self, script: &ScriptBuf) -> bool {
        matches!(
            self.wallet.derivation_of_spk(script.clone()),
            Some((KeychainKind::Internal, 1..))
        )
    }

    /// A new change address that none of `paid` is paid at.
    fn fresh_change(&mut self, paid: &[TxOut]) -> ScriptBuf {
        loop {
            let to = self
                .wallet
                .reveal_next_address(KeychainKind::Internal)
                .script_pubkey();
            if !paid.iter().any(|o| o.script == to.as_bytes()) {
                return to;
            }
        }
    }

    /// What `tx` pays outside the wallet's change, in order: the change keychain's addresses
    /// after its first, the anchor's.
    fn paid_to_others(&self, tx: &Transaction) -> Vec<TxOut> {
        tx.output
            .iter()
            .filter(|o| !self.is_change(&o.script_pubkey))
            .map(txout_out)
            .collect()
    }

    /// Signed with the hot key and finalized, refused if no node would relay it; or, for the
    /// external signer, as it is, refused if it would be too heavy once signed.
    fn finish(&mut self, mut psbt: Psbt) -> Result<Built> {
        let Some(keys) = &self.keys else {
            let inputs = psbt.unsigned_tx.input.len() as u64;
            let weight = psbt.unsigned_tx.weight().to_wu() + 2 + inputs * WPKH_WITNESS_WEIGHT;
            if weight > MAX_STANDARD_TX_WEIGHT {
                return Err(TooHeavy(psbt.unsigned_tx.input.len()).into());
            }
            return Ok(Built::Unsigned(psbt));
        };
        psbt.sign(keys, self.wallet.secp_ctx())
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
        Ok(Built::Signed(tx))
    }

    /// `tx` is on its way (or, unsigned, waits for its signer): the wallet must not spend its
    /// inputs again.
    pub fn sent(&mut self, tx: &Transaction) -> Result<()> {
        // The wallet resolves two transactions spending the same coin by the later "seen"
        // time, and a tie by txid: the one sent last must be the later, even in one second.
        let now = (hubledger::util::now_ms() / 1000).max(self.last_seen.saturating_add(1));
        self.last_seen = now;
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

    /// Q2 / B10: Inspect whether `tx` is conflicted with a confirmed transaction on
    /// the canonical chain:
    /// - `None`: no confirmed conflict found.
    /// - `Some(PaidByReplacement { .. })`: a confirmed conflicting tx paid every
    ///   expected output (same script, `>= value`), e.g. an external fee bump.
    /// - `Some(NotPaid)`: conflicted with a confirmed tx at least `PAYMENT_FINALITY`
    ///   (6) blocks deep that did NOT pay the expected outputs.
    /// - `Some(Pending)`: conflicted, but < `PAYMENT_FINALITY` blocks deep (wait).
    /// - `Some(Anchored { .. })`: it spends or makes the wallet's anchor (B9): another payment
    ///   of the hub's, which the engine's records judge.
    ///
    /// A transaction that spends the output of one in no block falls with it: what conflicts with
    /// any of those before it conflicts with it. `expected` is empty for the wallet's own
    /// transfers, which nothing can have paid in their stead.
    fn conflict_status(
        &self,
        tx: &Transaction,
        expected: &[TxOut],
        tip: u32,
    ) -> Option<crate::chain::ReplacementCheck> {
        use crate::chain::{outputs_cover_distribution, ReplacementCheck, PAYMENT_FINALITY};
        let my_txid = tx.compute_txid();
        let inputs: std::collections::HashSet<bdk_wallet::bitcoin::OutPoint> =
            tx.input.iter().map(|i| i.previous_output).collect();
        if inputs.is_empty() {
            return None;
        }
        let inherited = self.unconfirmed_ancestors_inputs(tx);
        let mut deepest_unpaid: Option<u32> = None;
        let anchor_script = self.anchor_script();
        let anchor_in = tx.input.first().map(|i| i.previous_output).filter(|_| {
            tx.output
                .first()
                .is_some_and(|o| o.script_pubkey == anchor_script)
        });
        for wtx in self.wallet.transactions() {
            if wtx.tx_node.txid == my_txid {
                continue;
            }
            let ChainPosition::Confirmed { anchor, .. } = wtx.chain_position else {
                continue;
            };
            let spends = |of: &std::collections::HashSet<bdk_wallet::bitcoin::OutPoint>| {
                let spent = &wtx.tx_node.tx.input;
                spent.iter().any(|i| of.contains(&i.previous_output))
            };
            let direct = spends(&inputs);
            if !direct && !spends(&inherited) {
                continue;
            }
            let other = &wtx.tx_node.tx;
            if other
                .output
                .iter()
                .any(|o| o.script_pubkey == anchor_script)
                || anchor_in.is_some_and(|a| other.input.iter().any(|i| i.previous_output == a))
            {
                return Some(ReplacementCheck::Anchored {
                    txid: wtx.tx_node.txid.to_byte_array(),
                    raw: serialize(&*wtx.tx_node.tx),
                    height: anchor.block_id.height,
                });
            }
            let actual: Vec<TxOut> = wtx.tx_node.tx.output.iter().map(txout_out).collect();
            // One that took the place of a transaction before it paid that one's miners, not its.
            if direct && !expected.is_empty() && outputs_cover_distribution(&actual, expected) {
                return Some(ReplacementCheck::PaidByReplacement {
                    txid: wtx.tx_node.txid.to_byte_array(),
                    raw: serialize(&*wtx.tx_node.tx),
                    height: anchor.block_id.height,
                });
            }
            let depth = tip.saturating_sub(anchor.block_id.height) + 1;
            deepest_unpaid = Some(deepest_unpaid.map_or(depth, |d| d.max(depth)));
        }
        deepest_unpaid.map(|d| {
            if d >= PAYMENT_FINALITY {
                ReplacementCheck::NotPaid
            } else {
                ReplacementCheck::Pending
            }
        })
    }

    /// The coins spent by the transactions in no block that `tx` spends an output of, and by those
    /// before them.
    fn unconfirmed_ancestors_inputs(
        &self,
        tx: &Transaction,
    ) -> std::collections::HashSet<OutPoint> {
        let mut coins = std::collections::HashSet::new();
        let mut seen = std::collections::HashSet::new();
        let mut next: Vec<Txid> = tx.input.iter().map(|i| i.previous_output.txid).collect();
        while let Some(txid) = next.pop() {
            if !seen.insert(txid) || self.is_confirmed(txid) {
                continue;
            }
            // From all the wallet was ever told of: one a block's transaction conflicts with is in
            // its view no longer.
            let Some(parent) = self.wallet.tx_graph().get_tx(txid) else {
                continue;
            };
            coins.extend(parent.input.iter().map(|i| i.previous_output));
            next.extend(parent.input.iter().map(|i| i.previous_output.txid));
        }
        coins
    }

    /// `tx`'s virtual size once signed: as it is, or, for the external signer, with what its
    /// witnesses will add.
    fn vsize_of(&self, tx: &Transaction) -> u64 {
        let signed = tx.input.iter().all(|i| !i.witness.is_empty());
        tx.vsize() as u64
            + if signed {
                0
            } else {
                (tx.input.len() as u64 * WPKH_WITNESS_WEIGHT).div_ceil(4)
            }
    }

    /// The files of transactions no longer waiting for the external signer.
    fn forget_psbts(&self, dropped: &[(String, Key32)]) {
        for (kind, txid) in dropped {
            for suffix in [".psbt", ".signed.psbt", ".raw"] {
                if let Some(path) = self.psbt_path(kind, txid, suffix) {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }

    /// What the hub keeps of a transaction it is about to record: its fee and the height.
    fn meta(&self, tx: &Transaction) -> CandidateMeta {
        let fee = self.wallet.calculate_fee(tx).ok().map(|f| f.to_sat());
        let vsize = self.vsize_of(tx);
        CandidateMeta {
            feerate_sat_vb: fee.map(|f| f as f64 / vsize.max(1) as f64),
            fee_sats: fee,
            created_height: Some(self.wallet.latest_checkpoint().height()),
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

    /// The sweep as a transaction, with what it sends and its fee, which together leave `owed`
    /// and `cold_keep_sats` whole. If that much takes too many small coins for one, or a fee
    /// more than the wallet has beside it, half as much, down to what is worth sweeping: the
    /// next round takes the rest.
    fn build_sweep(&mut self, owed: u64) -> Result<Option<(Built, u64, u64)>> {
        let Some((script, surplus)) = self.sweep(owed) else {
            return Ok(None);
        };
        let mut sats = surplus;
        // Each round asks for less than the last.
        loop {
            let out = TxOut {
                value: sats,
                script: script.clone().into_bytes(),
            };
            match self.build_any(std::slice::from_ref(&out)) {
                Ok(built) => {
                    let fee = self
                        .wallet
                        .calculate_fee(built.tx())
                        .map_err(|e| anyhow!("the sweep's fee: {e}"))?
                        .to_sat();
                    let most = surplus.saturating_sub(fee);
                    if sats <= most {
                        return Ok(Some((built, sats, fee)));
                    }
                    if most == 0 || most < self.cfg.cold_sweep_min_sats {
                        return Ok(None);
                    }
                    sats = most;
                }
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

    /// Where the PSBT of `p` goes, and where its signer answers.
    fn psbt_path(&self, kind: &str, txid: &Key32, suffix: &str) -> Option<PathBuf> {
        let id = Txid::from_byte_array(txid.0);
        Some(self.psbt_dir.as_ref()?.join(format!("{kind}-{id}{suffix}")))
    }

    /// Write `psbt` out for the external signer, whole or not at all (written aside, renamed).
    fn write_psbt(&self, kind: &str, txid: &Key32, psbt: &Psbt) -> Result<()> {
        self.write_psbt_bytes(kind, txid, &psbt.serialize())
    }

    fn write_psbt_bytes(&self, kind: &str, txid: &Key32, psbt: &[u8]) -> Result<()> {
        use std::io::Write;
        let path = self
            .psbt_path(kind, txid, ".psbt")
            .context("no wallet.psbt_dir")?;
        let tmp = path.with_extension("psbt.tmp");
        let mut f =
            std::fs::File::create(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(psbt)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &path).with_context(|| format!("writing {}", path.display()))?;
        tracing::info!(file = %path.display(), "a transaction waits for the external signer");
        Ok(())
    }

    /// The PSBT of `p`, written out again if neither it nor an answer is in `psbt_dir`: the hub
    /// recorded it and stopped before it wrote the file, or the directory was cleared.
    fn reemit(&self, p: &PendingPsbt) -> Result<()> {
        let present = [".psbt", ".signed.psbt", ".raw"].iter().any(|s| {
            self.psbt_path(&p.kind, &p.txid, s)
                .is_some_and(|path| path.exists())
        });
        if !present {
            self.write_psbt_bytes(&p.kind, &p.txid, &p.psbt)?;
        }
        Ok(())
    }

    /// The signer's answer to `p`, if it has given one: `<kind>-<txid>.signed.psbt`, or the
    /// finished transaction as `<kind>-<txid>.raw` (hex or binary).
    fn answer(&self, p: &PendingPsbt) -> Option<Answer> {
        let signed = self.psbt_path(&p.kind, &p.txid, ".signed.psbt")?;
        if let Some(a) = read_answer(signed, true) {
            return Some(a);
        }
        read_answer(self.psbt_path(&p.kind, &p.txid, ".raw")?, false)
    }

    /// The transaction the signer's answer makes of `p`, once it is checked to be the one the
    /// hub recorded: the same inputs and outputs, scripts and amounts, so the same txid. A
    /// signer that changed anything (a compromised one paying itself, a buggy one) is refused.
    fn accept(&self, p: &PendingPsbt, answer: &Answer) -> Result<Transaction> {
        let ours = Psbt::deserialize(&p.psbt).map_err(|e| anyhow!("the recorded PSBT: {e}"))?;
        let tx = match answer {
            Answer::Psbt(_, bytes) => {
                let theirs = read_psbt(bytes)?;
                if serialize(&theirs.unsigned_tx) != serialize(&ours.unsigned_tx) {
                    bail!("it is not the transaction recorded: its inputs or outputs differ");
                }
                if theirs.inputs.len() != ours.inputs.len() {
                    bail!(
                        "it has {} inputs' data for {}",
                        theirs.inputs.len(),
                        ours.inputs.len()
                    );
                }
                // Only signatures are taken from it: the rest is what the hub built.
                let mut merged = ours.clone();
                for (m, t) in merged.inputs.iter_mut().zip(theirs.inputs) {
                    m.partial_sigs.extend(t.partial_sigs);
                    if t.final_script_witness.is_some() {
                        m.final_script_witness = t.final_script_witness;
                    }
                    if t.final_script_sig.is_some() {
                        m.final_script_sig = t.final_script_sig;
                    }
                }
                let finalized = self
                    .wallet
                    .finalize_psbt(&mut merged, SignOptions::default())
                    .map_err(|e| anyhow!("finalizing: {e}"))?;
                if !finalized {
                    bail!("not fully signed");
                }
                merged.extract_tx().map_err(|e| anyhow!("{e}"))?
            }
            Answer::Raw(_, bytes) => {
                let text = std::str::from_utf8(bytes).map(str::trim).unwrap_or("");
                let raw = hex::decode(text).unwrap_or_else(|_| bytes.clone());
                deserialize::<Transaction>(&raw).map_err(|e| anyhow!("not a transaction: {e}"))?
            }
            Answer::Oversized(_) => bail!("larger than {MAX_ANSWER_BYTES} bytes"),
        };
        let recorded = &ours.unsigned_tx;
        let inputs = |t: &Transaction| -> Vec<OutPoint> {
            t.input.iter().map(|i| i.previous_output).collect()
        };
        if tx.compute_txid() != recorded.compute_txid()
            || tx.output != recorded.output
            || inputs(&tx) != inputs(recorded)
        {
            bail!("it is not the transaction recorded: its txid, inputs or outputs differ");
        }
        if tx
            .input
            .iter()
            .any(|i| i.witness.is_empty() && i.script_sig.is_empty())
        {
            bail!("not fully signed");
        }
        // Each signature checked against the coin it spends, as the hub built it.
        let prevouts: Vec<bdk_wallet::bitcoin::TxOut> = ours
            .inputs
            .iter()
            .zip(&recorded.input)
            .map(|(i, txin)| {
                i.witness_utxo.clone().or_else(|| {
                    i.non_witness_utxo
                        .as_ref()
                        .and_then(|t| t.output.get(txin.previous_output.vout as usize).cloned())
                })
            })
            .collect::<Option<_>>()
            .context("the recorded PSBT does not name the coins it spends")?;
        verify_signatures(&tx, &prevouts)?;
        Ok(tx)
    }
}

fn txout_out(o: &bdk_wallet::bitcoin::TxOut) -> TxOut {
    TxOut {
        value: o.value.to_sat(),
        script: o.script_pubkey.to_bytes(),
    }
}

/// Where `tx` paid its change: the one output left of it once each of `paid`, what it pays, is
/// taken out. An address of the wallet's own may be a miner's too, so what an output is does not
/// show by its script. An error if it pays anything else.
fn change_of(tx: &Transaction, paid: &[TxOut]) -> Result<Option<ScriptBuf>> {
    let mut left: Vec<TxOut> = tx.output.iter().map(txout_out).collect();
    for p in paid {
        let i = left
            .iter()
            .position(|o| o == p)
            .context("the transaction to replace does not pay what is recorded of it")?;
        left.remove(i);
    }
    match &left[..] {
        [] => Ok(None),
        [change] => Ok(Some(ScriptBuf::from_bytes(change.script.clone()))),
        _ => bail!("the transaction to replace pays more than is recorded of it"),
    }
}

/// Whether `paid` holds exactly `want`: the same scripts and amounts, as many times each.
fn same_outputs(paid: &[TxOut], want: &[TxOut]) -> bool {
    let key = |o: &TxOut| (o.script.clone(), o.value);
    let mut a: Vec<_> = paid.iter().map(key).collect();
    let mut b: Vec<_> = want.iter().map(key).collect();
    a.sort();
    b.sort();
    a == b
}

/// Whether anything may leave the hub now: read again before each transaction is sent and each
/// PSBT written out, since what the wallet, a relay or the node says freezes payments at any time
/// (B9). What was recorded and not sent waits in the database.
fn open(engine: &Mutex<Engine>) -> bool {
    engine.lock().unwrap().payments_open()
}

/// Tell the engine what the wallet holds, less what the hub recorded and the wallet does not show:
/// a fee bump the external signer has yet to sign takes its money from the moment it is recorded
/// until one of its payment's transactions confirms, however often the wallet is read, and after a
/// restart.
fn note(engine: &Mutex<Engine>, wallet: &HubWallet) {
    let recorded = {
        let e = engine.lock().unwrap();
        // Of each payment in no block, the transactions the hub recorded, first to newest.
        let mut all: Vec<(Key32, Vec<Vec<u8>>)> = Vec::new();
        for (origin, raw) in e.unconfirmed_wallet_txs() {
            let mut raws: Vec<Vec<u8>> = e
                .payment_candidates(&origin)
                .into_iter()
                .map(|c| c.raw)
                .collect();
            if raws.is_empty() {
                raws.push(raw);
            }
            all.push((origin, raws));
        }
        for p in e.pending_psbts() {
            match all.iter_mut().find(|(o, _)| *o == p.origin) {
                Some((_, raws)) => raws.push(p.psbt),
                None => all.push((p.origin, vec![p.psbt])),
            }
        }
        all
    };
    let unseen: u64 = recorded
        .iter()
        .map(|(_, raws)| wallet.unseen(raws))
        .fold(0, u64::saturating_add);
    let mut b = wallet.balances();
    b.spendable = b.spendable.saturating_sub(unseen);
    b.total = b.total.saturating_sub(unseen);
    engine.lock().unwrap().note_wallet(b);
}

/// Once around: read the chain, see to the transactions still unconfirmed (bumping the fees of
/// those stuck), take what the external signer signed, pay what is due, sweep what is not
/// owed. The engine's lock is held only to read and record.
pub fn cycle(engine: &Mutex<Engine>, wallet: &mut HubWallet) -> Result<()> {
    // With no new block, what was sent is still sent and what can be spent has not changed:
    // only a distribution that has come due is worth the wallet's walk over its coins.
    let new_blocks = match wallet.sync() {
        Ok(n) => n,
        Err(e) => {
            // It cannot pay until it reads the chain, as behind a pruned node, but what it
            // recorded is signed: the network should have it, as at each new block. Not before
            // what the wallet spent was held to the hub's records (B9).
            if engine.lock().unwrap().payments_open() {
                resend_recorded(engine, wallet);
            }
            return Err(e);
        }
    };
    let first = !std::mem::replace(&mut wallet.cycled, true);
    let read = new_blocks > 0 || first;
    wallet.moved |= read;
    if read {
        note(engine, wallet);
    } else {
        engine.lock().unwrap().wallet_current();
    }
    if !guard(engine, wallet)? {
        return Ok(());
    }
    let moved = std::mem::take(&mut wallet.moved);
    if moved {
        if let Err(e) = follow(engine, wallet) {
            wallet.moved = true;
            return Err(e);
        }
        // A fee bump took more of its coins.
        note(engine, wallet);
        if !open(engine) {
            return Ok(());
        }
    }
    if wallet.external() {
        take_signed(engine, wallet)?;
    }
    // An external signer signs one batch at a time: nothing new is built while it has one.
    let signing = wallet.external() && !engine.lock().unwrap().pending_psbts().is_empty();

    // One distribution in flight at a time: nothing is planned until a block has everything the
    // wallet sent before it. What it spent is read again before it is paid from.
    let waiting = !engine.lock().unwrap().unconfirmed_wallet_txs().is_empty();
    if waiting {
        let merging = engine.lock().unwrap().unconfirmed_consolidations();
        if !merging.is_empty() {
            engine.lock().unwrap().awaiting_consolidations(&merging);
        }
    }
    let plan = if signing || waiting || !guard(engine, wallet)? {
        None
    } else {
        engine.lock().unwrap().plan_distribution()
    };
    let paying = plan.is_some();
    if let Some(plan) = plan {
        pay(engine, wallet, plan)?;
    }
    if !moved && !paying {
        return Ok(());
    }

    if paying {
        note(engine, wallet);
    }

    // Without its node the hub can't credit federated blocks, so its ledger is behind.
    let (owed, ledger_current, signing, waiting) = {
        let e = engine.lock().unwrap();
        (
            e.sweep_reserve_sats(),
            e.cfg.sidecar.node_url.is_none() || e.node_live,
            wallet.external() && !e.pending_psbts().is_empty(),
            // The change of a transaction in no block yet is no coin to sweep: a fee bump, or
            // another that takes its coins, and the sweep never confirms.
            !e.unconfirmed_wallet_txs().is_empty(),
        )
    };
    if !ledger_current || signing || waiting || !open(engine) {
        return Ok(());
    }
    match wallet.build_sweep(owed) {
        Ok(None) => {}
        Ok(Some((built, sats, fee))) => {
            let txid = built.txid();
            let takes = sats.saturating_add(fee);
            let meta = wallet.meta(built.tx());
            match built {
                Built::Signed(tx) => {
                    let raw = serialize(&tx);
                    // Not recorded, not sent: nothing would follow it onto the chain. More may be
                    // owed than when it was built: the next round sees to it.
                    if !engine
                        .lock()
                        .unwrap()
                        .record_sweep(&txid, &raw, false, owed, takes, meta)
                    {
                        return Ok(());
                    }
                    wallet.sent(&tx)?;
                    note(engine, wallet);
                    if !open(engine) {
                        return Ok(());
                    }
                    if let Err(e) = wallet.broadcast(&tx) {
                        tracing::warn!(tx = %tx.compute_txid(), "broadcast: {e:#}");
                    }
                    tracing::info!(tx = %tx.compute_txid(), sats, "swept to cold storage");
                }
                Built::Unsigned(psbt) => {
                    let raw = psbt.serialize();
                    if !engine
                        .lock()
                        .unwrap()
                        .record_sweep(&txid, &raw, true, owed, takes, meta)
                    {
                        return Ok(());
                    }
                    wallet.sent(&psbt.unsigned_tx)?;
                    note(engine, wallet);
                    if !open(engine) {
                        return Ok(());
                    }
                    wallet.write_psbt("sweep", &txid, &psbt)?;
                }
            }
        }
        Err(e) => engine
            .lock()
            .unwrap()
            .alert_once(format!("cold sweep not sent: {e:#}")),
    }
    Ok(())
}

/// Hold what the wallet spent to the hub's records, and make its first anchor (B9).
/// Whether payments may be followed and made.
fn guard(engine: &Mutex<Engine>, wallet: &mut HubWallet) -> Result<bool> {
    let checkpoint = wallet.wallet.latest_checkpoint();
    let tip = (checkpoint.height(), checkpoint.hash().to_byte_array());
    let ask = {
        let mut e = engine.lock().unwrap();
        if !e.set_anchor_script(wallet.anchor_script().into_bytes()) {
            return Ok(false);
        }
        match e.guard_step(tip, Some(wallet.spendable())) {
            GuardStep::Open => return Ok(true),
            GuardStep::Scan(ask) => ask,
            _ => return Ok(false),
        }
    };
    let scan = match wallet.scan(&ask) {
        Ok(s) => s,
        Err(e) => {
            let mut g = engine.lock().unwrap();
            g.guard_blocked(format!("{e:#}"));
            g.alert_once(format!("nothing is paid until the wallet is read: {e:#}"));
            return Ok(false);
        }
    };
    let step = engine.lock().unwrap().guard_scanned(&ask, &scan);
    if step != GuardStep::MakeAnchor {
        return Ok(step == GuardStep::Open);
    }
    let built = match wallet.build_anchor() {
        Ok(b) => b,
        Err(e) => {
            engine
                .lock()
                .unwrap()
                .guard_blocked(format!("making the wallet's first anchor output: {e:#}"));
            return Ok(false);
        }
    };
    let txid = built.txid();
    let meta = wallet.meta(built.tx());
    match built {
        Built::Signed(tx) => {
            if !engine
                .lock()
                .unwrap()
                .record_anchor_init(&txid, &serialize(&tx), meta)
            {
                return Ok(false);
            }
            wallet.sent(&tx)?;
            note(engine, wallet);
            if !open(engine) {
                return Ok(false);
            }
            if let Err(e) = wallet.broadcast(&tx) {
                tracing::warn!(tx = %tx.compute_txid(), "broadcast: {e:#}");
            }
            // Sent just now: the next block is soon enough to look it up.
            wallet.moved = false;
        }
        Built::Unsigned(psbt) => {
            if !engine.lock().unwrap().record_psbt(
                &txid,
                ANCHOR_INIT,
                &txid,
                &psbt.serialize(),
                meta,
            ) {
                return Ok(false);
            }
            wallet.sent(&psbt.unsigned_tx)?;
            note(engine, wallet);
            if !open(engine) {
                return Ok(false);
            }
            wallet.write_psbt(ANCHOR_INIT, &txid, &psbt)?;
        }
    }
    Ok(true)
}

/// At a new block: first each payment confirmed and not yet final, looked up again in case a
/// reorganisation took its block ([`Engine::settle_watched`]); then each the hub recorded and no
/// block has yet. Whichever of its transactions (the first, or a fee bump) a block has is the
/// payment; else its newest is sent again, and replaced by one paying more fee once it has waited
/// `rbf_after_blocks`.
fn follow(engine: &Mutex<Engine>, wallet: &mut HubWallet) -> Result<()> {
    let tip = wallet.wallet.latest_checkpoint().height();
    let watched = engine.lock().unwrap().watched_payments();
    for (origin, key, _, height) in watched {
        let candidates = engine.lock().unwrap().payment_candidates(&origin);
        // The one it is keyed by first, if a block still has it.
        let mut confirmed: Option<(Key32, Vec<u8>, u32)> = None;
        for c in &candidates {
            let id = Txid::from_byte_array(c.txid.0);
            if let Some(h) = wallet.confirmed_height(id) {
                if c.txid == key || confirmed.is_none() {
                    confirmed = Some((c.txid, c.raw.clone(), h));
                }
            }
        }
        let dropped = engine.lock().unwrap().settle_watched(
            &origin,
            &key,
            height,
            confirmed,
            false,
            &candidates,
            tip,
        );
        wallet.forget_psbts(&dropped);
    }
    // A PSBT the external signer signed and sent itself, and a block has: it is the payment, a
    // fee bump of one included, whatever the hub had signed. Recorded as such before what a block
    // has of the others is looked at, or the payment it settled would look replaced by a stranger.
    let sent_by_signer = engine.lock().unwrap().pending_psbts();
    for p in sent_by_signer {
        let Some(height) = wallet.confirmed_height(Txid::from_byte_array(p.txid.0)) else {
            continue;
        };
        let Some((raw, _)) = wallet.known_tx(&p.txid.0) else {
            continue;
        };
        let dropped = engine
            .lock()
            .unwrap()
            .psbt_confirmed(&p, &raw, height)
            .context("recording what the external signer sent")?;
        wallet.forget_psbts(&dropped);
    }
    let pending = engine.lock().unwrap().unconfirmed_wallet_txs();
    let psbts = engine.lock().unwrap().pending_psbts();
    // A transaction waiting for its signer holds its coins, after a restart too.
    for p in psbts.iter().filter(|p| p.kind != "bump") {
        if let Ok(psbt) = Psbt::deserialize(&p.psbt) {
            if !wallet.is_confirmed(psbt.unsigned_tx.compute_txid()) {
                wallet.sent(&psbt.unsigned_tx)?;
            }
        }
    }
    let mut txs: Vec<(Key32, Transaction, Vec<Candidate>)> = Vec::new();
    for (origin, raw) in pending {
        let tx: Transaction = deserialize(&raw).context("a recorded wallet transaction")?;
        let candidates = engine.lock().unwrap().payment_candidates(&origin);
        // Which of them a block has: the first is the payment until a bump is recorded.
        let mut ids: Vec<(Key32, Vec<u8>)> =
            candidates.iter().map(|c| (c.txid, c.raw.clone())).collect();
        if ids.is_empty() {
            ids.push((origin, raw.clone()));
        }
        let mined = ids.iter().find_map(|(id, raw)| {
            let txid = Txid::from_byte_array(id.0);
            wallet.confirmed_height(txid).map(|h| (*id, raw.clone(), h))
        });
        if let Some((winner, raw, height)) = mined {
            let dropped = engine
                .lock()
                .unwrap()
                .payment_confirmed(&origin, &winner, &raw, height);
            wallet.forget_psbts(&dropped);
            continue;
        }
        // Q2 / B10: Inspect confirmed on-chain conflicts for all candidates of this payment.
        // - If any confirmed conflicting tx paid every expected output (e.g. an external
        //   fee bump), record it as the payment (no double-payment!).
        // - Only if every candidate is confirmed-conflicted at >= PAYMENT_FINALITY (6)
        //   blocks deep without paying the expected outputs, close & re-credit miners.
        let (payouts, judged) = {
            let e = engine.lock().unwrap();
            let payouts = e.distribution_txouts(&origin);
            // A transfer of the wallet's own pays no miner. A distribution whose outputs are not
            // known cannot be told from one that was paid another way: it is not judged.
            let transfer = || {
                let kind = e.store.wallet_tx_kind(&origin);
                matches!(kind, Ok(Some(k)) if k != "distribution")
            };
            let judged = !payouts.is_empty() || transfer();
            (payouts, judged)
        };
        let statuses: Vec<Option<crate::chain::ReplacementCheck>> = ids
            .iter()
            .map(|(_, raw)| {
                deserialize::<Transaction>(raw)
                    .ok()
                    .filter(|_| judged)
                    .and_then(|t| wallet.conflict_status(&t, &payouts, tip))
            })
            .collect();
        if let Some(crate::chain::ReplacementCheck::PaidByReplacement {
            txid: winner,
            raw,
            height,
        }) = statuses
            .iter()
            .flatten()
            .find(|s| matches!(s, crate::chain::ReplacementCheck::PaidByReplacement { .. }))
        {
            let winner_key = Key32(*winner);
            let dropped = {
                let mut e = engine.lock().unwrap();
                if !e.record_replacement(&origin, &winner_key, raw) {
                    bail!("a payment's replacement was not recorded");
                }
                e.payment_confirmed(&origin, &winner_key, raw, *height)
            };
            wallet.forget_psbts(&dropped);
            continue;
        }
        // One that takes a coin of a fee bump alone leaves the first as good as it was.
        let conflicted = !statuses.is_empty() && statuses.iter().all(Option::is_some);
        if let Some((by, by_raw, height)) = statuses.iter().flatten().find_map(|s| match s {
            crate::chain::ReplacementCheck::Anchored { txid, raw, height } if conflicted => {
                Some((*txid, raw, *height))
            }
            _ => None,
        }) {
            let dropped =
                engine
                    .lock()
                    .unwrap()
                    .anchored_conflict(&origin, &Key32(by), by_raw, height, tip);
            if let Some(dropped) = dropped {
                wallet.forget_psbts(&dropped);
            }
            if engine.lock().unwrap().payments_frozen().is_some() {
                return Ok(());
            }
            continue;
        }
        let all_not_paid = !statuses.is_empty()
            && statuses
                .iter()
                .all(|s| matches!(s, Some(crate::chain::ReplacementCheck::NotPaid)));
        if all_not_paid {
            let dropped = engine.lock().unwrap().recredit_replaced_payment(&origin);
            wallet.forget_psbts(&dropped);
            continue;
        }
        if conflicted {
            // Conflict confirmed < PAYMENT_FINALITY blocks deep: wait before re-crediting
            // and do not spam broadcasts or bumps.
            continue;
        }
        if !open(engine) {
            return Ok(());
        }
        wallet.sent(&tx)?;
        if let Err(e) = wallet.broadcast(&tx) {
            tracing::warn!(tx = %tx.compute_txid(), "broadcast: {e:#}");
        }
        txs.push((origin, tx, candidates));
    }
    if wallet.external() && !engine.lock().unwrap().pending_psbts().is_empty() {
        return Ok(());
    }
    for (origin, tx, candidates) in &txs {
        // A later payment spending its change would be evicted with it. That one is bumped
        // instead: a child paying more raises the package's fee rate, which is what miners take
        // (Bitcoin Core selects by ancestor fee rate). Only a leaf is replaced.
        let id = tx.compute_txid();
        let spent_by_another = txs
            .iter()
            .any(|(o, t, _)| o != origin && t.input.iter().any(|i| i.previous_output.txid == id));
        if spent_by_another {
            continue;
        }
        if bump(engine, wallet, origin, tx, candidates, tip)? && wallet.external() {
            // One PSBT at a time.
            break;
        }
    }
    Ok(())
}

/// Replace `tx`, the newest transaction of the payment `origin`, if it has waited long enough
/// ([`rbf_next_feerate`]): recorded before it is sent, or written out for the external signer.
/// It pays at least the old fee plus 1 sat/vB of its own size (BIP-125 rule 4), its rate raised
/// to that if a smaller transaction would not. Whether it made one.
fn bump(
    engine: &Mutex<Engine>,
    wallet: &mut HubWallet,
    origin: &Key32,
    tx: &Transaction,
    candidates: &[Candidate],
    tip: u32,
) -> Result<bool> {
    if !open(engine) {
        return Ok(false);
    }
    // One recorded before the hub kept its fee rate and fee is not bumped.
    let Some(newest) = candidates.last() else {
        return Ok(false);
    };
    let (Some(rate), Some(height), Some(prev_fee)) = (
        newest.meta.feerate_sat_vb,
        newest.meta.created_height,
        newest.meta.fee_sats,
    ) else {
        return Ok(false);
    };
    let Some(mut next) = rbf_next_feerate(&wallet.cfg, rate, height, tip) else {
        return Ok(false);
    };
    let kind = newest.kind.clone();
    let payouts = engine.lock().unwrap().distribution_txouts(origin);
    let shown = Txid::from_byte_array(origin.0);
    let mut made = None;
    for _ in 0..3 {
        let built = match wallet.build_bump(tx, &kind, next, &payouts) {
            Ok(b) => b,
            Err(e) => {
                engine.lock().unwrap().alert_once(format!(
                    "{kind} {shown} is in no block {} blocks after it was sent, and its fee bump \
                     to {next} sat/vB was not made: {e:#}",
                    tip.saturating_sub(height)
                ));
                return Ok(false);
            }
        };
        let meta = wallet.meta(built.tx());
        let vsize = wallet.vsize_of(built.tx());
        let fee = meta.fee_sats.context("the fee bump's fee is not known")?;
        if pays_for_replacement(prev_fee, fee, vsize) {
            made = Some((built, meta));
            break;
        }
        // Smaller than what it replaces (its change dropped, say): the rate that pays for it.
        match crate::chain::rule4_retry_rate(prev_fee, vsize, next, wallet.cfg.max_feerate_sat_vb) {
            Some(rate) => next = rate,
            None => break,
        }
    }
    let Some((built, mut meta)) = made else {
        engine.lock().unwrap().alert_once(format!(
            "{kind} {shown}: no fee bump under max_feerate_sat_vb pays the {prev_fee} sats it \
             replaces and 1 sat/vB of its own size more"
        ));
        return Ok(false);
    };
    let txid = built.txid();
    meta.created_height = Some(tip);
    let more = meta.fee_sats.unwrap_or(0).saturating_sub(prev_fee);
    let spendable = wallet.spendable();
    let (raw, psbt) = match &built {
        Built::Signed(new) => (serialize(new), false),
        Built::Unsigned(psbt) => (psbt.serialize(), true),
    };
    // What a sweep's fee bump adds is taken from what is kept for fees, never from what is owed.
    if !engine
        .lock()
        .unwrap()
        .record_fee_bump(origin, &kind, &txid, &raw, psbt, spendable, more, meta)
    {
        return Ok(false);
    }
    match built {
        Built::Signed(new) => {
            wallet.sent(&new)?;
            if !open(engine) {
                return Ok(true);
            }
            match wallet.broadcast(&new) {
                Ok(()) => {
                    tracing::info!(origin = %shown, tx = %new.compute_txid(), feerate = next, "{kind} fee bumped")
                }
                Err(e) => tracing::warn!(tx = %new.compute_txid(), "broadcast: {e:#}"),
            }
        }
        Built::Unsigned(psbt) => {
            if !open(engine) {
                return Ok(true);
            }
            wallet.write_psbt("bump", &txid, &psbt)?;
        }
    }
    Ok(true)
}

/// What the external signer signed: checked against what the hub recorded, recorded as
/// signed, then sent. An answer that is not the recorded transaction is refused, alerted, and
/// set aside as `.rejected`; the PSBT still waits for a good one. A PSBT whose file is gone (the
/// hub stopped between recording it and writing it, or the directory was cleared) is written
/// out again. A bump answered after its payment confirmed is dropped, files and all.
fn take_signed(engine: &Mutex<Engine>, wallet: &mut HubWallet) -> Result<()> {
    let pending = engine.lock().unwrap().pending_psbts();
    for p in pending {
        if !open(engine) {
            return Ok(());
        }
        if let Err(e) = wallet.reemit(&p) {
            tracing::warn!(tx = %Txid::from_byte_array(p.txid.0), "writing a PSBT out again: {e:#}");
        }
        let Some(answer) = wallet.answer(&p) else {
            continue;
        };
        let shown = Txid::from_byte_array(p.txid.0);
        let answered = answer.path().to_path_buf();
        let tx = match wallet.accept(&p, &answer) {
            Ok(tx) => tx,
            Err(e) => {
                engine.lock().unwrap().alert(format!(
                    "the external signer's answer for {} {shown} ({}) was refused: {e:#}",
                    p.kind,
                    answered.display()
                ));
                let aside = answered.with_extension("rejected");
                if let Err(e) = std::fs::rename(&answered, &aside) {
                    tracing::warn!("setting aside {}: {e}", answered.display());
                }
                continue;
            }
        };
        // Its wait for a fee bump starts when it is sent, however long the signer took.
        let mut p = p;
        p.meta.created_height = Some(wallet.wallet.latest_checkpoint().height());
        match engine.lock().unwrap().finish_psbt(&p, &serialize(&tx)) {
            None => return Ok(()),
            Some(false) => {
                tracing::info!(tx = %shown, "a fee bump signed after its payment confirmed: dropped");
                wallet.forget_psbts(&[(p.kind.clone(), p.txid)]);
                continue;
            }
            Some(true) => {}
        }
        wallet.sent(&tx)?;
        if open(engine) {
            match wallet.broadcast(&tx) {
                Ok(()) => {
                    tracing::info!(tx = %shown, kind = %p.kind, "signed by the external signer, and sent")
                }
                Err(e) => tracing::warn!(tx = %shown, "broadcast: {e:#}"),
            }
        }
        wallet.forget_psbts(&[(p.kind.clone(), p.txid)]);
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
                if !open(engine) {
                    return;
                }
                if let Err(e) = wallet.broadcast(&tx) {
                    tracing::warn!(tx = %id, "broadcast: {e:#}");
                }
            }
            Err(e) => tracing::warn!(tx = %id, "a recorded wallet transaction: {e:#}"),
        }
    }
}

/// Pay the first `max_outputs_per_tx` payouts of `plan`, spending the anchor: the rest is
/// planned again once a block has this one (B9). Nothing else of the wallet's is in flight, so
/// it spends no unconfirmed coin, which a fee bump could take from under it. If one transaction
/// cannot spend the coins it needs, they are merged first; or say why it cannot be paid.
fn pay(engine: &Mutex<Engine>, wallet: &mut HubWallet, plan: DistributionPlan) -> Result<()> {
    let sats = plan.sats();
    let (chunk, count) = plan.first(wallet.cfg.max_outputs_per_tx);
    let Some((anchor, _)) = engine.lock().unwrap().anchor_spend() else {
        return Ok(());
    };
    let anchor = OutPoint::new(Txid::from_byte_array(anchor.txid), anchor.vout);
    match wallet.build_distribution(&chunk.txouts, anchor) {
        Ok(built) => {
            engine.lock().unwrap().distribution_resumed();
            send_distribution(engine, wallet, chunk, built)?;
            Ok(())
        }
        Err(e) if e.is::<TooHeavy>() => consolidate(engine, wallet, sats, e),
        Err(e) => {
            let part = if count > 1 {
                format!(" (the first of {count} transactions)")
            } else {
                String::new()
            };
            let msg = format!("distribution not sent{part}: {e:#}");
            engine.lock().unwrap().distribution_failing(msg);
            Ok(())
        }
    }
}

/// Why coins are not to be merged for `fees` sats, if they are not: a merge pays no miner, so its
/// fee comes out of what is the hub's own, never out of what it owes. While the balance has not
/// been read, nobody knows whose it is, and nothing is merged.
pub(crate) fn merge_takes_what_is_owed(e: &Engine, fees: u64) -> Option<anyhow::Error> {
    let Some(spendable) = e.wallet_spendable() else {
        return Some(anyhow!(
            "merging the coins costs {fees} sats, and what the wallet can spend has not been read"
        ));
    };
    let owed = e.sweep_reserve_sats();
    (spendable < owed.saturating_add(fees)).then(|| {
        anyhow!(
            "merging the coins costs {fees} sats, and the hub owes {owed} of the {spendable} the \
             wallet can spend"
        )
    })
}

/// The coins a distribution of `sats` needs, merged first ([`HubWallet::build_consolidations`]).
fn consolidate(
    engine: &Mutex<Engine>,
    wallet: &mut HubWallet,
    sats: u64,
    why: anyhow::Error,
) -> Result<()> {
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
    let coins = merges.iter().map(|(_, n)| n).sum();
    let fees: u64 = merges
        .iter()
        .filter_map(|(b, _)| wallet.meta(b.tx()).fee_sats)
        .fold(0, u64::saturating_add);
    {
        let mut e = engine.lock().unwrap();
        if let Some(short) = merge_takes_what_is_owed(&e, fees) {
            e.cannot_consolidate(&why, Some(&short));
            return Ok(());
        }
    }
    let txids: Vec<Key32> = merges.iter().map(|(b, _)| b.txid()).collect();
    if wallet.external() {
        for (built, _) in &merges {
            let Built::Unsigned(psbt) = built else {
                continue;
            };
            let txid = built.txid();
            let meta = wallet.meta(built.tx());
            let kept = engine.lock().unwrap().record_psbt(
                &txid,
                "consolidation",
                &txid,
                &psbt.serialize(),
                meta,
            );
            if !kept {
                return Ok(());
            }
            wallet.sent(&psbt.unsigned_tx)?;
            if !open(engine) {
                return Ok(());
            }
            wallet.write_psbt("consolidation", &txid, psbt)?;
        }
    } else {
        let raws: Vec<(Key32, Vec<u8>, CandidateMeta)> = merges
            .iter()
            .map(|(b, _)| (b.txid(), serialize(b.tx()), wallet.meta(b.tx())))
            .collect();
        let rows: Vec<(Key32, &[u8], Option<CandidateMeta>)> = raws
            .iter()
            .map(|(t, r, m)| (*t, &r[..], Some(*m)))
            .collect();
        // Not recorded, not sent: nothing would follow them onto the chain.
        if !engine.lock().unwrap().record_consolidations(&rows) {
            return Ok(());
        }
        for (built, _) in &merges {
            let tx = built.tx();
            wallet.sent(tx)?;
            if !open(engine) {
                continue;
            }
            if let Err(e) = wallet.broadcast(tx) {
                tracing::warn!(tx = %tx.compute_txid(), "broadcast: {e:#}");
            }
        }
    }
    engine
        .lock()
        .unwrap()
        .consolidations_sent(sats, coins, &txids);
    Ok(())
}

/// Record a distribution and send it; or, for the external signer, record it and write out
/// its PSBT. Whether it was recorded.
fn send_distribution(
    engine: &Mutex<Engine>,
    wallet: &mut HubWallet,
    plan: DistributionPlan,
    built: Built,
) -> Result<bool> {
    let txid = built.txid();
    let meta = wallet.meta(built.tx());
    match built {
        Built::Signed(tx) => {
            let recorded =
                engine
                    .lock()
                    .unwrap()
                    .apply_distribution(plan, txid, &serialize(&tx), meta);
            // Not recorded, not sent: the ledger still owes it, and a restart would pay it again.
            if !recorded {
                return Ok(false);
            }
            wallet.sent(&tx)?;
            if !open(engine) {
                return Ok(true);
            }
            match wallet.broadcast(&tx) {
                Ok(()) => tracing::info!(tx = %tx.compute_txid(), "distribution sent"),
                Err(e) => tracing::warn!(tx = %tx.compute_txid(), "broadcast: {e:#}"),
            }
        }
        Built::Unsigned(psbt) => {
            let recorded =
                engine
                    .lock()
                    .unwrap()
                    .apply_psbt_distribution(plan, txid, &psbt.serialize(), meta);
            if !recorded {
                return Ok(false);
            }
            wallet.sent(&psbt.unsigned_tx)?;
            if !open(engine) {
                return Ok(true);
            }
            wallet.write_psbt("distribution", &txid, &psbt)?;
        }
    }
    Ok(true)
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
        /// How many more times `block_hash` fails.
        fail_hashes: AtomicU64,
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
        fn mempool_spends(&self, coins: &[OutPoint]) -> Result<Vec<(OutPoint, Txid)>> {
            let blocks = self.blocks.lock().unwrap();
            let mined = |t: &Transaction| blocks.iter().any(|b| b.txdata.contains(t));
            Ok(self
                .sent
                .lock()
                .unwrap()
                .iter()
                .filter(|t| !mined(t))
                .flat_map(|t| {
                    let id = t.compute_txid();
                    t.input.iter().map(move |i| (i.previous_output, id))
                })
                .filter(|(o, _)| coins.contains(o))
                .collect())
        }
        fn paying(&self, script: &ScriptBuf) -> Result<Vec<Txid>> {
            let blocks = self.blocks.lock().unwrap();
            Ok(blocks
                .iter()
                .flat_map(|b| &b.txdata)
                .filter(|t| t.output.iter().any(|o| o.script_pubkey == *script))
                .map(|t| t.compute_txid())
                .collect())
        }
        fn tip(&self) -> Result<u32> {
            Ok(self.blocks.lock().unwrap().len() as u32 - 1)
        }
        fn syncing(&self) -> Result<bool> {
            Ok(self.syncing.load(Ordering::Relaxed))
        }
        fn block_hash(&self, height: u32) -> Result<BlockHash> {
            let fails = &self.fail_hashes;
            let less = |n: u64| n.checked_sub(1);
            if fails
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, less)
                .is_ok()
            {
                bail!("connection refused");
            }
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
            std::fs::write(
                &descriptor_file,
                format!("# hub\n{}\n{}\n", *external, *change),
            )
            .unwrap();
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

    /// A node that does not answer has not left a block: the wallet reads nothing again for it,
    /// and goes on from where it was once the node answers. One whose chain is shorter now has.
    #[test]
    fn a_node_that_does_not_answer_is_no_reorganisation() {
        let f = Fixture::new("no-answer");
        let mut w = f.wallet();
        f.node.mine(&f.payout, 5_000_000_000, vec![]);
        f.node.mine_many(30, &ScriptBuf::new(), 0);
        w.sync().unwrap();
        for failures in [1, 10, 31] {
            f.node.mine_many(1, &ScriptBuf::new(), 0);
            let before = f.node.reads.load(Ordering::Relaxed);
            f.node.fail_hashes.store(failures, Ordering::Relaxed);
            let err = w.sync().unwrap_err();
            assert!(format!("{err:#}").contains("refused"), "{err:#}");
            assert_eq!(f.node.reads.load(Ordering::Relaxed), before);
            f.node.fail_hashes.store(0, Ordering::Relaxed);
            assert_eq!(w.sync().unwrap(), 1, "{failures} failures");
        }
        f.node.rewind(5);
        f.node
            .mine_many(2, &ScriptBuf::from_bytes(out(8, 0).script), 1);
        assert_eq!(w.sync().unwrap(), 2);
        assert_eq!(w.total(), 5_000_000_000);
    }

    /// A miner may name any script, one of the wallet's change addresses among them: anyone reads
    /// those off the chain. A fee bump pays it as it pays the others, to the satoshi, and what is
    /// left over goes to the change, not to it.
    #[test]
    fn a_fee_bump_pays_a_miner_at_a_change_address() {
        for index in [1, 5] {
            for with_change in [true, false] {
                let f = Fixture::new(&format!("bump-change-{index}-{with_change}"));
                let mut w = f.wallet();
                f.node.mine(&f.payout, 1_000_000, vec![]);
                f.node.mine(&f.payout, 5_000_000, vec![]);
                f.node.mine_many(100, &ScriptBuf::new(), 0);
                w.sync().unwrap();
                *f.node.fee.lock().unwrap() = Some(2.0);
                let theirs = w.wallet.peek_address(KeychainKind::Internal, index);
                let outs = [
                    TxOut {
                        value: 300_000,
                        script: theirs.script_pubkey().into_bytes(),
                    },
                    // Without change, the coin is spent to the last few satoshis.
                    out(2, if with_change { 400_000 } else { 699_600 }),
                ];
                let what = format!("change address {index}, change: {with_change}");
                let mut last = w.build(&outs).unwrap();
                assert_eq!(last.output.len(), 2 + with_change as usize, "{what}");
                w.sent(&last).unwrap();
                for rate in [20.0, 60.0] {
                    let bump = w
                        .build_bump(&last, "distribution", rate, &outs)
                        .unwrap_or_else(|e| panic!("{what}: {e:#}"));
                    let tx = bump.tx().clone();
                    for (o, want) in tx.output.iter().zip(&outs) {
                        assert_eq!(o.value.to_sat(), want.value, "{what}");
                        assert_eq!(o.script_pubkey.as_bytes(), &want.script[..], "{what}");
                    }
                    assert_eq!(tx.output.len(), 3, "{what}: the change is one output");
                    assert!(w.wallet.is_mine(tx.output[2].script_pubkey.clone()));
                    let fee = w.wallet.calculate_fee(&tx).unwrap().to_sat();
                    let vsize = tx.vsize() as u64;
                    assert!(fee <= vsize * (rate as u64 + 1), "{what}: {fee} sats");
                    w.sent(&tx).unwrap();
                    last = tx;
                }
            }
        }
    }

    /// The anchor's address is on the chain for anyone to name as theirs. A distribution that pays
    /// there still makes the hub's anchor at output 0, pays the miner beside it, to the satoshi,
    /// and is bumped as any other; one that does not keep the anchor is refused.
    #[test]
    fn a_distribution_pays_a_miner_at_the_anchors_own_address() {
        for value in [ANCHOR_SATS, 300_000] {
            let f = Fixture::new(&format!("anchor-miner-{value}"));
            let mut w = f.wallet();
            f.node.mine(&f.payout, 1_000_000, vec![]);
            f.node.mine(&f.payout, 5_000_000, vec![]);
            f.node.mine_many(100, &ScriptBuf::new(), 0);
            w.sync().unwrap();
            *f.node.fee.lock().unwrap() = Some(2.0);
            let init = w.build_anchor().unwrap().tx().clone();
            f.node.mine(&ScriptBuf::new(), 0, vec![init.clone()]);
            w.sync().unwrap();
            let anchor = OutPoint::new(init.compute_txid(), 0);

            let theirs = TxOut {
                value,
                script: w.anchor_script().into_bytes(),
            };
            let outs = [out(1, 200_000), theirs.clone(), out(2, 100_000)];
            let mut last = w.build_distribution(&outs, anchor).unwrap().tx().clone();
            let pays = |tx: &Transaction| {
                let got: Vec<TxOut> = tx.output.iter().map(txout_out).collect();
                assert_eq!(got[0].value, ANCHOR_SATS);
                assert_eq!(got[0].script, theirs.script);
                assert_eq!(got[1..4], outs);
                assert_eq!(got.len(), 5, "and the change");
                assert_ne!(got[4].script, theirs.script);
                assert_eq!(tx.input[0].previous_output, anchor);
            };
            pays(&last);
            w.sent(&last).unwrap();
            for rate in [20.0, 60.0] {
                last = (w.build_bump(&last, "distribution", rate, &outs).unwrap())
                    .tx()
                    .clone();
                pays(&last);
                w.sent(&last).unwrap();
            }

            w.keeps_anchor(&last, anchor, &outs).unwrap();
            let other = OutPoint::new(init.compute_txid(), 1);
            assert!(w.keeps_anchor(&last, other, &outs).is_err(), "not spent");
            assert!(w.keeps_anchor(&last, anchor, &outs[..2]).is_err());
            let broken = |change: &dyn Fn(&mut Transaction)| {
                let mut tx = last.clone();
                change(&mut tx);
                w.keeps_anchor(&tx, anchor, &outs).is_err()
            };
            assert!(broken(
                &|tx| tx.output[0].value = Amount::from_sat(ANCHOR_SATS + 1)
            ));
            assert!(broken(&|tx| tx.output.swap(0, 1)), "not made first");
            assert!(broken(&|tx| {
                tx.output.remove(0);
            }));
            assert!(broken(&|tx| tx.output[4].script_pubkey = w.anchor_script()));
            assert!(broken(&|tx| tx.output.push(tx.output[4].clone())));
            assert!(broken(&|tx| tx.output.clear()));
        }
    }

    /// A sweep, a coin merge and a first anchor pay no miner, and lose their coins as a payment
    /// does: to a transaction in a block, or with the one whose change they spend.
    #[test]
    fn a_transaction_that_pays_no_miner_is_judged_too() {
        use crate::chain::ReplacementCheck;
        let f = Fixture::new("no-miner");
        let mut w = f.wallet();
        f.node.mine(&f.payout, 5_000_000, vec![]);
        f.node.mine_many(100, &ScriptBuf::new(), 0);
        w.sync().unwrap();
        let rival = w.build(&[out(8, 2_000_000)]).unwrap();
        let sweep = w.build(&[out(9, 1_000_000)]).unwrap();
        w.sent(&sweep).unwrap();
        let child = w.build(&[out(9, 500_000)]).unwrap();
        assert_eq!(child.input[0].previous_output.txid, sweep.compute_txid());
        w.sent(&child).unwrap();
        let status =
            |w: &HubWallet, tx: &Transaction| w.conflict_status(tx, &[], f.node.tip().unwrap());
        assert_eq!(status(&w, &sweep), None);
        assert_eq!(status(&w, &child), None);
        f.node.mine(&ScriptBuf::new(), 0, vec![rival]);
        for depth in 1..=6 {
            w.sync().unwrap();
            let want = if depth < 6 {
                ReplacementCheck::Pending
            } else {
                ReplacementCheck::NotPaid
            };
            assert_eq!(status(&w, &sweep), Some(want.clone()), "{depth} deep");
            assert_eq!(status(&w, &child), Some(want), "its child, {depth} deep");
            f.node.mine(&ScriptBuf::new(), 0, vec![]);
        }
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
        let (built, sats, fee) = w.build_sweep(0).unwrap().unwrap();
        let tx = built.tx();
        assert!(tx.weight().to_wu() <= MAX_STANDARD_TX_WEIGHT);
        assert!(sats + fee < coins * 100_000 - 10_000, "swept {sats}");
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

    /// A sweep's fee comes out of what is swept: what is owed and what is kept for fees are
    /// there after it, to the satoshi.
    #[test]
    fn a_sweeps_fee_is_not_taken_from_what_is_kept() {
        let mut f = Fixture::new("sweep-fee");
        f.cfg.cold_sweep_address =
            Some(hubledger::btc::script_to_address(&out(9, 0).script, "regtest").unwrap());
        f.cfg.cold_keep_sats = 10_000;
        f.cfg.cold_sweep_min_sats = 1_000;
        let elsewhere = ScriptBuf::from_bytes(out(8, 0).script);
        let mut w = f.wallet();
        f.node.mine(&f.payout, 5_000_000, vec![]);
        f.node.mine_many(100 + SWEEP_AFTER_MATURITY, &elsewhere, 1);
        w.sync().unwrap();
        // A fee of more than what is kept.
        *f.node.fee.lock().unwrap() = Some(f.cfg.max_fee_sat_vb.min(150.0));
        let owed = 3_000_000;
        let (built, sats, fee) = w.build_sweep(owed).unwrap().unwrap();
        assert!(fee > f.cfg.cold_keep_sats, "{fee}");
        assert_eq!(sats + fee, 5_000_000 - owed - f.cfg.cold_keep_sats);
        w.sent(built.tx()).unwrap();
        assert_eq!(w.spendable(), owed + f.cfg.cold_keep_sats);
        // What the fee leaves is not worth sweeping: it waits for more.
        f.node.mine(&ScriptBuf::new(), 0, vec![built.tx().clone()]);
        w.sync().unwrap();
        assert!(w.sweep(owed - 2_000).is_some());
        assert!(w.build_sweep(owed - 2_000).unwrap().is_none());
    }

    /// The copy a dry run opens is in a directory of its own. One of that name that is there
    /// already is not the dry run's to remove.
    #[test]
    fn a_dry_run_removes_no_directory_it_did_not_make() {
        let f = Fixture::new("dry-run");
        drop(f.wallet());
        let state = f.cfg.state_file.clone().unwrap();
        let dir = PathBuf::from(format!("{state}.dry-run-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("kept"), "an operator's").unwrap();
        let open = || {
            let node = f.node.clone();
            HubWallet::open_inspect(&f.cfg, "regtest", f.payout.as_bytes(), None, node)
        };
        assert!(open().is_err());
        assert_eq!(std::fs::read(dir.join("kept")).unwrap(), b"an operator's");
        std::fs::remove_dir_all(&dir).unwrap();
        let seen = open().unwrap();
        assert!(dir.exists());
        drop(seen);
        assert!(!dir.exists());
    }
}
