//! What the engine needs from a Bitcoin node: templates, the tip, block
//! submission, (mode A) signing a batched payment and sending it, and for the upstream
//! path's FPPS accounting (TDR 06 §5.7) block headers, `getblockstats` and
//! the payments the pool makes to the hub.

use hubledger::btc::{BlockTx, TxOut};
use hubledger::fpps::{BlockFacts, BlockSource, DayRate};
use hubledger::Hash32;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone)]
pub struct Template {
    pub height: u32,
    /// Internal byte order.
    pub prev_hash: Hash32,
    pub version: u32,
    pub bits: u32,
    pub curtime: u32,
    pub mintime: u32,
    pub coinbase_value: u64,
    /// Non-coinbase transactions, in block order: txids and wtxids (internal
    /// byte order; GBT's `txid` and `hash`) and the raw transactions with
    /// their witnesses (GBT's `data`). An SV2 declaration names every wtxid
    /// and answers `ProvideMissingTransactions` with the raw transactions
    /// (TDR 06a §4.4).
    pub txids: Vec<Hash32>,
    pub wtxids: Vec<Hash32>,
    pub txs: Vec<Vec<u8>>,
    /// The BIP-141 witness commitment output script: GBT's
    /// `default_witness_commitment`, or computed from `wtxids` when the node
    /// gives none ([`witness_commitment_script`]). Templates from the hub's
    /// node always carry one: an SV2 declared coinbase is SegWit-serialized,
    /// so its block needs one (TDR 06a §0 item 2). `None` only for the node
    /// link's jobs, which carry no transactions.
    pub witness_commitment: Option<Vec<u8>>,
}

/// The witness commitment output script (`OP_RETURN aa21a9ed || commitment`)
/// of a block whose non-coinbase transactions have these wtxids, with the
/// 32-zero-byte witness reserved value that the hub's coinbases carry.
pub fn witness_commitment_script(wtxids: &[Hash32]) -> Vec<u8> {
    sv2_link::coinbase::witness_commitment_script(&sv2_link::coinbase::witness_commitment(wtxids))
}

/// A transaction's txid and outputs from its network serialization, if it is one.
pub fn tx_of(raw: &[u8]) -> Option<BlockTx> {
    // The block parser reads the transaction, witness and all, as a block's only one.
    let mut block = vec![0u8; 80];
    block.push(1);
    block.extend_from_slice(raw);
    let (_, txs) = hubledger::btc::parse_block(&block).ok()?;
    txs.into_iter().next()
}

/// A transaction output's place: its txid (internal byte order) and index. Written as
/// explorers show it, `txid:vout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OutPoint {
    pub txid: Hash32,
    pub vout: u32,
}

impl std::fmt::Display for OutPoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}",
            hubledger::btc::display_hex(&self.txid),
            self.vout
        )
    }
}

impl OutPoint {
    pub fn parse(s: &str) -> Option<Self> {
        let (txid, vout) = s.split_once(':')?;
        Some(OutPoint {
            txid: hubledger::btc::from_display_hex(txid).ok()?,
            vout: vout.parse().ok()?,
        })
    }
}

/// What the wallet's anchor output holds. Every distribution spends the one the last made and
/// makes the next, so that no two of them, whatever database they were made from, can both
/// confirm (B9).
pub const ANCHOR_SATS: u64 = 1_000;

/// Which outputs of `raw` are the anchor: [`ANCHOR_SATS`] to `script`.
pub fn anchor_outputs(raw: &[u8], script: &[u8]) -> Vec<u32> {
    tx_of(raw)
        .into_iter()
        .flat_map(|t| t.outputs.into_iter().enumerate())
        .filter(|(_, o)| o.value == ANCHOR_SATS && o.script == script)
        .map(|(i, _)| i as u32)
        .collect()
}

fn read_compact(b: &[u8], at: &mut usize) -> Option<u64> {
    let first = *b.get(*at)?;
    *at += 1;
    let n = match first {
        0xfd => 2,
        0xfe => 4,
        0xff => 8,
        v => return Some(u64::from(v)),
    };
    let bytes = b.get(*at..at.checked_add(n)?)?;
    *at += n;
    let mut v = [0u8; 8];
    v[..n].copy_from_slice(bytes);
    Some(u64::from_le_bytes(v))
}

/// The outputs a serialized transaction spends, in order; `None` if it is not one.
pub fn tx_inputs(raw: &[u8]) -> Option<Vec<OutPoint>> {
    let mut at = 4;
    // The segwit marker and flag, where a legacy transaction has its input count.
    if raw.get(4) == Some(&0) && raw.get(5) == Some(&1) {
        at = 6;
    }
    let n = read_compact(raw, &mut at)?;
    // An input is 41 bytes or more.
    if n > (raw.len() / 41) as u64 {
        return None;
    }
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let o = raw.get(at..at + 36)?;
        out.push(OutPoint {
            txid: o[..32].try_into().ok()?,
            vout: u32::from_le_bytes(o[32..].try_into().ok()?),
        });
        at += 36;
        let script = usize::try_from(read_compact(raw, &mut at)?).ok()?;
        at = at.checked_add(script)?.checked_add(4)?;
        if at > raw.len() {
            return None;
        }
    }
    Some(out)
}

/// The unsigned transaction a serialized PSBT (BIP-174) carries first; `None` for bytes that
/// are not one.
pub fn unsigned_tx_of_psbt(b: &[u8]) -> Option<Vec<u8>> {
    if b.get(..5)? != b"psbt\xff" || b.get(5..7)? != [1, 0] {
        return None;
    }
    let mut at = 7;
    let n = usize::try_from(read_compact(b, &mut at)?).ok()?;
    b.get(at..at.checked_add(n)?).map(<[u8]>::to_vec)
}

/// The anchor a distribution spends and makes again.
#[derive(Debug, Clone, Copy)]
pub struct AnchorSpend<'a> {
    pub outpoint: OutPoint,
    pub script: &'a [u8],
}

/// A transaction spending the wallet's coins, as the wallet has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletSpend {
    pub txid: Hash32,
    /// `None`: in the mempool, or in no block.
    pub height: Option<u32>,
}

/// Where the anchor output the hub holds stands on the chain and in the mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorSeen {
    Unspent,
    /// Spent, by this transaction.
    SpentBy(Hash32),
    /// Neither there nor seen spent: the transaction that made it is in no block now.
    Missing,
}

/// What the payment guard asks of the wallet ([`ChainBackend::scan_wallet`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanAsk {
    pub anchor_script: Vec<u8>,
    /// The height every earlier spend is accounted for to; `None` for all of them.
    pub since: Option<u32>,
    /// The anchor output the hub holds.
    pub anchor: Option<OutPoint>,
    /// Look for every transaction that ever paid the anchor's script, too.
    pub history: bool,
}

/// The wallet and the chain, read whole before the hub pays from it ([`ChainBackend::scan_wallet`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletScan {
    pub tip: u32,
    /// The hash of the block at `tip`.
    pub tip_hash: Hash32,
    /// Everything spending a coin of the wallet's in a block after the height asked from, and
    /// everything in no block.
    pub spends: Vec<WalletSpend>,
    /// Every transaction, of any age, that pays the anchor's script ([`ScanAsk::history`]).
    pub touched: Vec<Hash32>,
    /// `None` when no anchor was asked about.
    pub anchor: Option<AnchorSeen>,
}

/// What the wallet holds, in sats ([`ChainBackend::wallet_balances`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WalletBalances {
    pub total: u64,
    pub spendable: u64,
    /// The highest block whose coinbase `spendable` counts, by the blocks the wallet had read:
    /// Bitcoin Core's wallet spends one at 101 confirmations, BDK's at 100.
    pub coinbases_to: Option<u32>,
}

/// A main-chain block's hash and what the FPPS rate reads from its header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderInfo {
    pub hash: Hash32,
    pub facts: BlockFacts,
}

/// Where a payment [`ChainBackend::sign_payments`] signed stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentState {
    /// In the main chain, at this height.
    Confirmed(u32),
    /// In no block yet: sent to the network again.
    Pending,
    /// A transaction spending the same coins confirmed: this one never will.
    Conflicted,
}

/// What happened to a distribution transaction whose inputs were spent by a conflicting
/// transaction on chain (Q2): an external fee bump (such as operator `bitcoin-cli bumpfee`)
/// pays the same recipients and must be recorded as the payment rather than re-credited;
/// a non-paying conflict is only re-credited once the conflicting transaction is at least
/// [`PAYMENT_FINALITY`] blocks deep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplacementCheck {
    /// Conflict is not yet final (`< PAYMENT_FINALITY` confirmations) or cannot yet be
    /// inspected; keep the distribution in flight and re-check on the next tick.
    Pending,
    /// A confirmed conflicting transaction covers every expected payout output.
    PaidByReplacement {
        txid: Hash32,
        raw: Vec<u8>,
        height: u32,
    },
    /// A conflicting transaction confirmed to [`PAYMENT_FINALITY`] depth without paying the
    /// distribution's outputs: safe to re-credit the affected miners.
    NotPaid,
    /// A confirmed conflicting transaction spends the anchor output, or makes one: it is a
    /// distribution of this wallet's, from a database other than this one unless the hub
    /// recorded it. What it paid is not known here, so nothing is re-credited (B9).
    Anchored {
        txid: Hash32,
        raw: Vec<u8>,
        height: u32,
    },
}

/// Whether `actual` transaction outputs cover every expected payout `(script, sats)` in
/// `expected`: for each distinct script, total output value in `actual` is at least the sum
/// of expected payouts to that script (matching how wallets may aggregate outputs to the
/// same script, while allowing an extra change output).
pub fn outputs_cover_distribution(actual: &[TxOut], expected: &[TxOut]) -> bool {
    if expected.is_empty() {
        return false;
    }
    let mut need: HashMap<&[u8], u64> = HashMap::new();
    for o in expected {
        *need.entry(o.script.as_slice()).or_default() = need
            .get(o.script.as_slice())
            .copied()
            .unwrap_or(0)
            .saturating_add(o.value);
    }
    let mut have: HashMap<&[u8], u64> = HashMap::new();
    for o in actual {
        *have.entry(o.script.as_slice()).or_default() = have
            .get(o.script.as_slice())
            .copied()
            .unwrap_or(0)
            .saturating_add(o.value);
    }
    need.into_iter()
        .all(|(script, sats)| have.get(script).copied().unwrap_or(0) >= sats)
}

/// A payment that needs more of the wallet's coins than one standard transaction can spend
/// (400,000 weight units, about 1,465 P2WPKH inputs): its coins are merged first
/// ([`ChainBackend::sign_consolidation`]).
#[derive(Debug)]
pub struct TooManyInputs(pub String);

impl std::fmt::Display for TooManyInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "it needs more of the wallet's coins than one transaction can spend ({})",
            self.0
        )
    }
}

impl std::error::Error for TooManyInputs {}

/// A transaction [`ChainBackend::sign_consolidation`] signed: `inputs` of the wallet's coins,
/// merged into one of its own.
#[derive(Debug, Clone)]
pub struct Consolidation {
    pub txid: Hash32,
    pub raw: Vec<u8>,
    pub inputs: usize,
}

/// A fee bump ([`ChainBackend::bump_payment`]): a replacement (BIP-125) for `raw`, the newest
/// transaction the hub recorded for a payment, spending at least one of its inputs.
#[derive(Debug, Clone, Copy)]
pub struct Bump<'a> {
    /// The transaction it replaces.
    pub raw: &'a [u8],
    /// A distribution's payouts, each paid again exactly, the fee from the hub's coins. Empty
    /// for a coin merge, whose one output, to the wallet's own change, pays the fee.
    pub payouts: &'a [TxOut],
    /// The fee rate to pay, sat/vB.
    pub feerate_sat_vb: f64,
    /// What `raw` paid in fees, when known.
    pub prev_fee_sats: Option<u64>,
    /// The hub's payout script, which no change may go to.
    pub avoid_script: &'a [u8],
    /// `[wallet] max_feerate_sat_vb`: no try of the bump pays more, however BIP-125 rule 4
    /// would raise it ([`rule4_retry_rate`]).
    pub max_feerate_sat_vb: u64,
    /// The anchor's script, for a distribution or `anchor_init` that makes one: kept, with the
    /// one `raw` spends.
    pub anchor: Option<&'a [u8]>,
}

/// What a signed transaction pays in fees ([`ChainBackend::payment_fee`]).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PaidFee {
    pub fee_sats: u64,
    pub feerate_sat_vb: f64,
}

/// The fee rate of the next bump of a transaction signed at `prev` sat/vB at `created_height`
/// (or last bumped then), if one is due at `tip`: `rbf_after_blocks` blocks on, `rbf_step_bps`
/// more and at least 1 sat/vB more than `prev` rounded up (the incremental relay fee a
/// replacement must add), no more than `max_feerate_sat_vb`. In milli-sat/vB integers, so that every hub bumps alike.
pub fn rbf_next_feerate(
    cfg: &crate::config::WalletCfg,
    prev: f64,
    created_height: u32,
    tip: u32,
) -> Option<f64> {
    if cfg.rbf_after_blocks == 0 || tip < created_height.saturating_add(cfg.rbf_after_blocks) {
        return None;
    }
    if !prev.is_finite() || prev <= 0.0 {
        return None;
    }
    // `as` saturates a float too large for u64; every step after it saturates too, so that no
    // fee rate, however wild, can overflow (release builds check).
    let prev_m = (prev * 1000.0).round() as u64;
    let max_m = cfg.max_feerate_sat_vb.saturating_mul(1000);
    let stepped =
        prev_m.saturating_mul(10_000u64.saturating_add(u64::from(cfg.rbf_step_bps))) / 10_000;
    // At least 1 sat/vB over the old rate rounded up, as wallets reckon the increment.
    let least = prev_m
        .div_ceil(1000)
        .saturating_mul(1000)
        .saturating_add(1000);
    let next = stepped.max(least).min(max_m);
    // Capped short of what a replacement must add: it would not relay.
    (next >= least).then_some(next as f64 / 1000.0)
}

/// How deep a block must be before a payment it confirmed is taken as final: until then the hub
/// keeps watching the payment's transactions, so that a reorganisation that takes its block away
/// re-keys it to the one the new chain has, or sends it again and bumps it.
pub const PAYMENT_FINALITY: u32 = 6;

/// BIP-125 rule 4: a replacement pays at least the fee of what it replaces plus 1 sat/vB of its
/// own size (the default incremental relay fee). Whether `new_fee` for `new_vsize` does.
pub fn pays_for_replacement(prev_fee: u64, new_fee: u64, new_vsize: u64) -> bool {
    new_fee >= prev_fee.saturating_add(new_vsize)
}

/// A bump tried at `rate` sat/vB came out `vsize` vbytes and short of BIP-125 rule 4 (smaller
/// than what it replaces, its change dropped, say): the rate to try next, which pays `prev_fee`
/// and 1 sat/vB of its size more, and at least 1 sat/vB over `rate`. `None` past `max`
/// (`max_feerate_sat_vb`): the bump is given up rather than signed above the cap.
pub fn rule4_retry_rate(prev_fee: u64, vsize: u64, rate: f64, max: u64) -> Option<f64> {
    let next = (prev_fee.saturating_add(vsize) as f64 / vsize.max(1) as f64)
        .ceil()
        .max(rate + 1.0);
    (next.is_finite() && next <= max as f64).then_some(next)
}

/// The bits of a stored output index that are the output's: more than a transaction of the most
/// weight a block takes can have. Above them is which of the miners that output pays a row is,
/// since `distribution_outputs` holds one miner an index.
const VOUT_BITS: u32 = 17;

/// The transaction's output that a stored index ([`match_vouts`]) names.
pub fn real_vout(stored: u32) -> u32 {
    stored & ((1 << VOUT_BITS) - 1)
}

/// Where each of `outs` (script, sats) is among the outputs of `raw`, as it is stored: an output
/// of the same script and amount not taken by another, or else the one paying that script. Miners
/// on one script, whose amounts `bitcoind`'s wallet adds into one output, all name that output
/// ([`real_vout`]), each with an index of its own. `None` when `raw` is not a transaction, or
/// pays one of them nothing.
pub fn match_vouts(raw: &[u8], outs: &[(&[u8], u64)]) -> Option<Vec<u32>> {
    let tx = tx_of(raw)?;
    let mut exact = vec![false; tx.outputs.len()];
    let mut vouts: Vec<Option<usize>> = Vec::with_capacity(outs.len());
    for (script, sats) in outs {
        let i = tx
            .outputs
            .iter()
            .enumerate()
            .position(|(i, o)| !exact[i] && o.script == *script && o.value == *sats);
        if let Some(i) = i {
            exact[i] = true;
        }
        vouts.push(i);
    }
    let mut shares = vec![0u32; tx.outputs.len()];
    outs.iter()
        .zip(vouts)
        .map(|((script, _), vout)| {
            let paying = |i: &usize| tx.outputs[*i].script == *script;
            let i = vout
                .or_else(|| (0..exact.len()).find(|i| !exact[*i] && paying(i)))
                .or_else(|| (0..exact.len()).find(paying))?;
            let share = shares[i];
            shares[i] += 1;
            (share < 1 << (u32::BITS - VOUT_BITS)).then_some(i as u32 | share << VOUT_BITS)
        })
        .collect()
}

/// The most coins one transaction of [`ChainBackend::sign_consolidation`] merges: well under
/// the standard weight for any single-key input (500 P2PKH inputs are about 296,000 weight units).
pub const CONSOLIDATION_MAX_INPUTS: usize = 500;

pub trait ChainBackend: Send + Sync {
    fn template(&self) -> anyhow::Result<Template>;
    /// `(height, hash)` of the best block.
    fn tip(&self) -> anyhow::Result<(u32, Hash32)>;
    /// Returns `Ok(None)` when accepted, `Ok(Some(reason))` when rejected.
    fn submit_block(&self, block: &[u8]) -> anyhow::Result<Option<String>>;
    /// Fund and sign a payment of `outputs` from the hub's matured coinbase funds, its coins
    /// held back from any other payment while the node runs; returns its txid and the
    /// signed transaction. Nothing leaves until [`Self::broadcast_payment`], so that the hub
    /// can record it first. One that needs more coins than one transaction can spend fails
    /// with [`TooManyInputs`].
    fn sign_payments(
        &self,
        from_script: &[u8],
        outputs: &[TxOut],
    ) -> anyhow::Result<(Hash32, Vec<u8>)>;
    /// The script of the wallet's anchor output, `Internal, 0` of its descriptors (B9).
    /// `None` only for a simulated chain whose payments are not real: a wallet that cannot
    /// say is an error, and the hub then pays nothing.
    fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
        anyhow::bail!("this chain backend derives no anchor")
    }
    /// [`Self::sign_payments`] spending `anchor` first and making the next one at output 0.
    fn sign_anchored(
        &self,
        _from_script: &[u8],
        _outputs: &[TxOut],
        _anchor: &AnchorSpend<'_>,
    ) -> anyhow::Result<(Hash32, Vec<u8>)> {
        anyhow::bail!("this chain backend spends no anchor")
    }
    /// The first anchor: the wallet paying itself [`ANCHOR_SATS`] at output 0, with any coin
    /// already at the anchor's script spent into it. Its change never goes to `avoid_script`.
    fn sign_anchor_init(
        &self,
        _anchor_script: &[u8],
        _avoid_script: &[u8],
    ) -> anyhow::Result<(Hash32, Vec<u8>)> {
        anyhow::bail!("this chain backend makes no anchor")
    }
    /// Read what [`ScanAsk`] asks of the wallet and the chain. An error while the node or its
    /// wallet is still catching up: what they have not read, they cannot rule out.
    fn scan_wallet(&self, _ask: &ScanAsk) -> anyhow::Result<WalletScan> {
        anyhow::bail!("this chain backend cannot read its wallet's spends")
    }
    /// What the wallet holds; `None` where there is no wallet to ask.
    fn wallet_balances(&self) -> anyhow::Result<Option<WalletBalances>> {
        Ok(None)
    }
    /// For a payment of `sats` that [`Self::sign_payments`] refused with [`TooManyInputs`]:
    /// the wallet's largest confirmed coins until they cover it, merged at most
    /// [`CONSOLIDATION_MAX_INPUTS`] to a transaction, each paying all it spends, less its fee,
    /// to a new change address of the wallet. Never to `avoid_script`, the hub's payout
    /// script, where any payment but a coinbase reads as one from the upstream pool. Signed
    /// and held back as `sign_payments`'s are, and sent with [`Self::broadcast_payment`].
    /// None when merging would not help: the payment's coins already fit in one transaction.
    fn sign_consolidation(
        &self,
        _sats: u64,
        _avoid_script: &[u8],
    ) -> anyhow::Result<Vec<Consolidation>> {
        anyhow::bail!("this chain backend merges no coins")
    }
    /// Send a payment [`Self::sign_payments`] signed. One the network has already counts as sent.
    fn broadcast_payment(&self, _raw: &[u8]) -> anyhow::Result<()> {
        anyhow::bail!("this chain backend sends no payments")
    }
    /// Give back the coins of a payment signed and never to be sent.
    fn release_payment(&self, _raw: &[u8]) -> anyhow::Result<()> {
        anyhow::bail!("this chain backend sends no payments")
    }
    /// Give back the coins a fee bump `raw` added to those of `replaced`, the transaction it was
    /// to replace, when it is never to be sent: `replaced` still spends its own.
    fn release_bump(&self, _raw: &[u8], _replaced: &[u8]) -> anyhow::Result<()> {
        anyhow::bail!("this chain backend bumps no fees")
    }
    /// Where the payment `txid` stands, sent again if no block has it yet: from `raw`, the
    /// signed transaction, if the wallet has never seen it sent.
    fn resend_payment(&self, _txid: &Hash32, _raw: Option<&[u8]>) -> anyhow::Result<PaymentState> {
        anyhow::bail!("this chain backend does not follow its payments")
    }
    /// Where the payment `txid` stands, without sending anything: `Pending` for one the node
    /// has in no block, or does not know. The hub asks it of each transaction it recorded for
    /// a payment (the first, and each fee bump) to learn which one a block has.
    fn payment_status(&self, _txid: &Hash32) -> anyhow::Result<PaymentState> {
        anyhow::bail!("this chain backend does not follow its payments")
    }
    /// When every recorded transaction for a distribution is `Conflicted`, inspect the
    /// conflicting transaction(s) on chain before re-crediting miners (Q2): returns
    /// `PaidByReplacement` if a confirmed replacement already paid `expected`, `Pending` if
    /// the conflict is not yet [`PAYMENT_FINALITY`] blocks deep, or `NotPaid` once final.
    fn check_replacement(
        &self,
        _txid: &Hash32,
        _expected: &[TxOut],
    ) -> anyhow::Result<ReplacementCheck> {
        // R2: Fail-closed default so a backend that has not implemented replacement
        // inspection can never re-credit miners without checking the chain.
        Ok(ReplacementCheck::Pending)
    }
    /// What the signed payment `raw` pays in fees, if the backend knows.
    fn payment_fee(&self, _raw: &[u8]) -> anyhow::Result<Option<PaidFee>> {
        Ok(None)
    }
    /// Sign a replacement for a payment no block has ([`Bump`]): the same outputs at a higher
    /// fee, held back as [`Self::sign_payments`]'s are and sent with [`Self::broadcast_payment`].
    fn bump_payment(&self, _bump: &Bump<'_>) -> anyhow::Result<(Hash32, Vec<u8>)> {
        anyhow::bail!("this chain backend bumps no fees")
    }
    /// Hash and coinbase outputs of the main-chain block at `height`, `None` above the tip.
    fn coinbase_at(&self, height: u32) -> anyhow::Result<Option<(Hash32, Vec<TxOut>)>>;
    /// The lowest height whose block the node still holds, if it prunes: below it only
    /// headers are left (`header_at` still answers; `coinbase_at`, `block_txs_at` and
    /// `reward_at`, which is `getblockstats`, fail).
    fn prune_height(&self) -> anyhow::Result<Option<u32>> {
        Ok(None)
    }
    /// The main-chain block at `height`: its hash, header time, median time
    /// past and bits; `None` above the tip.
    fn header_at(&self, _height: u32) -> anyhow::Result<Option<HeaderInfo>> {
        anyhow::bail!("this chain backend reads no block headers")
    }
    /// `getblockstats`' `(subsidy, totalfee)` of the main-chain block at `height`.
    fn reward_at(&self, _height: u32) -> anyhow::Result<(u64, u64)> {
        anyhow::bail!("this chain backend reads no block stats")
    }
    /// The hash and transactions (coinbase first) of the main-chain block at
    /// `height`; `None` above the tip.
    fn block_txs_at(&self, _height: u32) -> anyhow::Result<Option<(Hash32, Vec<BlockTx>)>> {
        anyhow::bail!("this chain backend reads no blocks")
    }
}

/// The headers and block stats the FPPS rate has read for a day, kept across
/// the accounting loop's rounds so a retry does not read the day again, and
/// the rates it computed that are not settled yet (a final day's rate holds).
#[derive(Debug, Default)]
pub struct RateCache {
    day: Option<u64>,
    /// Each header with its block's hash.
    headers: HashMap<u32, (Hash32, BlockFacts)>,
    rewards: HashMap<u32, (u64, u64)>,
    pub rates: BTreeMap<u64, DayRate>,
}

impl RateCache {
    /// Start reading `day`: what another day's reads cached goes.
    pub fn for_day(&mut self, day: u64) {
        if self.day != Some(day) {
            self.day = Some(day);
            self.headers.clear();
            self.rewards.clear();
        }
    }

    /// Forget the headers (a day not final yet is searched again from the
    /// tip, which may have been replaced).
    pub fn clear_headers(&mut self) {
        self.headers.clear();
    }
}

/// The chain as the FPPS rate reads it ([`BlockSource`]): the tip read once
/// per use, headers and block stats through a [`RateCache`], and the stats the
/// payment scan recorded first, for blocks a pruned node no longer holds.
pub struct RateChain<'a> {
    chain: &'a dyn ChainBackend,
    tip: Option<u32>,
    cache: &'a mut RateCache,
    recorded: HashMap<u32, (Hash32, u64, u64)>,
}

impl<'a> RateChain<'a> {
    pub fn new(chain: &'a dyn ChainBackend, cache: &'a mut RateCache) -> Self {
        Self {
            chain,
            tip: None,
            cache,
            recorded: HashMap::new(),
        }
    }

    /// Block stats recorded while the node held the blocks; each counts only for the
    /// block whose hash it names.
    pub fn with_rewards(mut self, rewards: &[crate::store::BlockReward]) -> Self {
        self.recorded = rewards
            .iter()
            .map(|r| (r.height, (r.hash.0, r.subsidy, r.totalfee)))
            .collect();
        self
    }

    fn header_info(&mut self, height: u32) -> Result<(Hash32, BlockFacts), String> {
        if let Some(h) = self.cache.headers.get(&height) {
            return Ok(*h);
        }
        let h = self
            .chain
            .header_at(height)
            .map_err(|e| format!("{e:#}"))?
            .ok_or_else(|| format!("no block at height {height}"))?;
        self.cache.headers.insert(height, (h.hash, h.facts));
        Ok((h.hash, h.facts))
    }
}

impl BlockSource for RateChain<'_> {
    fn tip(&mut self) -> Result<u32, String> {
        if let Some(t) = self.tip {
            return Ok(t);
        }
        let t = self.chain.tip().map_err(|e| format!("{e:#}"))?.0;
        self.tip = Some(t);
        Ok(t)
    }

    fn header(&mut self, height: u32) -> Result<BlockFacts, String> {
        Ok(self.header_info(height)?.1)
    }

    fn reward(&mut self, height: u32) -> Result<(u64, u64), String> {
        if let Some(r) = self.cache.rewards.get(&height) {
            return Ok(*r);
        }
        let r = match self.recorded.get(&height).copied() {
            Some((hash, subsidy, totalfee)) if self.header_info(height)?.0 == hash => {
                (subsidy, totalfee)
            }
            _ => self.chain.reward_at(height).map_err(|e| {
                format!("block {height}'s getblockstats, which the scan did not record: {e:#}")
            })?,
        };
        self.cache.rewards.insert(height, r);
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bump waits `rbf_after_blocks`, steps by `rbf_step_bps` but at least 1 sat/vB over the
    /// old rate rounded up, and stops at the cap; 0 blocks never bumps.
    #[test]
    fn fee_bumps_step_up_and_stop_at_the_cap() {
        let cfg = crate::config::WalletCfg {
            rbf_after_blocks: 6,
            rbf_step_bps: 2_500,
            max_feerate_sat_vb: 20,
            ..Default::default()
        };
        assert_eq!(rbf_next_feerate(&cfg, 2.0, 100, 105), None, "not yet");
        assert_eq!(rbf_next_feerate(&cfg, 2.0, 100, 106), Some(3.0), "1 more");
        assert_eq!(
            rbf_next_feerate(&cfg, 1.993, 100, 106),
            Some(3.0),
            "rounded up"
        );
        assert_eq!(
            rbf_next_feerate(&cfg, 10.0, 100, 106),
            Some(12.5),
            "25% more"
        );
        assert_eq!(
            rbf_next_feerate(&cfg, 18.0, 100, 106),
            Some(20.0),
            "the cap"
        );
        assert_eq!(
            rbf_next_feerate(&cfg, 19.5, 100, 106),
            None,
            "short of 1 more"
        );
        assert_eq!(rbf_next_feerate(&cfg, 20.0, 100, 106), None);
        let off = crate::config::WalletCfg {
            rbf_after_blocks: 0,
            ..cfg
        };
        assert_eq!(rbf_next_feerate(&off, 2.0, 100, 1_000), None);
    }

    /// What the payment guard reads of a transaction: its anchors, its inputs with a witness or
    /// without, and the transaction inside a PSBT. Damaged bytes read as nothing.
    #[test]
    fn a_transaction_is_read_for_its_anchor_and_inputs() {
        use bdk_wallet::bitcoin::{
            absolute, consensus::serialize, hashes::Hash as _, transaction, Amount, OutPoint as Op,
            Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
        };
        let anchor = vec![0x51, 0x20, 7];
        let out = |sats, s: &[u8]| TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::from_bytes(s.to_vec()),
        };
        let tx = |witness: bool| Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: (0..2u8)
                .map(|i| TxIn {
                    previous_output: Op::new(Txid::from_byte_array([i + 1; 32]), i.into()),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: if witness {
                        Witness::from_slice(&[[9u8; 64]])
                    } else {
                        Witness::new()
                    },
                })
                .collect(),
            output: vec![
                out(ANCHOR_SATS, &anchor),
                out(ANCHOR_SATS, &[0x51]),
                out(ANCHOR_SATS + 1, &anchor),
                out(ANCHOR_SATS, &anchor),
            ],
        };
        let spent = vec![
            OutPoint {
                txid: [1; 32],
                vout: 0,
            },
            OutPoint {
                txid: [2; 32],
                vout: 1,
            },
        ];
        for witness in [false, true] {
            let raw = serialize(&tx(witness));
            assert_eq!(tx_inputs(&raw), Some(spent.clone()));
            assert_eq!(anchor_outputs(&raw, &anchor), vec![0, 3]);
            assert_eq!(unsigned_tx_of_psbt(&raw), None);
            for cut in 0..raw.len().min(90) {
                tx_inputs(&raw[..cut]);
                anchor_outputs(&raw[..cut], &anchor);
            }
            assert_eq!(tx_inputs(&raw[..50]), None);
        }
        let psbt = Psbt::from_unsigned_tx(tx(false)).unwrap().serialize();
        assert_eq!(unsigned_tx_of_psbt(&psbt), Some(serialize(&tx(false))));
        for cut in 0..psbt.len().min(90) {
            assert_eq!(unsigned_tx_of_psbt(&psbt[..cut]), None);
        }
        // An input count no transaction this long could have.
        assert_eq!(
            tx_inputs(&[2, 0, 0, 0, 0xfe, 0xff, 0xff, 0xff, 0xff, 0, 0]),
            None
        );
        let o = spent[1];
        assert_eq!(OutPoint::parse(&o.to_string()), Some(o));
        for bad in ["", "00:1", "x", &format!("{}:-1", "00".repeat(32))] {
            assert_eq!(OutPoint::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_wild_fee_rate_cannot_overflow_a_bump() {
        let cfg = crate::config::WalletCfg {
            rbf_after_blocks: 1,
            rbf_step_bps: u32::MAX,
            max_feerate_sat_vb: u64::MAX,
            ..Default::default()
        };
        // Saturated, not overflowed (release builds check overflow and would panic).
        let _ = rbf_next_feerate(&cfg, 1e300, 0, 10);
        let _ = rbf_next_feerate(&cfg, f64::MAX, u32::MAX, u32::MAX);
        assert!(rbf_next_feerate(&cfg, f64::NAN, 0, 10).is_none());
        assert!(rbf_next_feerate(&cfg, f64::INFINITY, 0, 10).is_none());
        assert!(rbf_next_feerate(&cfg, 2.0, 0, 10).is_some());
    }

    /// A bump near the cap that shrank short of rule 4 is not retried above the cap.
    #[test]
    fn a_rule_4_retry_never_goes_past_the_cap() {
        // 400 sats replaced; at 9 sat/vB the bump came out 100 vbytes (900 sats): rule 4 wants
        // 500, so 5 sat/vB, but at least 10.
        assert_eq!(rule4_retry_rate(400, 100, 9.0, 10), Some(10.0));
        assert_eq!(
            rule4_retry_rate(400, 100, 9.5, 10),
            None,
            "10.5 is over the cap"
        );
        // Rule 4 alone asks 21 sat/vB of a 50-vbyte bump replacing 1,000 sats.
        assert_eq!(rule4_retry_rate(1_000, 50, 2.0, 20), None);
        assert_eq!(rule4_retry_rate(1_000, 50, 2.0, 21), Some(21.0));
    }

    #[test]
    fn a_replacement_pays_for_its_own_size_over_the_old_fee() {
        assert!(pays_for_replacement(1_000, 1_200, 200));
        assert!(!pays_for_replacement(1_000, 1_199, 200));
    }

    /// An empty block's commitment is the hash of the coinbase's zero wtxid
    /// and the reserved value, as Bitcoin Core computes it.
    #[test]
    fn witness_commitment_of_an_empty_block() {
        let s = witness_commitment_script(&[]);
        assert_eq!(s.len(), 38);
        assert_eq!(&s[..6], &[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]);
        // sha256d(sha256d-root-of-[0;32] = [0;32] || [0;32])
        let want = hubledger::sha256d(&[0u8; 64]);
        assert_eq!(&s[6..], &want[..]);
        assert!(hubledger::btc::is_witness_commitment(&s));
    }
}
