//! A simulated Bitcoin chain: checks proof of work, the prev link, the Merkle
//! root and the witness commitment of submitted blocks, tracks coinbase
//! maturity per script and refuses to spend immature or missing funds. Its
//! mempool holds the transactions tests add ([`SimChain::add_tx`]); templates
//! carry them with their wtxids and a witness commitment, as Bitcoin Core's
//! do, and a block may include them. No transaction validation. A test makes a
//! reorganisation by taking blocks off the top ([`SimChain::reorg`]) and mining
//! others, or putting them back ([`SimChain::reconnect`]).
//!
//! For the upstream path's FPPS accounting (TDR 06 step 5) it serves headers
//! (time, median time past, bits), `getblockstats`' subsidy and fees (blocks
//! the rest of the network finds may carry fees, [`SimChain::advance_with_fees`]),
//! and payments from outside the hub's wallet ([`SimChain::pay_external`], an
//! upstream pool paying the hub), which count as the payee's funds once a
//! block confirms them. Its time is a [`Clock`] the test can move.

use anyhow::{bail, Result};
use auditor::Payment;
use fed_sidecar::federation::ChainView;
use hub_api::chain::{
    witness_commitment_script, Bump, ChainBackend, Consolidation, PaidFee, PaymentState, Template,
    TooManyInputs, WalletBalances, CONSOLIDATION_MAX_INPUTS,
};
use hubledger::btc::{self, TxOut};
use hubledger::fpps::{median_time_past, BlockFacts};
use hubledger::target::{from_compact, meets};
use hubledger::util::Clock;
use hubledger::{Hash32, Key32};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

/// The virtual size the chain's wallets give each of their payments, for its fee.
const SIM_VSIZE: u64 = 200;

/// A transaction in Bitcoin's serialization (without witness), as the chain's wallets sign them:
/// one input, a coin named by `seed`, so that a fee bump spends what it replaces spent; the
/// outputs in order; `lock_time` to tell a bump from what it replaces. Its txid is the hash of
/// these bytes, as a real one's is, and the hub reads its outputs as it reads Bitcoin Core's.
fn sim_tx(seed: &[u8], outputs: &[(Vec<u8>, u64)], lock_time: u32) -> Vec<u8> {
    fn compact(t: &mut Vec<u8>, n: usize) {
        match n {
            0..=0xfc => t.push(n as u8),
            0xfd..=0xffff => {
                t.push(0xfd);
                t.extend((n as u16).to_le_bytes());
            }
            _ => {
                t.push(0xfe);
                t.extend((n as u32).to_le_bytes());
            }
        }
    }
    let mut t = vec![2, 0, 0, 0, 1];
    t.extend(hubledger::sha256(seed));
    t.extend([0, 0, 0, 0, 0, 0xfd, 0xff, 0xff, 0xff]);
    compact(&mut t, outputs.len());
    for (script, sats) in outputs {
        t.extend(sats.to_le_bytes());
        compact(&mut t, script.len());
        t.extend(script);
    }
    t.extend(lock_time.to_le_bytes());
    t
}

pub const SUBSIDY: u64 = 312_500_000;

#[derive(Debug, Clone, Serialize)]
pub struct SimBlock {
    pub hash: Key32,
    pub height: u32,
    pub time: u32,
    pub coinbase_outputs: Vec<TxOut>,
    pub external: bool,
    /// The fees `getblockstats` reports for it.
    pub totalfee: u64,
}

/// A mempool transaction: txid and wtxid (internal byte order) and its
/// network serialization.
#[derive(Debug, Clone)]
struct SimTx {
    txid: Hash32,
    wtxid: Hash32,
    raw: Vec<u8>,
}

/// Called with `(height, hash, bits)` of each new tip, inside the chain's
/// lock, so whoever listens sees the tip before anyone can read it from the
/// chain.
pub type TipListener = Box<dyn Fn(u32, Hash32, u32) + Send + Sync>;

#[derive(Debug, Clone)]
struct PaymentRec {
    txid: Key32,
    vout: u32,
    script: Vec<u8>,
    sats: u64,
    height: u32,
}

struct Inner {
    bits: u32,
    maturity: u32,
    clock: Clock,
    blocks: Vec<SimBlock>,
    by_hash: HashMap<Key32, u32>,
    payments: Vec<PaymentRec>,
    /// Payments [`SimChain::pay_external`] made.
    external_in: Vec<Key32>,
    spent_by_script: HashMap<Vec<u8>, u64>,
    mempool: Vec<SimTx>,
    listeners: Vec<TipListener>,
    /// Whether the next payment is lost ([`SimChain::lose_next_payment`]), and those lost.
    lose_next: bool,
    /// Blocks below this height are pruned from the hub's node ([`SimChain::prune_below`]),
    /// and all but this many of the newest ([`SimChain::prune_keeping`]).
    pruned_below: u32,
    prune_keep: Option<u32>,
    lost: Vec<(Key32, SignedPayment)>,
    /// Lost payments the node's wallet forgot on a restart ([`SimChain::restart_node`]):
    /// their coins are free again, and sending one spends them anew if they still are.
    forgotten: Vec<(Key32, SignedPayment)>,
    /// How the next broadcast fails ([`SimChain::fail_next_broadcast`]).
    fail_next: Option<BroadcastFailure>,
    /// Payments signed and not sent, by txid; their funds are held back until they are.
    signed: HashMap<Key32, SignedPayment>,
    signed_count: u64,
    /// Calls to `sign_payments`, funded or not.
    sign_calls: u64,
    /// Calls to `resend_payment`.
    resend_calls: u64,
    /// The fee bumps given back with `release_bump`, and what each was to replace.
    released_bumps: Vec<(Key32, Key32)>,
    /// The wallets' coins one by one, with [`SimChain::limit_inputs`].
    coins: Option<Coins>,
    /// The fee rate the wallets sign at, and the least a block takes ([`SimChain::set_fee_rates`]):
    /// a payment sent under it waits in the mempool until a fee bump or a miner takes it.
    sign_feerate: f64,
    min_feerate: f64,
    /// Payments sent and waiting under `min_feerate`, oldest first.
    stalled: Vec<(Key32, SignedPayment)>,
    /// Payments a block will never have: one of their group (a fee bump, or what it
    /// replaced) confirmed.
    conflicted: HashSet<Key32>,
    /// Height at which a non-paying conflicting tx confirmed (Q2 finality check).
    conflict_height: HashMap<Key32, u32>,
    /// External paying replacements (e.g. operator `bumpfee`): conflicted txid ->
    /// `(replacement_txid, raw_bytes, confirmed_height)`.
    external_replacements: HashMap<Key32, (Key32, Vec<u8>, u32)>,
    /// Each signed payment's fee rate, by txid.
    feerates: HashMap<Key32, f64>,
    /// Every payment signed, by txid, for a reorganisation to put back ([`SimChain::reorg_payments`]).
    history: HashMap<Key32, SignedPayment>,
    /// Whether the wallets order a payment's outputs their own way ([`SimChain::shuffle_outputs`]).
    shuffle: bool,
    /// Reorganisations so far: a block mined after one differs from the one it replaces.
    reorgs: u32,
}

/// A payment [`ChainBackend::sign_payments`] signed: who pays how much, and its outputs. A
/// merge of coins ([`ChainBackend::sign_consolidation`]) pays nothing out of the wallet, and is
/// in the block after the one it is sent at.
#[derive(Clone)]
struct SignedPayment {
    from_script: Vec<u8>,
    total: u64,
    recs: Vec<PaymentRec>,
    /// The coins it spends, with [`SimChain::limit_inputs`].
    inputs: Vec<CoinId>,
    merge: bool,
    feerate: f64,
    /// The first payment of those a fee bump replaces, and their bumps: at most one of a
    /// group confirms.
    group: Key32,
}

/// A coin of a wallet: the transaction that pays it (for a coinbase, the block) and the output.
type CoinId = (Key32, u32);

/// The wallets' coins one by one ([`SimChain::limit_inputs`]): a payment needing more of them
/// than one transaction may spend fails as Bitcoin Core's wallet fails it.
struct Coins {
    max_inputs: usize,
    /// Each coin a signed payment spends, by that payment's txid.
    spent: HashMap<CoinId, Key32>,
    /// What the wallets' own payments pay back to them: change, and merged coins.
    own: Vec<OwnCoin>,
}

struct OwnCoin {
    id: CoinId,
    /// The script of the wallet it belongs to, which its payments name as theirs.
    wallet: Vec<u8>,
    sats: u64,
    /// The block that has it, once it is sent: until then it cannot be spent.
    height: Option<u32>,
}

impl Coins {
    /// The payment `txid` is in the block at `height`, and so are the coins it pays back.
    fn sent(&mut self, txid: Key32, height: u32) {
        for o in self.own.iter_mut().filter(|o| o.id.0 == txid) {
            o.height = Some(height);
        }
    }

    /// The coin a merge pays its wallet, under whichever txid of its group confirmed.
    fn sent_as(&mut self, group: Key32, txid: Key32, height: u32) {
        for o in self.own.iter_mut().filter(|o| o.id.0 == group) {
            o.id.0 = txid;
            o.height = Some(height);
        }
        self.sent(txid, height);
    }

    /// The coins the payment `txid` spends are free again.
    fn free(&mut self, txid: Key32) {
        self.spent.retain(|_, by| *by != txid);
    }
}

/// A broadcast the hub does not hear back from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastFailure {
    /// It never reaches the node: the hub died first.
    Unsent,
    /// The node takes it and the answer never reaches the hub, which died waiting.
    ReplyLost,
}

impl Inner {
    fn new_tip(&self) {
        let t = self.blocks.last().unwrap();
        for l in &self.listeners {
            l(t.height, t.hash.0, self.bits);
        }
    }
}

pub struct SimChain {
    inner: Mutex<Inner>,
    /// What `wallet_balances` answers: nothing until a test says so.
    wallet: Mutex<Option<WalletBalances>>,
}

impl SimChain {
    pub fn new(bits: u32, maturity: u32) -> Self {
        Self::with_clock(bits, maturity, Clock::default())
    }

    /// A chain whose blocks and templates take their time from `clock`.
    pub fn with_clock(bits: u32, maturity: u32, clock: Clock) -> Self {
        let genesis = SimBlock {
            hash: Key32(hubledger::sha256(b"hashbridge devnet genesis")),
            height: 0,
            time: (clock.now_ms() / 1000) as u32,
            coinbase_outputs: vec![],
            external: true,
            totalfee: 0,
        };
        let mut by_hash = HashMap::new();
        by_hash.insert(genesis.hash, 0);
        Self {
            inner: Mutex::new(Inner {
                bits,
                maturity,
                clock,
                blocks: vec![genesis],
                by_hash,
                payments: vec![],
                external_in: vec![],
                spent_by_script: HashMap::new(),
                mempool: vec![],
                listeners: vec![],
                lose_next: false,
                pruned_below: 0,
                prune_keep: None,
                lost: vec![],
                forgotten: vec![],
                fail_next: None,
                signed: HashMap::new(),
                signed_count: 0,
                sign_calls: 0,
                resend_calls: 0,
                released_bumps: vec![],
                coins: None,
                sign_feerate: 2.0,
                min_feerate: 0.0,
                stalled: vec![],
                conflicted: HashSet::new(),
                conflict_height: HashMap::new(),
                external_replacements: HashMap::new(),
                feerates: HashMap::new(),
                history: HashMap::new(),
                shuffle: false,
                reorgs: 0,
            }),
            wallet: Mutex::new(None),
        }
    }

    /// The hub's wallet holds `sats`, all of it spendable, the next time it is read.
    pub fn set_wallet(&self, sats: u64) {
        *self.wallet.lock().unwrap() = Some(WalletBalances {
            total: sats,
            spendable: sats,
            coinbases_to: None,
        });
    }

    /// The chain's difficulty bits.
    pub fn bits(&self) -> u32 {
        self.inner.lock().unwrap().bits
    }

    /// Call `f` with each new tip (see [`TipListener`]).
    pub fn on_tip(&self, f: TipListener) {
        self.inner.lock().unwrap().listeners.push(f);
    }

    /// Add a transaction (network serialization, with or without witness) to
    /// the mempool: templates carry it until a block includes it. Returns its
    /// txid.
    pub fn add_tx(&self, raw: Vec<u8>) -> Result<Hash32> {
        // `parse_block` computes txids over the legacy serialization: read
        // the transaction as a block's only one.
        let mut block = vec![0u8; 80];
        block.push(1);
        block.extend_from_slice(&raw);
        let (_, txs) =
            btc::parse_block(&block).map_err(|e| anyhow::anyhow!("not a transaction: {e:?}"))?;
        let txid = txs[0].txid;
        let wtxid = hubledger::sha256d(&raw);
        let mut g = self.inner.lock().unwrap();
        if !g.mempool.iter().any(|t| t.txid == txid) {
            g.mempool.push(SimTx { txid, wtxid, raw });
        }
        Ok(txid)
    }

    /// Transactions in the mempool.
    pub fn mempool_len(&self) -> usize {
        self.inner.lock().unwrap().mempool.len()
    }

    pub fn height(&self) -> u32 {
        self.inner.lock().unwrap().blocks.len() as u32 - 1
    }

    pub fn blocks(&self) -> Vec<SimBlock> {
        self.inner.lock().unwrap().blocks.clone()
    }

    /// The top `depth` blocks lose a race and leave the chain; returned, lowest first, for
    /// [`SimChain::reconnect`].
    pub fn reorg(&self, depth: u32) -> Vec<SimBlock> {
        let mut g = self.inner.lock().unwrap();
        g.reorgs += 1;
        let mut gone = Vec::new();
        for _ in 0..depth {
            if let Some(b) = g.blocks.pop() {
                g.by_hash.remove(&b.hash);
                gone.push(b);
            }
        }
        gone.reverse();
        gone
    }

    /// Blocks a [`SimChain::reorg`] took away come back on top, as when their branch wins
    /// after all: each at the height it had, which must be the next.
    pub fn reconnect(&self, blocks: Vec<SimBlock>) {
        let mut g = self.inner.lock().unwrap();
        for b in blocks {
            assert_eq!(
                b.height as usize,
                g.blocks.len(),
                "reconnected out of order"
            );
            g.by_hash.insert(b.hash, b.height);
            g.blocks.push(b);
            g.new_tip();
        }
    }

    /// Mine `n` blocks found by the rest of the network.
    pub fn advance(&self, n: u32) {
        self.advance_with_fees(n, 0);
    }

    /// Mine `n` blocks found by the rest of the network, each with
    /// `totalfee` sats of fees.
    pub fn advance_with_fees(&self, n: u32, totalfee: u64) {
        let mut g = self.inner.lock().unwrap();
        for _ in 0..n {
            let height = g.blocks.len() as u32;
            let last = g.blocks.last().unwrap();
            let prev = last.hash;
            let time = ((g.clock.now_ms() / 1000) as u32).max(last.time + 1);
            // After a reorganisation the new branch's blocks are blocks of their own.
            let fork = if g.reorgs == 0 {
                Vec::new()
            } else {
                g.reorgs.to_le_bytes().to_vec()
            };
            let hash = Key32(hubledger::sha256(
                &[prev.0.as_slice(), b"external", &fork].concat(),
            ));
            g.by_hash.insert(hash, height);
            g.blocks.push(SimBlock {
                hash,
                height,
                time,
                coinbase_outputs: vec![],
                external: true,
                totalfee,
            });
            Self::mine_stalled_locked(&mut g, height);
            g.new_tip();
        }
    }

    /// From now on the wallets sign at `sign` sat/vB, and a block takes only payments of at
    /// least `min`: those under it wait in the mempool for a fee bump.
    pub fn set_fee_rates(&self, sign: f64, min: f64) {
        let mut g = self.inner.lock().unwrap();
        g.sign_feerate = sign;
        g.min_feerate = min;
    }

    /// From now on the wallets order each payment's outputs their own way, as Bitcoin Core's does,
    /// and a fee bump's differently from what it replaces.
    pub fn shuffle_outputs(&self) {
        self.inner.lock().unwrap().shuffle = true;
    }

    /// The top `depth` blocks leave the chain, as with [`SimChain::reorg`], and the hub's
    /// payments they held go back to the mempool, each with the rest of its group (its fee
    /// bumps, or what it replaced): which of them a block takes next is up to the fee rates and
    /// [`SimChain::mine_stalled`].
    pub fn reorg_payments(&self, depth: u32) -> Vec<SimBlock> {
        let gone = self.reorg(depth);
        let mut g = self.inner.lock().unwrap();
        let tip = g.blocks.len() as u32 - 1;
        let orphaned: HashSet<Key32> = g
            .payments
            .iter()
            .filter(|p| p.height > tip && !g.external_in.contains(&p.txid))
            .map(|p| p.txid)
            .collect();
        g.payments.retain(|p| !orphaned.contains(&p.txid));
        let groups: HashSet<Key32> = orphaned
            .iter()
            .filter_map(|t| g.history.get(t).map(|p| p.group))
            .collect();
        let back: Vec<(Key32, SignedPayment)> = g
            .history
            .iter()
            .filter(|(_, p)| groups.contains(&p.group))
            .map(|(t, p)| (*t, p.clone()))
            .collect();
        for (txid, p) in back {
            g.conflicted.remove(&txid);
            if !g.stalled.iter().any(|(t, _)| *t == txid) {
                g.stalled.push((txid, p));
            }
        }
        // Miners take the one paying most first.
        g.stalled
            .sort_by(|a, b| b.1.feerate.total_cmp(&a.1.feerate));
        gone
    }

    /// The order the wallets give `n` outputs, the `k`th payment they sign.
    fn order(g: &Inner, n: usize, k: u64) -> Vec<usize> {
        let mut idx: Vec<usize> = (0..n).collect();
        if g.shuffle && n > 1 {
            idx.rotate_left((k as usize) % n);
            if k % 2 == 1 {
                idx.reverse();
            }
        }
        idx
    }

    /// Payments sent and waiting under the chain's minimum fee rate: their txids.
    pub fn stalled(&self) -> Vec<Key32> {
        self.inner
            .lock()
            .unwrap()
            .stalled
            .iter()
            .map(|(t, _)| *t)
            .collect()
    }

    /// A miner takes the waiting payment `txid` anyway, in the next block, as one that had
    /// not seen its fee bump would: the bump, if sent, never confirms.
    pub fn mine_stalled(&self, txid: &Key32) {
        let mut g = self.inner.lock().unwrap();
        let i = g
            .stalled
            .iter()
            .position(|(t, _)| t == txid)
            .expect("a waiting payment");
        let (txid, p) = g.stalled.remove(i);
        let height = g.blocks.len() as u32;
        Self::confirm_locked(&mut g, txid, p, height);
    }

    /// `txid` of its group confirms at `height`: the others never will.
    fn confirm_locked(g: &mut Inner, txid: Key32, p: SignedPayment, height: u32) {
        let group = p.group;
        let siblings: Vec<Key32> = g
            .stalled
            .iter()
            .filter(|(_, s)| s.group == group)
            .map(|(t, _)| *t)
            .chain(
                g.signed
                    .iter()
                    .filter(|(_, s)| s.group == group)
                    .map(|(t, _)| *t),
            )
            .chain(std::iter::once(group))
            .filter(|t| *t != txid)
            .collect();
        g.stalled.retain(|(_, s)| s.group != group);
        g.signed.retain(|_, s| s.group != group);
        g.conflicted.extend(siblings);
        if let Some(c) = g.coins.as_mut() {
            c.sent_as(group, txid, height);
        }
        g.payments
            .extend(p.recs.into_iter().map(|r| PaymentRec { txid, height, ..r }));
    }

    /// B10/Q2 test helper: simulate an external transaction spending a stalled payment's
    /// inputs at the current tip height so `payment_status` and `resend_payment` report
    /// `PaymentState::Conflicted` without paying the distribution's recipients.
    /// `check_replacement` will return `Pending` until `PAYMENT_FINALITY` (6) confirmations.
    pub fn conflict_stalled(&self, txid: &Key32) {
        let mut g = self.inner.lock().unwrap();
        let height = g.blocks.len() as u32 - 1;
        if let Some(i) = g.stalled.iter().position(|(t, _)| t == txid) {
            let (id, p) = g.stalled.remove(i);
            let group = p.group;
            let siblings: Vec<Key32> = g
                .stalled
                .iter()
                .filter(|(_, s)| s.group == group)
                .map(|(t, _)| *t)
                .collect();
            g.stalled.retain(|(_, s)| s.group != group);
            g.signed.retain(|_, s| s.group != group);
            g.conflicted.insert(id);
            g.conflict_height.insert(id, height);
            for s in siblings {
                g.conflicted.insert(s);
                g.conflict_height.insert(s, height);
            }
        } else {
            g.conflicted.insert(*txid);
            g.conflict_height.insert(*txid, height);
        }
    }

    /// Q2 test helper: simulate an operator running `bitcoin-cli bumpfee` outside the hub,
    /// replacing the stalled payment `txid` with a new confirmed transaction that pays the
    /// exact same outputs. Returns the replacement txid.
    pub fn replace_stalled_with_paying_tx(&self, txid: &Key32) -> Key32 {
        let mut g = self.inner.lock().unwrap();
        let i = g
            .stalled
            .iter()
            .position(|(t, _)| t == txid)
            .expect("a waiting payment to externally bump");
        let (id, p) = g.stalled.remove(i);
        let group = p.group;
        let siblings: Vec<Key32> = g
            .stalled
            .iter()
            .filter(|(_, s)| s.group == group)
            .map(|(t, _)| *t)
            .collect();
        g.stalled.retain(|(_, s)| s.group != group);
        g.signed.retain(|_, s| s.group != group);
        let k = g.signed_count;
        g.signed_count += 1;
        let outs: Vec<(Vec<u8>, u64)> = p.recs.iter().map(|r| (r.script.clone(), r.sats)).collect();
        let mut seed = b"external-bump".to_vec();
        seed.extend_from_slice(&id.0);
        let raw = sim_tx(&seed, &outs, k as u32);
        let rep_txid = Key32(hubledger::sha256d(&raw));
        let height = g.blocks.len() as u32 - 1;
        g.payments.extend(p.recs.into_iter().map(|r| PaymentRec {
            txid: rep_txid,
            height,
            ..r
        }));
        g.conflicted.insert(id);
        g.external_replacements
            .insert(id, (rep_txid, raw.clone(), height));
        for s in siblings {
            g.conflicted.insert(s);
            g.external_replacements
                .insert(s, (rep_txid, raw.clone(), height));
        }
        rep_txid
    }

    /// Into the block at `height`: the waiting payments that now pay the minimum.
    fn mine_stalled_locked(g: &mut Inner, height: u32) {
        let min = g.min_feerate;
        while let Some(i) = g.stalled.iter().position(|(_, p)| p.feerate >= min) {
            let (txid, p) = g.stalled.remove(i);
            Self::confirm_locked(g, txid, p, height);
        }
    }

    /// A payment of `sats` to `script` from outside the chain's wallets (an
    /// upstream pool paying the hub): in the next block, and the payee's
    /// funds from then on. Returns its txid.
    pub fn pay_external(&self, script: &[u8], sats: u64) -> Hash32 {
        let mut g = self.inner.lock().unwrap();
        let height = g.blocks.len() as u32;
        let mut ser = b"external payment".to_vec();
        ser.extend_from_slice(&(g.payments.len() as u64).to_le_bytes());
        ser.extend_from_slice(script);
        let txid = Key32(hubledger::sha256d(&ser));
        g.payments.push(PaymentRec {
            txid,
            vout: 0,
            script: script.to_vec(),
            sats,
            height,
        });
        g.external_in.push(txid);
        txid.0
    }

    /// The next payment the hub sends leaves its wallet and never reaches the network, as
    /// when its node is killed before relaying it: no block has it until it is sent again.
    pub fn lose_next_payment(&self) {
        self.inner.lock().unwrap().lose_next = true;
    }

    /// The hub's next broadcast of a payment fails as `how` says.
    pub fn fail_next_broadcast(&self, how: BroadcastFailure) {
        self.inner.lock().unwrap().fail_next = Some(how);
    }

    /// The hub's node prunes the blocks below `height`, as Bitcoin Core with `prune` set
    /// does: their headers stay, `coinbase_at` and `block_txs_at` fail as `getblock` does,
    /// and `reward_at` as `getblockstats` does. The auditor's reader, a node of the miner's
    /// own, still has them.
    pub fn prune_below(&self, height: u32) {
        self.inner.lock().unwrap().pruned_below = height;
    }

    /// From now on the hub's node keeps only its newest `blocks` blocks, its prune height
    /// rising with the tip as Core's does.
    pub fn prune_keeping(&self, blocks: u32) {
        self.inner.lock().unwrap().prune_keep = Some(blocks);
    }

    fn pruned_below(g: &Inner) -> u32 {
        let kept = g
            .prune_keep
            .map_or(0, |n| (g.blocks.len() as u32).saturating_sub(n));
        g.pruned_below.max(kept)
    }

    fn check_held(g: &Inner, height: u32) -> Result<()> {
        if height < Self::pruned_below(g) {
            bail!("block {height}: Block not available (pruned data)");
        }
        Ok(())
    }

    /// `getblockstats`' subsidy and fees, from any node: pruned or not.
    fn reward_of(g: &Inner, height: u32) -> Result<(u64, u64)> {
        match g.blocks.get(height as usize) {
            Some(b) => Ok((SUBSIDY, b.totalfee)),
            None => bail!("no block at {height}"),
        }
    }

    /// The hub's node restarts, as Bitcoin Core killed and started again does: a payment it
    /// lost is gone from its wallet too, and the coins it spent are free again until it is
    /// sent once more, if they still are then.
    pub fn restart_node(&self) {
        let mut g = self.inner.lock().unwrap();
        let lost = std::mem::take(&mut g.lost);
        for (txid, p) in lost {
            *g.spent_by_script.entry(p.from_script.clone()).or_default() -= p.total;
            if let Some(c) = g.coins.as_mut() {
                c.free(txid);
            }
            g.forgotten.push((txid, p));
        }
    }

    /// From now on the wallets hold their coins one by one, and one transaction spends at most
    /// `max_inputs` of them, as a standard one spends about 1,465 P2WPKH coins: a payment that
    /// needs more fails with [`TooManyInputs`], as Bitcoin Core's wallet fails it. A wallet's
    /// coins are its matured coinbases, payments from outside once a block has them, and the
    /// change and merged coins of its own payments once a block has those.
    pub fn limit_inputs(&self, max_inputs: usize) {
        self.inner.lock().unwrap().coins = Some(Coins {
            max_inputs,
            spent: HashMap::new(),
            own: Vec::new(),
        });
    }

    /// The coins of `script`'s wallet a payment may spend now, largest first.
    pub fn coins(&self, script: &[u8]) -> Vec<u64> {
        let g = self.inner.lock().unwrap();
        Self::coins_locked(&g, script)
            .into_iter()
            .map(|(_, sats)| sats)
            .collect()
    }

    fn coins_locked(g: &Inner, script: &[u8]) -> Vec<(CoinId, u64)> {
        let Some(c) = &g.coins else {
            return Vec::new();
        };
        let tip = g.blocks.len() as u32 - 1;
        let coinbases = g
            .blocks
            .iter()
            .filter(|b| b.height + g.maturity <= tip)
            .flat_map(|b| {
                b.coinbase_outputs
                    .iter()
                    .enumerate()
                    .filter(|(_, o)| o.script == script)
                    .map(move |(i, o)| ((b.hash, i as u32), o.value))
            });
        let received = g
            .payments
            .iter()
            .filter(|p| p.script == script && p.height <= tip && g.external_in.contains(&p.txid))
            .map(|p| ((p.txid, p.vout), p.sats));
        let own = c
            .own
            .iter()
            .filter(|o| o.wallet == script && o.height.is_some_and(|h| h <= tip))
            .map(|o| (o.id, o.sats));
        let mut coins: Vec<(CoinId, u64)> = coinbases
            .chain(received)
            .chain(own)
            .filter(|(id, _)| !c.spent.contains_key(id))
            .collect();
        coins.sort_by(|a, b| b.1.cmp(&a.1));
        coins
    }

    /// The largest coins of `script`'s wallet until they cover `sats`, and what they hold.
    fn select(g: &Inner, script: &[u8], sats: u64) -> (Vec<CoinId>, u64) {
        let mut chosen = (Vec::new(), 0u64);
        for (id, value) in Self::coins_locked(g, script) {
            if chosen.1 >= sats {
                break;
            }
            chosen.0.push(id);
            chosen.1 += value;
        }
        chosen
    }

    /// How many times the hub asked its node's wallet to fund and sign a payment.
    pub fn sign_calls(&self) -> u64 {
        self.inner.lock().unwrap().sign_calls
    }

    /// Calls to `resend_payment` so far.
    pub fn resend_calls(&self) -> u64 {
        self.inner.lock().unwrap().resend_calls
    }

    /// The fee bumps given back with `release_bump`: each one's txid, and that of the
    /// transaction it was to replace.
    pub fn released_bumps(&self) -> Vec<(Key32, Key32)> {
        self.inner.lock().unwrap().released_bumps.clone()
    }

    /// The chain's clock.
    pub fn clock(&self) -> Clock {
        self.inner.lock().unwrap().clock.clone()
    }

    fn facts(g: &Inner, height: u32) -> Option<BlockFacts> {
        let b = g.blocks.get(height as usize)?;
        let times: Vec<u32> = g.blocks[..=height as usize]
            .iter()
            .map(|b| b.time)
            .collect();
        Some(BlockFacts {
            height,
            time: b.time,
            mediantime: median_time_past(&times, height as usize),
            bits: g.bits,
        })
    }

    /// Matured coinbase value paid to `script`, minus what it already spent.
    pub fn spendable(&self, script: &[u8]) -> u64 {
        let g = self.inner.lock().unwrap();
        Self::spendable_locked(&g, script)
    }

    fn spendable_locked(g: &Inner, script: &[u8]) -> u64 {
        let tip = g.blocks.len() as u32 - 1;
        let matured: u64 = g
            .blocks
            .iter()
            .filter(|b| b.height + g.maturity <= tip)
            .flat_map(|b| b.coinbase_outputs.iter())
            .filter(|o| o.script == script)
            .map(|o| o.value)
            .sum();
        // Confirmed payments from outside the chain's wallets.
        let received: u64 = g
            .payments
            .iter()
            .filter(|p| p.script == script && p.height <= tip && g.external_in.contains(&p.txid))
            .map(|p| p.sats)
            .sum();
        (matured + received).saturating_sub(g.spent_by_script.get(script).copied().unwrap_or(0))
    }

    pub fn payments_to(&self, script: &[u8]) -> Vec<Payment> {
        let g = self.inner.lock().unwrap();
        g.payments
            .iter()
            .filter(|p| p.script == script)
            .map(|p| Payment {
                txid: p.txid,
                vout: p.vout,
                sats: p.sats,
                height: p.height,
            })
            .collect()
    }
}

impl ChainBackend for SimChain {
    fn anchor_script(&self) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn wallet_balances(&self) -> Result<Option<WalletBalances>> {
        Ok(*self.wallet.lock().unwrap())
    }
    fn template(&self) -> Result<Template> {
        let g = self.inner.lock().unwrap();
        let tip = g.blocks.last().unwrap();
        let now = (g.clock.now_ms() / 1000) as u32;
        let wtxids: Vec<Hash32> = g.mempool.iter().map(|t| t.wtxid).collect();
        Ok(Template {
            height: tip.height + 1,
            prev_hash: tip.hash.0,
            version: 0x2000_0000,
            bits: g.bits,
            curtime: now.max(tip.time + 1),
            mintime: tip.time.saturating_sub(3600),
            coinbase_value: SUBSIDY,
            txids: g.mempool.iter().map(|t| t.txid).collect(),
            txs: g.mempool.iter().map(|t| t.raw.clone()).collect(),
            witness_commitment: Some(witness_commitment_script(&wtxids)),
            wtxids,
        })
    }

    fn tip(&self) -> Result<(u32, Hash32)> {
        let g = self.inner.lock().unwrap();
        let t = g.blocks.last().unwrap();
        Ok((t.height, t.hash.0))
    }

    fn submit_block(&self, block: &[u8]) -> Result<Option<String>> {
        let (header, txs) = match btc::parse_block(block) {
            Ok(b) => b,
            Err(e) => return Ok(Some(format!("bad-blk: {e:?}"))),
        };
        if txs.is_empty() {
            return Ok(Some("bad-blk-length".into()));
        }
        let hash = Key32(header.hash());
        let mut g = self.inner.lock().unwrap();
        if g.by_hash.contains_key(&hash) {
            return Ok(Some("duplicate".into()));
        }
        let tip = g.blocks.last().unwrap().clone();
        if header.prev_hash != tip.hash.0 {
            return Ok(Some("prev-blk-not-tip".into()));
        }
        if header.bits != g.bits || !meets(&hash.0, from_compact(g.bits)) {
            return Ok(Some("high-hash".into()));
        }
        let txids: Vec<Hash32> = txs.iter().map(|t| t.txid).collect();
        if btc::merkle_root_from_branch(&txids[0], &btc::merkle_branch(&txids[1..]))
            != header.merkle_root
        {
            return Ok(Some("bad-txnmrklroot".into()));
        }
        // Every other transaction comes from the mempool; the witness
        // commitment, when the coinbase has one, commits their wtxids.
        let mut wtxids = Vec::new();
        for txid in &txids[1..] {
            match g.mempool.iter().find(|t| t.txid == *txid) {
                Some(t) => wtxids.push(t.wtxid),
                None => return Ok(Some("bad-txns-inputs-missingorspent".into())),
            }
        }
        let outs = txs[0].outputs.clone();
        match outs
            .iter()
            .rev()
            .find(|o| btc::is_witness_commitment(&o.script))
        {
            Some(o) if o.script[..38] != witness_commitment_script(&wtxids)[..] => {
                return Ok(Some("bad-witness-merkle-match".into()))
            }
            None if wtxids.iter().zip(&txids[1..]).any(|(w, t)| w != t) => {
                return Ok(Some("unexpected-witness".into()))
            }
            _ => {}
        }
        let total: u64 = outs.iter().map(|o| o.value).sum();
        if total > SUBSIDY {
            return Ok(Some("bad-cb-amount".into()));
        }
        let height = tip.height + 1;
        g.by_hash.insert(hash, height);
        g.blocks.push(SimBlock {
            hash,
            height,
            time: header.time,
            coinbase_outputs: outs,
            external: false,
            totalfee: 0,
        });
        g.mempool.retain(|t| !txids.contains(&t.txid));
        g.new_tip();
        Ok(None)
    }

    fn coinbase_at(&self, height: u32) -> Result<Option<(Hash32, Vec<TxOut>)>> {
        let g = self.inner.lock().unwrap();
        Self::check_held(&g, height)?;
        Ok(g.blocks
            .get(height as usize)
            .map(|b| (b.hash.0, b.coinbase_outputs.clone())))
    }

    fn prune_height(&self) -> Result<Option<u32>> {
        let g = self.inner.lock().unwrap();
        let low = Self::pruned_below(&g);
        Ok((low > 0).then_some(low))
    }

    fn header_at(&self, height: u32) -> Result<Option<hub_api::chain::HeaderInfo>> {
        let g = self.inner.lock().unwrap();
        Ok(
            Self::facts(&g, height).map(|facts| hub_api::chain::HeaderInfo {
                hash: g.blocks[height as usize].hash.0,
                facts,
            }),
        )
    }

    fn reward_at(&self, height: u32) -> Result<(u64, u64)> {
        let g = self.inner.lock().unwrap();
        Self::check_held(&g, height)?;
        Self::reward_of(&g, height)
    }

    fn block_txs_at(&self, height: u32) -> Result<Option<(Hash32, Vec<btc::BlockTx>)>> {
        let hash = {
            let g = self.inner.lock().unwrap();
            Self::check_held(&g, height)?;
            match g.blocks.get(height as usize) {
                Some(b) => b.hash,
                None => return Ok(None),
            }
        };
        let txs = auditor::node::BlockReader::block_txs(self, &hash)?;
        Ok(Some((hash.0, txs)))
    }

    /// The "transaction" is the chain's own serialization of the payment, its txid that
    /// serialization's hash.
    fn sign_payments(&self, from_script: &[u8], outputs: &[TxOut]) -> Result<(Hash32, Vec<u8>)> {
        let mut g = self.inner.lock().unwrap();
        g.sign_calls += 1;
        let total: u64 = outputs.iter().map(|o| o.value).sum();
        let avail = Self::spendable_locked(&g, from_script);
        if total > avail {
            bail!("insufficient matured funds: need {total}, have {avail}");
        }
        let (inputs, covered) = Self::select(&g, from_script, total);
        if let Some(c) = &g.coins {
            if covered < total {
                bail!("insufficient confirmed coins: need {total}, have {covered}");
            }
            if inputs.len() > c.max_inputs {
                return Err(TooManyInputs(format!(
                    "{} coins for {total} sats, at most {} to a transaction",
                    inputs.len(),
                    c.max_inputs
                ))
                .into());
            }
        }
        let k = g.signed_count;
        g.signed_count += 1;
        let ordered: Vec<(Vec<u8>, u64)> = Self::order(&g, outputs.len(), k)
            .into_iter()
            .map(|i| (outputs[i].script.clone(), outputs[i].value))
            .collect();
        let mut seed = from_script.to_vec();
        seed.extend_from_slice(&k.to_le_bytes());
        let raw = sim_tx(&seed, &ordered, k as u32);
        let txid = Key32(hubledger::sha256d(&raw));
        let recs: Vec<PaymentRec> = ordered
            .iter()
            .enumerate()
            .map(|(i, (script, sats))| PaymentRec {
                txid,
                vout: i as u32,
                script: script.clone(),
                sats: *sats,
                height: 0,
            })
            .collect();
        *g.spent_by_script.entry(from_script.to_vec()).or_default() += total;
        if let Some(c) = g.coins.as_mut() {
            c.spent.extend(inputs.iter().map(|id| (*id, txid)));
            if covered > total {
                c.own.push(OwnCoin {
                    id: (txid, u32::MAX),
                    wallet: from_script.to_vec(),
                    sats: covered - total,
                    height: None,
                });
            }
        }
        let feerate = g.sign_feerate;
        g.feerates.insert(txid, feerate);
        let p = SignedPayment {
            from_script: from_script.to_vec(),
            total,
            recs,
            inputs,
            merge: false,
            feerate,
            group: txid,
        };
        g.history.insert(txid, p.clone());
        g.signed.insert(txid, p);
        Ok((txid.0, raw))
    }

    /// Batches of the largest coins, each paid whole, with no fee, to a script of its own. The
    /// wallet is the payout script's, as `sign_payments`'s `from_script` names it. Only with
    /// [`SimChain::limit_inputs`].
    fn sign_consolidation(&self, sats: u64, avoid_script: &[u8]) -> Result<Vec<Consolidation>> {
        let mut g = self.inner.lock().unwrap();
        let Some(max) = g.coins.as_ref().map(|c| c.max_inputs) else {
            bail!("this chain's wallets hold no coins one by one (SimChain::limit_inputs)");
        };
        let (chosen, _) = Self::select(&g, avoid_script, sats);
        if chosen.len() <= 1 {
            return Ok(Vec::new());
        }
        let values: HashMap<CoinId, u64> =
            Self::coins_locked(&g, avoid_script).into_iter().collect();
        let mut merges = Vec::new();
        for batch in chosen.chunks(max.min(CONSOLIDATION_MAX_INPUTS)) {
            if batch.len() < 2 {
                continue;
            }
            let sum: u64 = batch.iter().map(|id| values[id]).sum();
            let k = g.signed_count;
            g.signed_count += 1;
            let mut seed = b"merge".to_vec();
            seed.extend_from_slice(avoid_script);
            seed.extend_from_slice(&k.to_le_bytes());
            // A new address of the wallet's own, never the one it was asked to avoid.
            let mut to = vec![0x00, 0x14];
            to.extend_from_slice(&hubledger::sha256(&seed)[..20]);
            let raw = sim_tx(&seed, &[(to.clone(), sum)], k as u32);
            let txid = Key32(hubledger::sha256d(&raw));
            assert_ne!(to, avoid_script);
            let c = g.coins.as_mut().unwrap();
            c.spent.extend(batch.iter().map(|id| (*id, txid)));
            c.own.push(OwnCoin {
                id: (txid, 0),
                wallet: avoid_script.to_vec(),
                sats: sum,
                height: None,
            });
            let recs = vec![PaymentRec {
                txid,
                vout: 0,
                script: to,
                sats: sum,
                height: 0,
            }];
            let feerate = g.sign_feerate;
            g.feerates.insert(txid, feerate);
            let p = SignedPayment {
                from_script: avoid_script.to_vec(),
                total: 0,
                recs,
                inputs: batch.to_vec(),
                merge: true,
                feerate,
                group: txid,
            };
            g.history.insert(txid, p.clone());
            g.signed.insert(txid, p);
            merges.push(Consolidation {
                txid: txid.0,
                raw,
                inputs: batch.len(),
            });
        }
        Ok(merges)
    }

    /// In the tip block, unless [`SimChain::lose_next_payment`] or
    /// [`SimChain::fail_next_broadcast`] says otherwise.
    fn broadcast_payment(&self, raw: &[u8]) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        let fail = g.fail_next.take();
        if fail == Some(BroadcastFailure::Unsent) {
            bail!("connection refused");
        }
        let txid = Key32(hubledger::sha256d(raw));
        let Some(p) = g.signed.remove(&txid) else {
            bail!("no signed payment {}", txid.short());
        };
        let height = g.blocks.len() as u32 - 1 + u32::from(p.merge);
        if std::mem::take(&mut g.lose_next) {
            g.lost.push((txid, p));
        } else if p.feerate < g.min_feerate {
            // It waits; what of its group waits too stays in some miners' mempools, and
            // whichever of them a block takes first is the one that confirms.
            g.stalled.push((txid, p));
        } else if p.group != txid || g.stalled.iter().any(|(_, s)| s.group == p.group) {
            // A fee bump that pays enough: in the next block, in place of what it replaces.
            let next = g.blocks.len() as u32;
            Self::confirm_locked(&mut g, txid, p, next);
        } else {
            if let Some(c) = g.coins.as_mut() {
                c.sent(txid, height);
            }
            g.payments
                .extend(p.recs.into_iter().map(|r| PaymentRec { height, ..r }));
        }
        if fail == Some(BroadcastFailure::ReplyLost) {
            bail!("connection reset");
        }
        Ok(())
    }

    /// A bump holds no coins of its own here: as [`ChainBackend::release_payment`].
    fn release_bump(&self, raw: &[u8], replaced: &[u8]) -> Result<()> {
        let pair = (
            Key32(hubledger::sha256d(raw)),
            Key32(hubledger::sha256d(replaced)),
        );
        self.inner.lock().unwrap().released_bumps.push(pair);
        // One sent holds nothing here; one signed and not sent, its coins.
        if !self.inner.lock().unwrap().signed.contains_key(&pair.0) {
            return Ok(());
        }
        self.release_payment(raw)
    }

    fn release_payment(&self, raw: &[u8]) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        let txid = Key32(hubledger::sha256d(raw));
        let Some(p) = g.signed.remove(&txid) else {
            bail!("no signed payment {}", txid.short());
        };
        *g.spent_by_script.entry(p.from_script).or_default() -= p.total;
        if let Some(c) = g.coins.as_mut() {
            c.free(txid);
            c.own.retain(|o| o.id.0 != txid);
        }
        Ok(())
    }

    fn payment_status(&self, txid: &Hash32) -> Result<PaymentState> {
        let g = self.inner.lock().unwrap();
        let tip = g.blocks.len() as u32 - 1;
        if let Some(p) = g.payments.iter().find(|p| p.txid.0 == *txid) {
            return Ok(if p.height <= tip {
                PaymentState::Confirmed(p.height)
            } else {
                PaymentState::Pending
            });
        }
        if g.conflicted.contains(&Key32(*txid)) {
            return Ok(PaymentState::Conflicted);
        }
        Ok(PaymentState::Pending)
    }

    fn check_replacement(
        &self,
        txid: &Hash32,
        expected: &[TxOut],
    ) -> Result<hub_api::chain::ReplacementCheck> {
        use hub_api::chain::{
            outputs_cover_distribution, tx_of, ReplacementCheck, PAYMENT_FINALITY,
        };
        let g = self.inner.lock().unwrap();
        let tip = g.blocks.len() as u32 - 1;
        if let Some((rep_txid, raw, height)) = g.external_replacements.get(&Key32(*txid)) {
            if *height <= tip {
                if let Some(tx) = tx_of(raw) {
                    if outputs_cover_distribution(&tx.outputs, expected) {
                        return Ok(ReplacementCheck::PaidByReplacement {
                            txid: rep_txid.0,
                            raw: raw.clone(),
                            height: *height,
                        });
                    }
                }
            }
            return Ok(ReplacementCheck::Pending);
        }
        if let Some(&h) = g.conflict_height.get(&Key32(*txid)) {
            let confs = tip.saturating_add(1).saturating_sub(h);
            return Ok(if confs >= PAYMENT_FINALITY {
                ReplacementCheck::NotPaid
            } else {
                ReplacementCheck::Pending
            });
        }
        Ok(ReplacementCheck::Pending)
    }

    fn payment_fee(&self, raw: &[u8]) -> Result<Option<PaidFee>> {
        let g = self.inner.lock().unwrap();
        let txid = Key32(hubledger::sha256d(raw));
        Ok(g.feerates.get(&txid).map(|r| PaidFee {
            fee_sats: (r * SIM_VSIZE as f64).ceil() as u64,
            feerate_sat_vb: *r,
        }))
    }

    /// The same payments (or merged coins) at `bump.feerate_sat_vb`, of the same group: at
    /// most one of the group confirms. A distribution's must name the same payouts.
    fn bump_payment(&self, bump: &Bump<'_>) -> Result<(Hash32, Vec<u8>)> {
        // As Bitcoin Core's wallet is asked: never over the cap.
        if bump.feerate_sat_vb > bump.max_feerate_sat_vb as f64 {
            bail!("a fee bump over wallet.max_feerate_sat_vb");
        }
        let mut g = self.inner.lock().unwrap();
        let replaced = Key32(hubledger::sha256d(bump.raw));
        let Some(p) = g
            .stalled
            .iter()
            .find(|(t, _)| *t == replaced)
            .map(|(_, p)| p.clone())
            .or_else(|| {
                g.lost
                    .iter()
                    .find(|(t, _)| *t == replaced)
                    .map(|(_, p)| p.clone())
            })
        else {
            bail!("no waiting payment {}", replaced.short());
        };
        if !p.merge {
            let mut want: Vec<(Vec<u8>, u64)> = bump
                .payouts
                .iter()
                .map(|o| (o.script.clone(), o.value))
                .collect();
            let mut have: Vec<(Vec<u8>, u64)> =
                p.recs.iter().map(|r| (r.script.clone(), r.sats)).collect();
            want.sort();
            have.sort();
            if want != have {
                bail!("a fee bump must pay what the payment it replaces paid");
            }
        }
        let k = g.signed_count;
        g.signed_count += 1;
        // The same coin as what it replaces, and its outputs in an order of their own when the
        // wallets shuffle them: reversed.
        let mut ordered: Vec<(Vec<u8>, u64)> =
            p.recs.iter().map(|r| (r.script.clone(), r.sats)).collect();
        if g.shuffle {
            ordered.reverse();
        }
        let raw = sim_tx(&p.group.0, &ordered, k as u32);
        let txid = Key32(hubledger::sha256d(&raw));
        g.feerates.insert(txid, bump.feerate_sat_vb);
        let recs = ordered
            .into_iter()
            .enumerate()
            .map(|(i, (script, sats))| PaymentRec {
                txid,
                vout: i as u32,
                script,
                sats,
                height: 0,
            })
            .collect();
        let bumped = SignedPayment {
            total: 0,
            recs,
            feerate: bump.feerate_sat_vb,
            ..p
        };
        g.history.insert(txid, bumped.clone());
        g.signed.insert(txid, bumped);
        Ok((txid.0, raw))
    }

    /// A lost payment sent again, or one signed and never sent, is in the next block.
    fn resend_payment(&self, txid: &Hash32, raw: Option<&[u8]>) -> Result<PaymentState> {
        let mut g = self.inner.lock().unwrap();
        g.resend_calls += 1;
        let tip = g.blocks.len() as u32 - 1;
        if g.conflicted.contains(&Key32(*txid)) {
            return Ok(PaymentState::Conflicted);
        }
        if g.stalled.iter().any(|(t, _)| t.0 == *txid) {
            return Ok(PaymentState::Pending);
        }
        if let Some(p) = g.payments.iter().find(|p| p.txid.0 == *txid) {
            return Ok(if p.height <= tip {
                PaymentState::Confirmed(p.height)
            } else {
                PaymentState::Pending
            });
        }
        let recs = if let Some(i) = g.lost.iter().position(|(id, _)| id.0 == *txid) {
            g.lost.remove(i).1.recs
        } else if let Some(i) = g
            .forgotten
            .iter()
            .position(|(id, _)| id.0 == *txid && raw.is_some())
        {
            // Its coins must still be there: another payment may have spent them.
            let (_, p) = g.forgotten.remove(i);
            let avail = Self::spendable_locked(&g, &p.from_script);
            let respent = g
                .coins
                .as_ref()
                .is_some_and(|c| p.inputs.iter().any(|id| c.spent.contains_key(id)));
            if p.total > avail || respent {
                g.forgotten.push((Key32(*txid), p));
                bail!("sendrawtransaction: -25 bad-txns-inputs-missingorspent");
            }
            *g.spent_by_script.entry(p.from_script.clone()).or_default() += p.total;
            if let Some(c) = g.coins.as_mut() {
                c.spent
                    .extend(p.inputs.iter().map(|id| (*id, Key32(*txid))));
            }
            p.recs
        } else if raw.is_some_and(|r| hubledger::sha256d(r) == *txid) {
            match g.signed.remove(&Key32(*txid)) {
                Some(p) => p.recs,
                None => bail!("no payment {}", hex::encode(txid)),
            }
        } else {
            bail!("no payment {}", hex::encode(txid));
        };
        if let Some(c) = g.coins.as_mut() {
            c.sent(Key32(*txid), tip + 1);
        }
        g.payments.extend(recs.into_iter().map(|r| PaymentRec {
            height: tip + 1,
            ..r
        }));
        Ok(PaymentState::Pending)
    }
}

/// The auditor reads the sim chain as it would a node: each block holds its
/// coinbase and the hub's payment transactions recorded at its height.
impl auditor::node::BlockReader for SimChain {
    fn tip(&self) -> Result<u32> {
        Ok(self.height())
    }

    fn block_hash(&self, height: u32) -> Result<Key32> {
        let g = self.inner.lock().unwrap();
        match g.blocks.get(height as usize) {
            Some(b) => Ok(b.hash),
            None => bail!("no block at {height}"),
        }
    }

    fn header_facts(&self, height: u32) -> Result<BlockFacts> {
        let g = self.inner.lock().unwrap();
        Self::facts(&g, height).ok_or_else(|| anyhow::anyhow!("no block at {height}"))
    }

    /// The auditor's own node has every block.
    fn reward(&self, height: u32) -> Result<(u64, u64)> {
        Self::reward_of(&self.inner.lock().unwrap(), height)
    }

    fn block_txs(&self, hash: &Key32) -> Result<Vec<btc::BlockTx>> {
        let g = self.inner.lock().unwrap();
        let Some(&height) = g.by_hash.get(hash) else {
            bail!("no block {}", hash.short());
        };
        let b = &g.blocks[height as usize];
        let mut txs = vec![btc::BlockTx {
            txid: hubledger::sha256d(&[&hash.0[..], b"coinbase"].concat()),
            outputs: b.coinbase_outputs.clone(),
        }];
        for p in g.payments.iter().filter(|p| p.height == height) {
            if txs.last().map(|t| t.txid) != Some(p.txid.0) {
                txs.push(btc::BlockTx {
                    txid: p.txid.0,
                    outputs: vec![],
                });
            }
            txs.last_mut().unwrap().outputs.push(TxOut {
                value: p.sats,
                script: p.script.clone(),
            });
        }
        Ok(txs)
    }
}

impl ChainView for SimChain {
    fn tip_height(&self) -> u32 {
        self.height()
    }

    fn block_height(&self, hash: &Key32) -> Option<u32> {
        self.inner.lock().unwrap().by_hash.get(hash).copied()
    }
}
