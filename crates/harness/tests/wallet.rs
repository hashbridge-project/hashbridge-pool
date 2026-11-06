//! The BDK wallet paying a real ledger: a distribution recorded before it leaves, sent once
//! whatever a crash does, and the hub's own money swept to cold storage. The chain here is
//! one the test mines, of real blocks; `scripts/regtest-smoke.sh` with `BDK=1` does this
//! against Bitcoin Core, with the auditor reading the result. Without `descriptor_file`,
//! `bitcoind`'s wallet on a [`SimChain`], recorded before it is sent and followed until a
//! block has it; `scripts/regtest-smoke.sh` without `BDK` on Core's own wallet.

use anyhow::{Context, Result};
use bdk_wallet::bitcoin::block::{Header, Version};
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::{
    absolute, transaction, Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence,
    Transaction, TxIn, TxMerkleNode, Witness,
};
use harness::chain::{BroadcastFailure, SimChain};
use harness::load::{bits_for, hub_config};
use hub_api::state::{EntryKind, LedgerEntry, ScriptHex, WindowPayoutRow};
use hub_api::store::Store;
use hub_api::wallet::{self, HubWallet, WalletNode};
use hub_api::{Engine, HubConfig};
use hubledger::types::Path;
use hubledger::util::Clock;
use hubledger::Key32;
use std::sync::{Arc, Mutex};

/// A chain of coinbases; the test mines on it and reads what it was sent.
#[derive(Default)]
struct Node {
    blocks: Mutex<Vec<Block>>,
    sent: Mutex<Vec<Transaction>>,
    /// Blocks below this height are pruned: their hashes stay, the blocks are gone.
    pruned_below: Mutex<u32>,
}

impl Node {
    fn new() -> Arc<Self> {
        let node = Arc::new(Self::default());
        node.mine(&ScriptBuf::new(), 0, vec![]);
        node
    }

    fn mine(&self, script: &ScriptBuf, sats: u64, txs: Vec<Transaction>) {
        let mut blocks = self.blocks.lock().unwrap();
        let height = blocks.len() as u32;
        let prev = blocks
            .last()
            .map_or(BlockHash::all_zeros(), |b| b.block_hash());
        let mut txdata = vec![Transaction {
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
        }];
        txdata.extend(txs);
        let mut block = Block {
            header: Header {
                version: Version::TWO,
                prev_blockhash: prev,
                merkle_root: TxMerkleNode::all_zeros(),
                time: 1_700_000_000 + height,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata,
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        blocks.push(block);
    }

    fn sent(&self) -> Vec<Transaction> {
        self.sent.lock().unwrap().clone()
    }
}

impl WalletNode for Node {
    fn tip(&self) -> Result<u32> {
        Ok(self.blocks.lock().unwrap().len() as u32 - 1)
    }
    fn syncing(&self) -> Result<bool> {
        Ok(false)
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
        let blocks = self.blocks.lock().unwrap();
        let height = blocks
            .iter()
            .position(|b| &b.block_hash() == hash)
            .context("no such block")?;
        anyhow::ensure!(
            height as u32 >= *self.pruned_below.lock().unwrap(),
            "Block not available (pruned data)"
        );
        Ok(blocks[height].clone())
    }
    fn prune_height(&self) -> Result<Option<u32>> {
        let p = *self.pruned_below.lock().unwrap();
        Ok((p > 0).then_some(p))
    }
    fn fee_rate(&self, _target_blocks: u32) -> Result<Option<f64>> {
        Ok(Some(2.0))
    }
    fn broadcast(&self, tx: &Transaction) -> Result<()> {
        self.sent.lock().unwrap().push(tx.clone());
        Ok(())
    }
}

fn script_of(byte: u8) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend([byte; 20]);
    s
}

struct Hub {
    dir: std::path::PathBuf,
    cfg: HubConfig,
    payout: ScriptBuf,
    node: Arc<Node>,
    engine: Mutex<Engine>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A hub whose wallet holds one mature coinbase of `funds` sats.
fn hub(name: &str, funds: u64, cold: Option<&str>) -> Hub {
    let dir = std::env::temp_dir().join(format!(
        "hb-wallet-{name}-{}-{}",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (external, change) = wallet::new_descriptors("regtest").unwrap();
    let file = dir.join("wallet.desc");
    std::fs::write(&file, format!("{external}\n{change}\n")).unwrap();
    let address = wallet::first_address(&external, &change, "regtest").unwrap();

    let mut cfg = hub_config(None, "normal", 1);
    cfg.identity.payout_script = None;
    cfg.identity.payout_address = Some(address.clone());
    cfg.wallet.descriptor_file = Some(file.to_str().unwrap().into());
    cfg.wallet.state_file = Some(dir.join("wallet.db").to_str().unwrap().into());
    cfg.wallet.birth_height = Some(0);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.cold_sweep_address = cold.map(str::to_string);
    cfg.wallet.cold_sweep_min_sats = 10_000;
    cfg.wallet.cold_keep_sats = 50_000;
    cfg.validate().unwrap();

    let payout = ScriptBuf::from_bytes(cfg.payout_script().unwrap());
    let node = Node::new();
    node.mine(&payout, funds, vec![]);
    // Mature, and long enough ago that the ledger has had its chance to credit it.
    for _ in 0..300 {
        node.mine(&ScriptBuf::new(), 0, vec![]);
    }
    let key = cfg.hub_key().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    let engine = Engine::new(cfg.clone(), key, chain, None, None).unwrap();
    Hub {
        dir,
        cfg,
        payout,
        node,
        engine: Mutex::new(engine),
    }
}

impl Hub {
    fn wallet(&self) -> HubWallet {
        HubWallet::open(
            &self.cfg.wallet,
            "regtest",
            self.payout.as_bytes(),
            None,
            self.node.clone(),
        )
        .unwrap()
    }

    fn credit(&self, id: u8, sats: i64) -> Key32 {
        let npub = Key32([id; 32]);
        let mut e = self.engine.lock().unwrap();
        e.state.pay_scripts.insert(npub, ScriptHex(script_of(id)));
        let created_ms = e.now();
        e.state.push_entries([LedgerEntry {
            npub,
            path: Path::Federation,
            kind: EntryKind::Credit,
            sats,
            block_hash: None,
            snapshot_seq: None,
            txid: None,
            created_ms,
            period_day: None,
        }]);
        npub
    }

    fn balance(&self, npub: &Key32) -> i64 {
        self.engine.lock().unwrap().state.balance(npub)
    }
}

#[test]
fn a_distribution_pays_the_ledger_once_whatever_a_crash_does() {
    let h = hub("once", 5_000_000, None);
    let (a, b) = (h.credit(1, 1_000_000), h.credit(2, 500_000));
    let mut w = h.wallet();

    // Paid exactly, and recorded in the same step.
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sent = h.node.sent();
    assert_eq!(sent.len(), 1, "one transaction");
    let tx = sent[0].clone();
    let paid = |script: Vec<u8>| {
        tx.output
            .iter()
            .find(|o| o.script_pubkey.as_bytes() == &script[..])
            .map(|o| o.value.to_sat())
    };
    assert_eq!(paid(script_of(1)), Some(1_000_000));
    assert_eq!(paid(script_of(2)), Some(500_000));
    assert_eq!((h.balance(&a), h.balance(&b)), (0, 0));
    {
        let e = h.engine.lock().unwrap();
        assert_eq!(e.state.distributions.len(), 1);
        assert_eq!(
            e.state.distributions[0].txid.0,
            tx.compute_txid().to_byte_array()
        );
        for o in &e.state.distributions[0].outputs {
            assert_eq!(
                tx.output[o.vout as usize].script_pubkey.as_bytes(),
                &o.script[..],
                "vout {}",
                o.vout
            );
        }
        assert_eq!(e.unconfirmed_wallet_txs().len(), 1);
    }

    // With nothing new on the chain it has nothing to do.
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(h.node.sent().len(), 1);

    // Until the chain has it, each new block sends it again, and no new one is made.
    h.node.mine(&ScriptBuf::new(), 0, vec![]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sent = h.node.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].compute_txid(), tx.compute_txid());
    assert_eq!(h.engine.lock().unwrap().state.distributions.len(), 1);

    // A crash after the ledger was written but before the wallet's state was: the wallet
    // comes back knowing nothing of it, finds it recorded, and does not spend its coins.
    drop(w);
    std::fs::remove_file(h.cfg.wallet.state_file.as_deref().unwrap()).unwrap();
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sent = h.node.sent();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[2].compute_txid(), tx.compute_txid());
    assert!(
        w.spendable() < 5_000_000 - 1_500_000,
        "{} spendable: the recorded transaction's inputs are free again",
        w.spendable()
    );

    // Mined, it is done with.
    h.node.mine(&ScriptBuf::new(), 0, vec![tx.clone()]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(h.node.sent().len(), 3, "not sent again once confirmed");
    assert!(h.engine.lock().unwrap().unconfirmed_wallet_txs().is_empty());
}

/// From now on the hub's database refuses to write a distribution, as a full disk would.
fn fail_distribution_writes(e: &Engine) {
    e.store()
        .conn()
        .execute_batch(
            "CREATE TRIGGER full_disk BEFORE INSERT ON distributions
             BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;",
        )
        .unwrap();
}

/// A distribution the hub cannot write leaves no transaction behind for the wallet to send
/// again: one kept without the ledger entries that pay it would be sent with its balances still
/// owed, and they would be paid a second time.
#[test]
fn a_distribution_it_cannot_record_keeps_no_transaction() {
    let h = hub("unrecorded-tx", 5_000_000, None);
    h.credit(1, 1_000_000);
    fail_distribution_writes(&h.engine.lock().unwrap());
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let e = h.engine.lock().unwrap();
    assert!(e.storage_error.is_some());
    assert!(
        e.unconfirmed_wallet_txs().is_empty(),
        "a transaction kept without its ledger entries"
    );
}

/// Nor is it sent, and the ledger still owes what it would have paid. A hub whose database has
/// failed pays nothing more.
#[test]
fn a_distribution_it_cannot_record_is_not_sent() {
    let h = hub("unrecorded-send", 5_000_000, None);
    let a = h.credit(1, 1_000_000);
    fail_distribution_writes(&h.engine.lock().unwrap());
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(h.node.sent().is_empty(), "not sent");
    assert_eq!(h.balance(&a), 1_000_000, "still owed");
    assert!(h.engine.lock().unwrap().state.distributions.is_empty());
    h.node.mine(&ScriptBuf::new(), 0, vec![]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(h.node.sent().is_empty(), "nor on the next cycle");
}

#[test]
fn a_distribution_it_cannot_fund_leaves_the_ledger_alone() {
    let h = hub("unfunded", 100_000, None);
    let a = h.credit(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(h.node.sent().is_empty());
    assert_eq!(h.balance(&a), 1_000_000, "still owed");
    let e = h.engine.lock().unwrap();
    assert!(e.state.distributions.is_empty());
    let alerts = e.alerts.iter().filter(|m| m.contains("not sent")).count();
    assert_eq!(alerts, 1, "once, not every cycle: {:?}", e.alerts);
}

#[test]
fn what_is_not_owed_goes_to_cold_storage_and_what_is_owed_does_not() {
    let cold = hubledger::btc::script_to_address(&script_of(9), "regtest").unwrap();
    let h = hub("sweep", 5_000_000, Some(&cold));
    // Owed, but this account has no payout script yet: credited, not paid.
    let waiting = Key32([3; 32]);
    {
        let mut e = h.engine.lock().unwrap();
        let created_ms = e.now();
        e.state.push_entries([LedgerEntry {
            npub: waiting,
            path: Path::Federation,
            kind: EntryKind::Credit,
            sats: 200_000,
            block_hash: None,
            snapshot_seq: None,
            txid: None,
            created_ms,
            period_day: None,
        }]);
    }
    h.credit(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();

    let sent = h.node.sent();
    assert_eq!(sent.len(), 2, "the distribution and the sweep");
    let swept: u64 = sent[1]
        .output
        .iter()
        .filter(|o| o.script_pubkey.as_bytes() == &script_of(9)[..])
        .map(|o| o.value.to_sat())
        .sum();
    // All but the fee of the distribution, what is still owed, and what is kept for fees,
    // which the sweep's own fee comes out of.
    let after = w.spendable();
    assert!(swept > 3_700_000 && swept < 3_750_000, "swept {swept}");
    assert!(
        (200_000 + 49_000..=200_000 + 50_000).contains(&after),
        "{after} left, with 250,000 owed or kept"
    );

    let metrics = h.engine.lock().unwrap().metrics_text();
    assert!(metrics.contains("hb_owed_sats 200000"), "{metrics}");
    assert!(metrics.contains("hb_wallet_spendable_sats "), "{metrics}");

    // Nothing more to sweep on the next round.
    wallet::cycle(&h.engine, &mut w).unwrap();
    let again = h.node.sent();
    let sweeps = again
        .iter()
        .filter(|t| {
            t.output
                .iter()
                .any(|o| o.script_pubkey.as_bytes() == &script_of(9)[..])
        })
        .map(|t| t.compute_txid())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(sweeps.len(), 1, "one sweep");
}

/// Its ticks must not pay as well, through `bitcoind`'s wallet.
#[test]
fn with_a_bdk_wallet_the_engine_does_not_pay_by_itself() {
    let h = hub("tick", 5_000_000, None);
    let a = h.credit(1, 1_000_000);
    h.engine.lock().unwrap().tick();
    assert_eq!(h.balance(&a), 1_000_000);
    assert!(h.engine.lock().unwrap().state.distributions.is_empty());
    assert_eq!(h.engine.lock().unwrap().hub_body()["wallet"], "bdk");
}

/// Without `descriptor_file`, `bitcoind`'s wallet pays. A distribution its node
/// lost, killed before relaying it, is sent again at the next block rather than in the 12 to
/// 36 hours Bitcoin Core takes to resend it by itself, and is paid once. One in no block an
/// hour on is alerted, once, by the txid Core shows.
#[test]
fn with_bitcoind_a_distribution_the_node_lost_is_sent_again() {
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.pay_external(&cfg.payout_script().unwrap(), 5_000_000);
    chain.advance(1);
    let key = cfg.hub_key().unwrap();
    let clock = Clock::default();
    let mut e = Engine::with_clock(cfg, key, chain.clone(), None, None, clock.clone()).unwrap();
    let npub = Key32([1; 32]);
    e.state.pay_scripts.insert(npub, ScriptHex(script_of(1)));
    let created_ms = e.now();
    e.state.push_entries([LedgerEntry {
        npub,
        path: Path::Federation,
        kind: EntryKind::Credit,
        sats: 1_000_000,
        block_hash: None,
        snapshot_seq: None,
        txid: None,
        created_ms,
        period_day: None,
    }]);

    // Sent and recorded, and lost.
    chain.lose_next_payment();
    e.tick();
    assert_eq!(e.state.distributions.len(), 1);
    assert_eq!(e.state.balance(&npub), 0);
    assert!(chain.payments_to(&script_of(1)).is_empty());
    assert_eq!(e.unconfirmed_distributions().len(), 1);

    // An hour on, the next block sends it again, and the one after confirms it.
    clock.advance_ms(3_600_000);
    chain.advance(1);
    e.tick();
    let paid = chain.payments_to(&script_of(1));
    assert_eq!(paid.len(), 1, "sent again");
    assert_eq!(paid[0].txid, e.state.distributions[0].txid);
    assert_eq!(paid[0].sats, 1_000_000);
    let shown = hubledger::btc::display_hex(&paid[0].txid.0);
    assert_eq!(e.alerts.len(), 1, "{:?}", e.alerts);
    assert!(e.alerts[0].contains(&shown), "{:?} names {shown}", e.alerts);
    chain.advance(1);
    e.tick();
    assert!(e.unconfirmed_distributions().is_empty(), "confirmed");
    assert_eq!(e.state.distributions.len(), 1, "paid once");
    assert_eq!(chain.payments_to(&script_of(1)).len(), 1);
    assert_eq!(e.alerts.len(), 1, "alerted once: {:?}", e.alerts);
}

/// A hub on `bitcoind`'s wallet, with 5,000,000 sats in it and its database in `db`, whose ledger
/// owes miner 1 a million sats.
fn bitcoind_hub(db: &str) -> (HubConfig, Arc<SimChain>) {
    let mut cfg = hub_config(Some(db.into()), "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.pay_external(&cfg.payout_script().unwrap(), 5_000_000);
    chain.advance(1);
    // Started once, so that the database has a ledger to credit.
    let key = cfg.hub_key().unwrap();
    drop(Engine::new(cfg.clone(), key.clone(), chain.clone(), None, None).unwrap());
    let npub = Key32([1; 32]);
    let block_hash = Key32([9; 32]);
    let mut store = Store::open(Some(db), "normal", key.pubkey()).unwrap();
    let credit = LedgerEntry {
        npub,
        path: Path::Federation,
        kind: EntryKind::Credit,
        sats: 1_000_000,
        block_hash: Some(block_hash),
        snapshot_seq: None,
        txid: None,
        created_ms: 0,
        period_day: None,
    };
    let payout = WindowPayoutRow {
        block_hash,
        height: 1,
        total_sats: 1_000_000,
        donation_sats: 0,
        received_ms: 0,
        shares: vec![],
    };
    store
        .put_window_payout(&payout, &[credit], &[(npub, script_of(1))])
        .unwrap();
    (cfg, chain)
}

fn temp_db(name: &str) -> String {
    let p = std::env::temp_dir().join(format!(
        "hb-wallet-{name}-{}-{}.sqlite",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    p.to_string_lossy().into_owned()
}

fn cleanup(db: &str) {
    for s in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{db}{s}"));
    }
}

/// Without `descriptor_file`, `bitcoind`'s wallet signs a distribution, the hub records it with its
/// ledger entries, and only then is it sent. A hub that dies before it is sent, or after and before
/// it hears that it was, finds it recorded when it starts again: it sends that one and pays nothing
/// twice. While one is recorded and not sent, the hub signs no other.
#[test]
fn with_bitcoind_a_distribution_is_recorded_before_it_is_sent() {
    for how in [BroadcastFailure::Unsent, BroadcastFailure::ReplyLost] {
        let db = temp_db(&format!("{how:?}"));
        let (cfg, chain) = bitcoind_hub(&db);
        let key = cfg.hub_key().unwrap();
        let npub = Key32([1; 32]);
        let mut e = Engine::new(cfg.clone(), key.clone(), chain.clone(), None, None).unwrap();
        assert_eq!(e.state.balance(&npub), 1_000_000);

        chain.fail_next_broadcast(how);
        e.tick();
        assert_eq!(e.state.distributions.len(), 1, "{how:?}: recorded");
        assert_eq!(e.state.balance(&npub), 0);
        let reached = how == BroadcastFailure::ReplyLost;
        assert_eq!(chain.payments_to(&script_of(1)).len(), usize::from(reached));

        // Owed to another miner now, and not paid until the first is sent.
        let other = Key32([2; 32]);
        e.state.pay_scripts.insert(other, ScriptHex(script_of(2)));
        let created_ms = e.now();
        e.state.push_entries([LedgerEntry {
            npub: other,
            path: Path::Federation,
            kind: EntryKind::Credit,
            sats: 500_000,
            block_hash: None,
            snapshot_seq: None,
            txid: None,
            created_ms,
            period_day: None,
        }]);
        e.tick();
        assert_eq!(
            e.state.distributions.len(),
            1,
            "{how:?}: waits for the first"
        );
        assert!(chain.payments_to(&script_of(2)).is_empty());
        drop(e); // a crash: the credit to miner 2 was never written

        // Started again, it sends what it recorded, once.
        let mut e = Engine::new(cfg.clone(), key, chain.clone(), None, None).unwrap();
        assert_eq!(e.state.distributions.len(), 1, "{how:?}");
        assert_eq!(e.state.balance(&npub), 0);
        e.tick();
        let paid = chain.payments_to(&script_of(1));
        assert_eq!(paid.len(), 1, "{how:?}: sent once");
        assert_eq!(paid[0].txid, e.state.distributions[0].txid);
        assert_eq!(paid[0].sats, 1_000_000);
        chain.advance(1);
        e.tick();
        assert!(
            e.unconfirmed_distributions().is_empty(),
            "{how:?}: confirmed"
        );
        assert_eq!(e.state.distributions.len(), 1, "{how:?}: paid once");
        assert_eq!(chain.payments_to(&script_of(1)).len(), 1);
        assert!(e.storage_error.is_none());
        drop(e);
        cleanup(&db);
    }
}

/// A distribution the hub cannot record is not sent, its coins go back to the wallet, and the
/// ledger still owes what it would have paid.
#[test]
fn with_bitcoind_a_distribution_it_cannot_record_is_not_sent() {
    let db = temp_db("unrecorded");
    let (cfg, chain) = bitcoind_hub(&db);
    let npub = Key32([1; 32]);
    let payout = cfg.payout_script().unwrap();
    let mut e = Engine::new(
        cfg.clone(),
        cfg.hub_key().unwrap(),
        chain.clone(),
        None,
        None,
    )
    .unwrap();
    fail_distribution_writes(&e);
    e.tick();
    assert!(e.storage_error.is_some());
    assert!(chain.payments_to(&script_of(1)).is_empty(), "not sent");
    assert_eq!(
        chain.spendable(&payout),
        5_000_000,
        "its coins are free again"
    );
    assert!(e.state.distributions.is_empty());
    assert_eq!(e.state.balance(&npub), 1_000_000, "still owed");
    // Nor on the next tick: a hub that cannot write pays nothing.
    e.tick();
    assert!(chain.payments_to(&script_of(1)).is_empty());
    assert_eq!(chain.spendable(&payout), 5_000_000);
    drop(e);
    cleanup(&db);
}

/// The node prunes blocks the wallet has not read, as when the hub was down longer than the
/// prune target covers. The wallet cannot skip them, and says why rather than failing on
/// each block read.
#[test]
fn a_wallet_behind_a_pruned_node_says_so() {
    let h = hub("pruned", 5_000_000, None);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let read_to = h.node.tip().unwrap();
    for _ in 0..5 {
        h.node.mine(&ScriptBuf::new(), 0, vec![]);
    }
    *h.node.pruned_below.lock().unwrap() = read_to + 3;
    let e = wallet::cycle(&h.engine, &mut w).unwrap_err();
    let pruned = e
        .downcast_ref::<wallet::PrunedBehind>()
        .expect("a pruned-node error");
    assert_eq!(
        (pruned.height, pruned.pruned_to),
        (read_to + 1, read_to + 3)
    );
}
