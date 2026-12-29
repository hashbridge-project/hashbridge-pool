//! The BDK wallet paying a real ledger: a distribution recorded before it leaves, sent once
//! whatever a crash does, and the hub's own money swept to cold storage. The chain here is
//! one the test mines, of real blocks; `scripts/regtest-smoke.sh` with `BDK=1` does this
//! against Bitcoin Core, with the auditor reading the result. Without `descriptor_file`,
//! `bitcoind`'s wallet on a [`SimChain`], recorded before it is sent and followed until a
//! block has it; `scripts/regtest-smoke.sh` without `BDK` on Core's own wallet. Either wallet
//! merges its coins first when a distribution needs more of them than one transaction spends.

use anyhow::{Context, Result};
use bdk_wallet::bitcoin::block::{Header, Version};
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::{
    absolute, transaction, Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence,
    Transaction, TxIn, TxMerkleNode, Txid, Witness,
};
use harness::chain::{BroadcastFailure, SimChain};
use harness::load::{bits_for, hub_config};
use harness::{Devnet, DevnetConfig};
use hub_api::reconcile;
use hub_api::state::{EntryKind, LedgerEntry, ScriptHex, WindowPayoutRow};
use hub_api::store::Store;
use hub_api::wallet::{self, HubWallet, WalletNode};
use hub_api::{Engine, HubConfig};
use hubledger::types::Path;
use hubledger::util::Clock;
use hubledger::Key32;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A chain of coinbases; the test mines on it and reads what it was sent.
#[derive(Default)]
struct Node {
    blocks: Mutex<Vec<Block>>,
    sent: Mutex<Vec<Transaction>>,
    /// Blocks below this height are pruned: their hashes stay, the blocks are gone.
    pruned_below: Mutex<u32>,
    /// Run after each transaction is sent.
    on_broadcast: Mutex<Option<Box<dyn Fn() + Send>>>,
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
        if let Some(f) = &*self.on_broadcast.lock().unwrap() {
            f();
        }
        Ok(())
    }
    /// The mempool: what was sent and is in no block, nor lost the race for its coins.
    fn mempool_spends(&self, coins: &[OutPoint]) -> Result<Vec<(OutPoint, Txid)>> {
        let blocks = self.blocks.lock().unwrap();
        let mined: HashSet<OutPoint> = blocks
            .iter()
            .flat_map(|b| &b.txdata)
            .flat_map(|t| t.input.iter().map(|i| i.previous_output))
            .collect();
        let mut out = Vec::new();
        for t in self.sent.lock().unwrap().iter() {
            let spends = || t.input.iter().map(|i| i.previous_output);
            if spends().any(|o| mined.contains(&o)) {
                continue;
            }
            for o in spends().filter(|o| coins.contains(o)) {
                // A fee bump takes the place of what it replaces.
                out.retain(|(c, _)| *c != o);
                out.push((o, t.compute_txid()));
            }
        }
        Ok(out)
    }
    fn paying(&self, script: &ScriptBuf) -> Result<Vec<Txid>> {
        let blocks = self.blocks.lock().unwrap();
        let txs = || blocks.iter().flat_map(|b| &b.txdata);
        let spent: HashSet<OutPoint> = txs()
            .flat_map(|t| t.input.iter().map(|i| i.previous_output))
            .collect();
        Ok(txs()
            .filter(|t| {
                let txid = t.compute_txid();
                t.output.iter().enumerate().any(|(v, o)| {
                    o.script_pubkey == *script && !spent.contains(&OutPoint::new(txid, v as u32))
                })
            })
            .map(|t| t.compute_txid())
            .collect())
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
    /// The transaction that made the wallet's first anchor, and its height.
    anchor: Option<(Transaction, u32)>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A hub whose wallet holds `funds` sats, from a mature coinbase, of which 1,000 are in its
/// payment anchor, made and final.
fn hub(name: &str, funds: u64, cold: Option<&str>) -> Hub {
    let mut h = hub_without_anchor(name, funds + ANCHOR_COST, cold);
    let sweep = h.cfg.wallet.cold_sweep_address.take();
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    drop(w);
    h.cfg.wallet.cold_sweep_address = sweep;
    let sent = std::mem::take(&mut *h.node.sent.lock().unwrap());
    assert_eq!(sent.len(), 1, "the anchor");
    assert_eq!(sent[0].output[0].value.to_sat(), 1_000);
    h.node.mine(&ScriptBuf::new(), 0, sent.clone());
    h.anchor = Some((sent[0].clone(), h.node.tip().unwrap()));
    for _ in 0..300 {
        h.node.mine(&ScriptBuf::new(), 0, vec![]);
    }
    // The wallet reads the chain again, as one opened for the first time.
    std::fs::remove_file(h.cfg.wallet.state_file.as_deref().unwrap()).unwrap();
    h.adopt_anchor();
    h
}

/// The anchor and the fee of making it.
const ANCHOR_COST: u64 = 1_000 + 281;

/// A hub whose wallet holds one mature coinbase of `funds` sats, and has made no anchor.
fn hub_without_anchor(name: &str, funds: u64, cold: Option<&str>) -> Hub {
    let dir = std::env::temp_dir().join(format!(
        "hb-wallet-{name}-{}-{}",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (external, change) = wallet::new_descriptors("regtest").unwrap();
    let file = dir.join("wallet.desc");
    std::fs::write(&file, format!("{}\n{}\n", *external, *change)).unwrap();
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
        anchor: None,
    }
}

impl Hub {
    /// Record the wallet's anchor in the engine, as the hub that made it did.
    fn adopt_anchor(&self) {
        let (tx, height) = self.anchor.as_ref().unwrap();
        let mut e = self.engine.lock().unwrap();
        let script = tx.output[0].script_pubkey.clone().into_bytes();
        assert!(e.set_anchor_script(script));
        let txid = Key32(tx.compute_txid().to_byte_array());
        let raw = bdk_wallet::bitcoin::consensus::serialize(tx);
        let _ = e.record_anchor_init(&txid, &raw, Default::default());
        e.wallet_tx_confirmed(&txid, Some(*height));
    }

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

    // Mined, it is done with. The miner's page shows it as Core and explorers do, and where.
    h.node.mine(&ScriptBuf::new(), 0, vec![tx.clone()]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(h.node.sent().len(), 3, "not sent again once confirmed");
    let e = h.engine.lock().unwrap();
    assert!(e.unconfirmed_wallet_txs().is_empty());
    let page = e.miner_body(Path::Federation, &a);
    assert_eq!(page["payouts"][0]["txid"], tx.compute_txid().to_string());
    assert_eq!(
        page["payouts"][0]["confirmed_height"],
        h.node.tip().unwrap()
    );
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
    // The rest is the distribution's change: swept once a block has it, not before. A fee bump of
    // the distribution would take it from under the sweep.
    assert_eq!(h.node.sent().len(), 1, "the distribution");
    h.node.mine(&ScriptBuf::new(), 0, h.node.sent());
    wallet::cycle(&h.engine, &mut w).unwrap();

    let sent = h.node.sent();
    assert_eq!(sent.len(), 2, "the distribution and the sweep");
    let swept: u64 = sent[1]
        .output
        .iter()
        .filter(|o| o.script_pubkey.as_bytes() == &script_of(9)[..])
        .map(|o| o.value.to_sat())
        .sum();
    // All but the fees, what is still owed, and what is kept for fees.
    let after = w.spendable();
    assert!(swept > 3_700_000 && swept < 3_750_000, "swept {swept}");
    assert_eq!(after, 200_000 + 50_000, "owed or kept");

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

/// What the upstream pool paid for a day not settled yet is owed to miners, though the ledger
/// credits it only when the day settles, a day or more after the payment arrives: no sweep may
/// take it meanwhile, or the day's distribution would find the money gone.
#[test]
fn what_the_pool_paid_for_a_day_not_settled_is_not_swept() {
    let cold = hubledger::btc::script_to_address(&script_of(9), "regtest").unwrap();
    let h = hub("pool-paid", 5_000_000, Some(&cold));
    // The pool pays the hub 2,000,000, and the hub's scan has recorded the payment.
    let pool_tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: bdk_wallet::bitcoin::Txid::from_byte_array([7; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![bdk_wallet::bitcoin::TxOut {
            value: Amount::from_sat(2_000_000),
            script_pubkey: h.payout.clone(),
        }],
    };
    h.node.mine(&ScriptBuf::new(), 0, vec![pool_tx.clone()]);
    h.engine
        .lock()
        .unwrap()
        .store()
        .conn()
        .execute(
            "INSERT INTO upstream_payments (txid, vout, sats, height, block_hash, block_time,
               day, seen_ms) VALUES (?1, 0, 2000000, ?2, ?3, 0, 20000, 0)",
            (
                &pool_tx.compute_txid().to_byte_array()[..],
                h.node.tip().unwrap(),
                &[0u8; 32][..],
            ),
        )
        .unwrap();
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sent = h.node.sent();
    assert_eq!(sent.len(), 1, "a sweep");
    let swept: u64 = sent[0]
        .output
        .iter()
        .filter(|o| o.script_pubkey.as_bytes() == &script_of(9)[..])
        .map(|o| o.value.to_sat())
        .sum();
    // Of 7,000,000: the pool's 2,000,000 is kept, and 50,000 for fees. The sweep's own is not
    // taken from either.
    assert_eq!(w.spendable(), 2_050_000);
    assert!(swept > 4_949_000 && swept < 4_950_000, "swept {swept}");
}

/// A sweep's fee bump is paid from what is kept for fees. With that owed to miners by now, there
/// is no bump: a sweep can wait.
#[test]
fn a_sweeps_fee_bump_takes_nothing_that_is_owed() {
    let cold = hubledger::btc::script_to_address(&script_of(9), "regtest").unwrap();
    for owed in [false, true] {
        let h = hub_with(&format!("sweep-bump-{owed}"), 5_000_000, |cfg, _| {
            cfg.wallet.rbf_after_blocks = 2;
            cfg.wallet.cold_sweep_address = Some(cold.clone());
        });
        let mut w = h.wallet();
        wallet::cycle(&h.engine, &mut w).unwrap();
        assert_eq!(h.node.sent().len(), 1, "the sweep");
        assert_eq!(w.spendable(), 50_000);
        if owed {
            h.credit(1, 50_000);
        }
        for _ in 0..4 {
            h.node.mine_empty(1);
            wallet::cycle(&h.engine, &mut w).unwrap();
        }
        let sent: std::collections::HashSet<_> =
            h.node.sent().iter().map(|t| t.compute_txid()).collect();
        assert_eq!(sent.len() > 1, !owed, "{} sent", sent.len());
        assert_eq!(w.spendable() < 50_000, !owed);
        let e = h.engine.lock().unwrap();
        let told = e.alerts.iter().any(|a| a.contains("what the hub owes"));
        assert_eq!(told, owed, "{:?}", e.alerts);
    }
}

/// The money of a fee bump that waits for the external signer backs nothing from the moment the bump
/// is recorded: not when the wallet, which shows the sweep as it was, is read again at each block,
/// nor when hub and wallet start again. It is back once the sweep confirms as it was, and gone
/// with the bump once that is signed.
#[test]
fn a_bump_waiting_for_its_signer_keeps_its_money_through_reads_and_restarts() {
    let cold = hubledger::btc::script_to_address(&script_of(9), "regtest").unwrap();
    for bump_wins in [false, true] {
        let mut private = String::new();
        let h = durable_hub(&format!("bump-debit-{bump_wins}"), |cfg, dir| {
            watch_only(cfg, dir, &mut private);
            cfg.wallet.rbf_after_blocks = 2;
            cfg.wallet.cold_sweep_address = Some(cold.clone());
        });
        let dir = std::path::PathBuf::from(h.cfg.wallet.psbt_dir.as_deref().unwrap());
        let sign = |kind: &str| {
            let (k, id, path) = waiting_psbt(&h, &dir);
            assert_eq!(k, kind);
            let signed = wallet::sign_psbt(&private, &std::fs::read(&path).unwrap()).unwrap();
            std::fs::write(dir.join(format!("{kind}-{id}.signed.psbt")), signed).unwrap();
        };
        let backs = || h.engine.lock().unwrap().wallet_spendable().unwrap();
        let mut w = h.wallet();
        wallet::cycle(&h.engine, &mut w).unwrap();
        sign("sweep");
        wallet::cycle(&h.engine, &mut w).unwrap();
        let sweep = h.node.sent()[0].clone();
        let kept = w.spendable();
        assert_eq!(backs(), kept);
        for _ in 0..2 {
            h.node.mine_empty(1);
            wallet::cycle(&h.engine, &mut w).unwrap();
        }
        let fees: Vec<u64> = {
            let e = h.engine.lock().unwrap();
            let origin = e.unconfirmed_wallet_txs()[0].0;
            let (first, bump) = (e.payment_candidates(&origin), e.pending_psbts());
            assert_eq!((first.len(), bump.len()), (1, 1));
            let fee = |m: hub_api::store::CandidateMeta| m.fee_sats.unwrap();
            vec![fee(first[0].meta), fee(bump[0].meta)]
        };
        let left = kept - (fees[1] - fees[0]);
        assert!(left < kept);
        let still = |w: &HubWallet, when: &str| {
            assert_eq!(
                w.spendable(),
                kept,
                "{when}: the wallet shows the sweep as it was"
            );
            assert_eq!(backs(), left, "{when}");
        };
        still(&w, "recorded");
        for _ in 0..3 {
            h.node.mine_empty(1);
            wallet::cycle(&h.engine, &mut w).unwrap();
            still(&w, "read again");
        }
        drop(w);
        h.restart(None);
        let mut w = h.wallet();
        wallet::cycle(&h.engine, &mut w).unwrap();
        still(&w, "started again");
        // The wallet's own state lost with it, too.
        drop(w);
        h.restart(None);
        std::fs::remove_file(h.cfg.wallet.state_file.as_deref().unwrap()).unwrap();
        let mut w = h.wallet();
        wallet::cycle(&h.engine, &mut w).unwrap();
        still(&w, "read from the chain");

        if bump_wins {
            sign("bump");
            wallet::cycle(&h.engine, &mut w).unwrap();
            assert_eq!((backs(), w.spendable()), (left, left), "signed");
            let bump = h.node.sent().last().unwrap().clone();
            assert_ne!(bump.compute_txid(), sweep.compute_txid());
            h.node.mine(&ScriptBuf::new(), 0, vec![bump]);
        } else {
            h.node.mine(&ScriptBuf::new(), 0, vec![sweep]);
        }
        wallet::cycle(&h.engine, &mut w).unwrap();
        assert!(h.engine.lock().unwrap().pending_psbts().is_empty());
        let end = if bump_wins { left } else { kept };
        assert_eq!((backs(), w.spendable()), (end, end), "confirmed");
    }
}

/// From now on the hub's database refuses to write a wallet transaction.
fn fail_wallet_tx_writes(e: &Engine) {
    e.store()
        .conn()
        .execute_batch(
            "CREATE TRIGGER full_disk BEFORE INSERT ON wallet_txs
             BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;",
        )
        .unwrap();
}

/// A sweep the hub cannot record is not sent: nothing would follow it onto the chain.
#[test]
fn a_sweep_it_cannot_record_is_not_sent() {
    let cold = hubledger::btc::script_to_address(&script_of(9), "regtest").unwrap();
    let h = hub("sweep-unrecorded", 5_000_000, Some(&cold));
    fail_wallet_tx_writes(&h.engine.lock().unwrap());
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(h.node.sent().is_empty(), "sent unrecorded");
    assert!(h.engine.lock().unwrap().storage_error.is_some());
}

/// A sweep pays no miner, and is given up as a payment is once another transaction of the hub's has
/// its coins for good: it neither waits for ever nor holds up what the miners are owed.
#[test]
fn with_a_bdk_wallet_a_sweep_that_lost_its_coins_holds_up_no_payout() {
    let cold = hubledger::btc::script_to_address(&script_of(9), "regtest").unwrap();
    let h = hub("sweep-lost", 5_000_000, Some(&cold));
    let mut w = h.wallet();
    w.sync().unwrap();
    let merge = w
        .build(&[hubledger::btc::TxOut {
            value: 4_990_000,
            script: h.payout.to_bytes(),
        }])
        .unwrap();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sweep = h.node.sent()[0].clone();
    assert_eq!(sweep.output[0].script_pubkey.as_bytes(), &script_of(9)[..]);
    // A coin merge the hub recorded takes them, and a block has it.
    let id = Key32(merge.compute_txid().to_byte_array());
    let raw = bdk_wallet::bitcoin::consensus::serialize(&merge);
    let kept = h
        .engine
        .lock()
        .unwrap()
        .record_wallet_tx(&id, &raw, "consolidation", None);
    assert!(kept);
    h.node.mine(&ScriptBuf::new(), 0, vec![merge]);
    // No sweep of what is owed by now.
    let a = h.credit(1, 4_900_000);
    let resent = |n: usize| h.node.sent().len() - n;
    let before = h.node.sent().len();
    for depth in 1..6 {
        wallet::cycle(&h.engine, &mut w).unwrap();
        let waiting = h.engine.lock().unwrap().unconfirmed_wallet_txs();
        assert_eq!(waiting.len(), 1, "{depth} deep: it may be reorganised away");
        assert_eq!(resent(before), 0, "a transaction no node takes is not sent");
        h.node.mine_empty(1);
    }
    wallet::cycle(&h.engine, &mut w).unwrap();
    wallet::cycle(&h.engine, &mut w).unwrap();
    h.node
        .mine(&ScriptBuf::new(), 0, h.node.sent()[before..].to_vec());
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(received(&h.node, &script_of(1)), 4_900_000);
    assert_eq!(h.balance(&a), 0);
    // What is left is swept in its turn.
    let lost = Key32(sweep.compute_txid().to_byte_array());
    let e = h.engine.lock().unwrap();
    assert!(e.unconfirmed_wallet_txs().iter().all(|(id, _)| *id != lost));
    assert!(e.storage_error.is_none() && e.payments_frozen().is_none());
}

/// Coins are merged for a distribution from what the hub does not owe: with the fees taken from
/// what it owes to others, someone would go unpaid. It waits for more, and says so.
#[test]
fn with_a_bdk_wallet_a_merge_does_not_spend_what_is_owed() {
    let h = hub("merge-reserve", 100_000, None);
    h.node.mine(
        &ScriptBuf::new(),
        0,
        vec![paid_from_outside(&h.payout, &[2_000; 2_000], 5)],
    );
    let a = h.credit(1, 3_500_000);
    // Owed too, to an account that has named no payout script.
    let b = h.credit(2, 400_000);
    h.engine.lock().unwrap().state.pay_scripts.remove(&b);
    let mut w = h.wallet();
    for _ in 0..2 {
        wallet::cycle(&h.engine, &mut w).unwrap();
        assert!(h.node.sent().is_empty(), "merged with what is owed");
        h.node.mine_empty(1);
    }
    let why = held_up(&h.engine.lock().unwrap()).expect("the distribution waits");
    assert!(why.contains("owes"), "{why}");
    // A coin that pays it all.
    h.node.mine(
        &ScriptBuf::new(),
        0,
        vec![paid_from_outside(&h.payout, &[4_000_000], 6)],
    );
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sent = h.node.sent();
    assert_eq!(sent.len(), 1);
    h.node.mine(&ScriptBuf::new(), 0, sent);
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(received(&h.node, &script_of(1)), 3_500_000);
    assert_eq!((h.balance(&a), h.balance(&b)), (0, 400_000));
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
    owing_bitcoind_hub(db, &[5_000_000], 1_000_000)
}

/// A hub on `bitcoind`'s wallet, with `coins` in it and its database in `db`, whose ledger owes
/// miner 1 `owed` sats.
fn owing_bitcoind_hub(db: &str, coins: &[u64], owed: i64) -> (HubConfig, Arc<SimChain>) {
    let mut cfg = hub_config(Some(db.into()), "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    for sats in coins {
        chain.pay_external(&cfg.payout_script().unwrap(), *sats);
    }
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
        sats: owed,
        block_hash: Some(block_hash),
        snapshot_seq: None,
        txid: None,
        created_ms: 0,
        period_day: None,
    };
    let payout = WindowPayoutRow {
        block_hash,
        height: 1,
        total_sats: owed as u64,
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

/// Credit `id` with `sats` in the ledger's memory, payable to [`script_of`] `id`.
fn credit(e: &mut Engine, id: u8, sats: i64) -> Key32 {
    let npub = Key32([id; 32]);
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

/// Without `descriptor_file`, `bitcoind`'s wallet signs a distribution, the hub records it with its
/// ledger entries, and only then is it sent. A hub that dies before it is sent, or after and before
/// it hears that it was, finds it recorded when it starts again: it sends that one and pays nothing
/// twice. It sends it before it signs another.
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
        drop(e); // a crash

        // Started again, it sends what it recorded, once, and only then signs another.
        let mut e = Engine::new(cfg.clone(), key, chain.clone(), None, None).unwrap();
        assert_eq!(e.state.distributions.len(), 1, "{how:?}");
        assert_eq!(e.state.balance(&npub), 0);
        let other = credit(&mut e, 2, 500_000);
        e.tick();
        let paid = chain.payments_to(&script_of(1));
        assert_eq!(paid.len(), 1, "{how:?}: sent once");
        assert_eq!(paid[0].txid, e.state.distributions[0].txid);
        assert_eq!(paid[0].sats, 1_000_000);
        if !reached {
            // Sent only now, it is in no block yet: the next is signed once a block has it.
            assert_eq!(e.state.distributions.len(), 1, "{how:?}: one in flight");
            assert!(chain.payments_to(&script_of(2)).is_empty());
            chain.advance(1);
            e.tick();
        }
        assert_eq!(e.state.distributions.len(), 2, "{how:?}: then the next");
        assert_eq!(chain.payments_to(&script_of(2)).len(), 1);
        assert_eq!(e.state.balance(&other), 0);
        chain.advance(1);
        e.tick();
        assert!(
            e.unconfirmed_distributions().is_empty(),
            "{how:?}: confirmed"
        );
        assert_eq!(e.state.distributions.len(), 2, "{how:?}: paid once");
        assert_eq!(chain.payments_to(&script_of(1)).len(), 1);
        assert!(e.storage_error.is_none());
        drop(e);
        cleanup(&db);
    }
}

/// `bitcoind` holds a distribution's coins back from other payments in memory only. Restarted,
/// having lost one it was sent, its wallet sees those coins free, and at the same height no new
/// block makes the hub follow its distributions: a new one signed then could spend them, and only
/// one of the two could confirm, the other's miners debited and never paid. The hub sends every
/// distribution no block has before it signs another. One the wallet cannot fund is tried again
/// at the next block, not at every tick, and alerted once.
#[test]
fn with_bitcoind_a_lost_distribution_is_sent_again_before_another_is_signed() {
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.validate().unwrap();
    let payout = cfg.payout_script().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.pay_external(&payout, 5_000_000);
    chain.advance(1);
    let key = cfg.hub_key().unwrap();
    let mut e = Engine::new(cfg, key, chain.clone(), None, None).unwrap();
    credit(&mut e, 1, 3_000_000);
    chain.lose_next_payment();
    e.tick();
    assert_eq!(e.state.distributions.len(), 1);
    assert!(chain.payments_to(&script_of(1)).is_empty(), "lost");

    // The node restarts: its wallet has forgotten the payment, and its coins are free again.
    chain.restart_node();
    let second = credit(&mut e, 2, 3_000_000);
    let signs = chain.sign_calls();
    e.tick();
    assert_eq!(
        chain.payments_to(&script_of(1)).len(),
        1,
        "the lost one is sent again first"
    );
    // In no block yet: no other is signed until a block has it.
    assert_eq!(chain.sign_calls(), signs);
    assert!(
        chain.payments_to(&script_of(2)).is_empty(),
        "another paid from its coins"
    );
    assert_eq!(e.state.distributions.len(), 1);
    assert_eq!(e.state.balance(&second), 3_000_000, "still owed");
    // A block has it: the next is signed, from what its coins left, and cannot be funded.
    chain.advance(1);
    e.tick();
    assert_eq!(chain.sign_calls(), signs + 1);
    assert!(chain.payments_to(&script_of(2)).is_empty());
    for _ in 0..3 {
        e.tick();
    }
    assert_eq!(
        chain.sign_calls(),
        signs + 1,
        "asked again before a new block"
    );
    let alerts: Vec<_> = e.alerts.iter().filter(|a| a.contains("not sent")).collect();
    assert_eq!(alerts.len(), 1, "{:?}", e.alerts);

    // More money, and a block: the second is paid, and the first confirmed.
    chain.pay_external(&payout, 5_000_000);
    chain.advance(1);
    e.tick();
    assert_eq!(chain.payments_to(&script_of(2)).len(), 1);
    assert_eq!(e.state.balance(&second), 0);
    chain.advance(1);
    e.tick();
    assert!(e.unconfirmed_distributions().is_empty());
    assert_eq!(chain.payments_to(&script_of(1)).len(), 1);
}

/// A stored payout script no wallet can pay, one with no address, must not hold up everyone
/// else's payout: it is left out, stays owed, and is alerted once. `bitcoind`'s wallet failed
/// the whole distribution on it, every tick.
#[test]
fn a_payout_script_no_wallet_can_pay_holds_up_no_one_else() {
    let unpayable = |e: &mut Engine| {
        let npub = Key32([3; 32]);
        e.state.pay_scripts.insert(npub, ScriptHex(vec![0xff]));
        let created_ms = e.now();
        e.state.push_entries([LedgerEntry {
            npub,
            path: Path::Federation,
            kind: EntryKind::Credit,
            sats: 700_000,
            block_hash: None,
            snapshot_seq: None,
            txid: None,
            created_ms,
            period_day: None,
        }]);
        npub
    };
    let alerted = |e: &Engine| {
        e.alerts
            .iter()
            .filter(|a| a.contains("no wallet can pay"))
            .count()
    };

    // Through `bitcoind`'s wallet.
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.pay_external(&cfg.payout_script().unwrap(), 5_000_000);
    chain.advance(1);
    let key = cfg.hub_key().unwrap();
    let mut e = Engine::new(cfg, key, chain.clone(), None, None).unwrap();
    let good = credit(&mut e, 1, 1_000_000);
    let bad = unpayable(&mut e);
    e.tick();
    assert_eq!(chain.payments_to(&script_of(1)).len(), 1);
    assert_eq!(e.state.balance(&good), 0);
    assert_eq!(e.state.balance(&bad), 700_000, "still owed");
    chain.advance(1);
    e.tick();
    assert_eq!(alerted(&e), 1, "{:?}", e.alerts);
    assert!(e.storage_error.is_none());

    // Through the BDK wallet.
    let h = hub("unpayable", 5_000_000, None);
    let good = h.credit(1, 1_000_000);
    let bad = unpayable(&mut h.engine.lock().unwrap());
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sent = h.node.sent();
    assert_eq!(sent.len(), 1);
    assert!(sent[0]
        .output
        .iter()
        .all(|o| o.script_pubkey.as_bytes() != [0xff]));
    assert_eq!((h.balance(&good), h.balance(&bad)), (0, 700_000));
    h.node.mine(&ScriptBuf::new(), 0, vec![]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(alerted(&h.engine.lock().unwrap()), 1);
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

/// What `/health` says holds up the distribution due, if anything.
fn held_up(e: &Engine) -> Option<String> {
    e.health_body()["distribution"]["reason"]
        .as_str()
        .map(str::to_string)
}

/// Without `descriptor_file`, a distribution that needs more of `bitcoind`'s wallet's coins than
/// one transaction can spend, as the miner lab's did on 2026-11-07 (62,051 BTC owed from a wallet
/// of 16,369 coins, about 1,465 to a transaction), has its largest coins merged first: recorded
/// before they are sent, and paid to the wallet's change, never to the payout address, where a
/// payment would read as the upstream pool's. It is signed once a block has the merges, after a
/// restart too, and paid once. Until then `/health` and the metrics say why, alerted once.
#[test]
fn with_bitcoind_a_distribution_of_too_many_coins_merges_them_first() {
    let db = temp_db("merge");
    let (cfg, chain) = owing_bitcoind_hub(&db, &[1_000_000; 8], 5_000_000);
    chain.limit_inputs(3);
    let payout = cfg.payout_script().unwrap();
    let key = cfg.hub_key().unwrap();
    let npub = Key32([1; 32]);
    let mut e = Engine::new(cfg.clone(), key.clone(), chain.clone(), None, None).unwrap();

    // Five of its eight coins pay it, and a transaction spends three: the five are merged, in
    // three and two.
    e.tick();
    assert!(e.state.distributions.is_empty(), "signed");
    assert_eq!(e.state.balance(&npub), 5_000_000, "still owed");
    assert!(chain.payments_to(&script_of(1)).is_empty());
    let merges = e.unconfirmed_consolidations();
    assert_eq!(merges.len(), 2);
    assert_eq!(
        chain.payments_to(&payout).len(),
        8,
        "a merge pays the payout address"
    );
    let why = held_up(&e).expect("held up");
    assert!(why.contains("merging 5 of them in 2 transactions"), "{why}");
    for m in &merges {
        assert!(why.contains(&hubledger::btc::display_hex(&m.0)), "{why}");
    }
    let metrics = e.metrics_text();
    assert!(metrics.contains("hb_distribution_failing 1"), "{metrics}");
    assert!(metrics.contains("hb_consolidations_total 2"), "{metrics}");

    // Nothing more before a block: neither signed nor merged again, after a restart too.
    let signs = chain.sign_calls();
    e.tick();
    assert_eq!(chain.sign_calls(), signs);
    drop(e);
    let mut e = Engine::new(cfg, key, chain.clone(), None, None).unwrap();
    e.tick();
    assert_eq!(
        chain.sign_calls(),
        signs,
        "signed before a block has the merges"
    );
    assert_eq!(e.unconfirmed_consolidations(), merges);
    let why = held_up(&e).expect("held up after a restart");
    assert!(why.contains("waits for 2 transactions merging"), "{why}");

    // A block has them: it is signed from the merged coins, and paid once.
    chain.advance(1);
    e.tick();
    let paid = chain.payments_to(&script_of(1));
    assert_eq!(paid.len(), 1);
    assert_eq!(paid[0].sats, 5_000_000);
    assert_eq!(e.state.balance(&npub), 0);
    assert!(e.unconfirmed_consolidations().is_empty());
    assert_eq!(held_up(&e), None);
    assert!(e.metrics_text().contains("hb_distribution_failing 0"));
    assert_eq!(
        chain.coins(&payout),
        vec![1_000_000; 3],
        "the merged coins paid it"
    );
    chain.advance(1);
    e.tick();
    assert!(e.unconfirmed_distributions().is_empty(), "confirmed");
    assert_eq!(chain.payments_to(&script_of(1)).len(), 1, "paid once");
    let alerts = e.alerts.iter().filter(|a| a.contains("merging")).count();
    assert_eq!(alerts, 1, "{:?}", e.alerts);
    assert!(e.storage_error.is_none());
    drop(e);
    cleanup(&db);
}

/// A transaction from outside the wallet, paying `to` each of `values`.
fn paid_from_outside(to: &ScriptBuf, values: &[u64], seed: u8) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: bdk_wallet::bitcoin::Txid::from_byte_array([seed; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: values
            .iter()
            .map(|v| bdk_wallet::bitcoin::TxOut {
                value: Amount::from_sat(*v),
                script_pubkey: to.clone(),
            })
            .collect(),
    }
}

/// The BDK wallet spends its oldest coins first. When those are too many for one transaction,
/// a distribution is paid from its largest, at once.
#[test]
fn with_a_bdk_wallet_a_distribution_its_oldest_coins_cannot_pay_is_paid_from_its_largest() {
    let h = hub("largest", 10_000, None);
    let small = paid_from_outside(&h.payout, &[2_000; 2_000], 1);
    h.node.mine(&ScriptBuf::new(), 0, vec![small]);
    let large = paid_from_outside(&h.payout, &[4_000_000], 2);
    h.node.mine(&ScriptBuf::new(), 0, vec![large]);
    let a = h.credit(1, 3_500_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sent = h.node.sent();
    assert_eq!(sent.len(), 1, "the distribution, and no merge");
    assert_eq!(sent[0].input.len(), 2, "the anchor, and the largest coin");
    assert_eq!(h.balance(&a), 0);
    assert!(h
        .engine
        .lock()
        .unwrap()
        .unconfirmed_consolidations()
        .is_empty());
}

/// When even its largest coins are too many for one transaction, the BDK wallet merges them
/// first, at most 500 to a transaction, each to its change and never to the payout address. The
/// distribution waits for a block to have them, and is then paid.
#[test]
fn with_a_bdk_wallet_a_distribution_its_largest_coins_cannot_pay_merges_them_first() {
    let h = hub("merge", 100_000, None);
    let small = paid_from_outside(&h.payout, &[2_000; 2_000], 1);
    h.node.mine(&ScriptBuf::new(), 0, vec![small]);
    let a = h.credit(1, 3_500_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();

    // Its coinbase and 1,700 coins of 2,000 cover it.
    let merges = h.node.sent();
    let inputs: Vec<usize> = merges.iter().map(|t| t.input.len()).collect();
    assert_eq!(inputs, vec![500, 500, 500, 201]);
    let text = std::fs::read_to_string(h.cfg.wallet.descriptor_file.as_deref().unwrap()).unwrap();
    let mut lines = text.lines();
    let (external, change) = (lines.next().unwrap(), lines.next().unwrap());
    let keys = bdk_wallet::Wallet::create(external.to_string(), change.to_string())
        .network(bdk_wallet::bitcoin::Network::Regtest)
        .create_wallet_no_persist()
        .unwrap();
    let changes: Vec<ScriptBuf> = (0..10)
        .map(|i| {
            keys.peek_address(bdk_wallet::KeychainKind::Internal, i)
                .script_pubkey()
        })
        .collect();
    for m in &merges {
        assert_eq!(m.output.len(), 1);
        assert!(
            changes.contains(&m.output[0].script_pubkey),
            "a merge pays {}, not the wallet's change",
            m.output[0].script_pubkey
        );
    }
    assert_eq!(h.balance(&a), 3_500_000, "still owed");
    {
        let e = h.engine.lock().unwrap();
        assert!(e.state.distributions.is_empty());
        assert_eq!(e.unconfirmed_consolidations().len(), 4);
        let why = held_up(&e).expect("held up");
        assert!(
            why.contains("merging 1701 of them in 4 transactions"),
            "{why}"
        );
    }

    // With no block it waits.
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(h.node.sent().len(), 4);

    // A block has them: it is paid.
    h.node.mine(&ScriptBuf::new(), 0, merges);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sent = h.node.sent();
    assert_eq!(sent.len(), 5);
    let tx = &sent[4];
    assert!(tx.input.len() < 1_000, "{} inputs", tx.input.len());
    assert!(tx
        .output
        .iter()
        .any(|o| o.script_pubkey.as_bytes() == &script_of(1)[..] && o.value.to_sat() == 3_500_000));
    assert_eq!(h.balance(&a), 0);
    let e = h.engine.lock().unwrap();
    assert!(e.unconfirmed_consolidations().is_empty());
    assert_eq!(held_up(&e), None);
    let alerts = e.alerts.iter().filter(|a| a.contains("merging")).count();
    assert_eq!(alerts, 1, "{:?}", e.alerts);
}

/// The node prunes blocks the wallet has not read, as when the hub was down longer than the
/// prune target covers. The wallet cannot skip them, and says why rather than failing on
/// each block read. What it recorded and sent is still sent again, once for each new block.
#[test]
fn a_wallet_behind_a_pruned_node_says_so() {
    let h = hub("pruned", 5_000_000, None);
    h.credit(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(h.node.sent().len(), 1, "a distribution");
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
    let sent = h.node.sent();
    assert_eq!(sent.len(), 2, "the distribution sent again");
    assert_eq!(sent[1].compute_txid(), sent[0].compute_txid());
    assert!(wallet::cycle(&h.engine, &mut w).is_err());
    assert_eq!(h.node.sent().len(), 2, "not again before a new block");
}

// ---- Amendment 47: fee bumps, several transactions, encrypted and watch-only wallets ----

/// A hub on `bitcoind`'s wallet (a [`SimChain`]) with `funds` in it, whose wallet signs at
/// `sign` sat/vB where blocks take `min`, bumping after `rbf_after` blocks.
fn stuck_bitcoind_hub(
    funds: &[u64],
    sign: f64,
    min: f64,
    rbf_after: u32,
) -> (Engine, Arc<SimChain>) {
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.rbf_after_blocks = rbf_after;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    for sats in funds {
        chain.pay_external(&cfg.payout_script().unwrap(), *sats);
    }
    chain.advance(1);
    chain.set_fee_rates(sign, min);
    let key = cfg.hub_key().unwrap();
    let e = Engine::new(cfg, key, chain.clone(), None, None).unwrap();
    (e, chain)
}

/// What the miner page of `npub` says its payouts are: txid as explorers show it, and vout.
fn page_payouts(e: &Engine, npub: &Key32) -> Vec<(String, u64)> {
    let page = e.miner_body(Path::Federation, npub);
    page["payouts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["txid"].as_str().unwrap().to_string(),
                p["vout"].as_u64().unwrap(),
            )
        })
        .collect()
}

/// Through `bitcoind`'s wallet a distribution signed under what blocks take waits; after
/// `rbf_after_blocks` it is replaced by one paying the same at a higher fee, recorded before it
/// is sent, which confirms. The distribution is confirmed as the bump, re-keyed to its txid (the
/// miner's page shows it), the miner paid once, and nothing is read as a replacement from outside.
#[test]
fn with_bitcoind_a_stuck_distribution_is_bumped_and_confirms_as_the_bump() {
    let (mut e, chain) = stuck_bitcoind_hub(&[5_000_000], 1.0, 1.5, 2);
    let npub = credit(&mut e, 1, 1_000_000);
    e.tick();
    assert_eq!(e.state.distributions.len(), 1);
    let first = e.state.distributions[0].txid;
    assert_eq!(chain.stalled(), vec![first], "under what blocks take");
    assert!(chain.payments_to(&script_of(1)).is_empty());

    // One block: not yet.
    chain.advance(1);
    e.tick();
    assert_eq!(e.payment_candidates(&first).len(), 1);
    // Two: bumped, to 2 sat/vB (25% more, and at least 1 more), recorded before it is sent.
    chain.advance(1);
    e.tick();
    let candidates = e.payment_candidates(&first);
    assert_eq!(candidates.len(), 2, "the first and its bump");
    let bump = candidates[1].txid;
    assert_eq!(candidates[1].meta.feerate_sat_vb, Some(2.0));
    assert!(e.metrics_text().contains("hb_rbf_bumps_total 1"));
    assert_eq!(
        e.unconfirmed_distributions().len(),
        1,
        "one payment, not two"
    );

    // A block has the bump: the distribution is it.
    chain.advance(1);
    e.tick();
    assert!(e.unconfirmed_distributions().is_empty(), "confirmed");
    let paid = chain.payments_to(&script_of(1));
    assert_eq!(paid.len(), 1, "paid once");
    assert_eq!((paid[0].txid, paid[0].sats), (bump, 1_000_000));
    assert_eq!(e.state.distributions[0].txid, bump);
    let shown = hubledger::btc::display_hex(&bump.0);
    assert_eq!(page_payouts(&e, &npub), vec![(shown, 0)]);
    assert!(
        !e.alerts.iter().any(|a| a.contains("replaced")),
        "its own bump read as a replacement: {:?}",
        e.alerts
    );
    assert_eq!(e.state.balance(&npub), 0);
    // Nothing more happens: no second bump, no second payment.
    chain.advance(3);
    for _ in 0..3 {
        e.tick();
    }
    assert_eq!(chain.payments_to(&script_of(1)).len(), 1);
    assert!(e.metrics_text().contains("hb_rbf_bumps_total 1"));
}

/// The race: a bump is recorded and sent, and a block takes the first transaction all the same
/// (a miner that had not seen the bump). The first is the payment: confirmed under its own txid,
/// never read as replaced, paid once.
#[test]
fn with_bitcoind_the_first_transaction_confirming_after_its_bump_is_the_payment() {
    let (mut e, chain) = stuck_bitcoind_hub(&[5_000_000], 1.0, 50.0, 1);
    let npub = credit(&mut e, 1, 1_000_000);
    e.tick();
    let first = e.state.distributions[0].txid;
    chain.advance(1);
    e.tick();
    let candidates = e.payment_candidates(&first);
    assert_eq!(candidates.len(), 2);
    // Still under what blocks take: both wait.
    assert_eq!(chain.stalled().len(), 2);

    chain.mine_stalled(&first);
    chain.advance(1);
    e.tick();
    assert!(e.unconfirmed_distributions().is_empty());
    assert_eq!(e.state.distributions[0].txid, first, "confirmed as itself");
    // Kept as the first, not as the bump the hub was sending: its raw and its fee.
    let c0 = candidates[0].clone();
    let (raw, fee): (Vec<u8>, i64) = e
        .store()
        .conn()
        .query_row(
            "SELECT raw, fee_sats FROM distributions WHERE txid = ?1",
            [&first.0[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(raw, c0.raw, "the first's transaction, not the bump's");
    assert_eq!(Some(fee as u64), c0.meta.fee_sats);
    let paid = chain.payments_to(&script_of(1));
    assert_eq!(paid.len(), 1, "paid once");
    assert_eq!(paid[0].txid, first);
    assert_eq!(
        page_payouts(&e, &npub),
        vec![(hubledger::btc::display_hex(&first.0), 0)]
    );
    assert!(
        !e.alerts.iter().any(|a| a.contains("replaced")),
        "{:?}",
        e.alerts
    );
    // The coins the bump added stay locked until the first is final: a reorganisation could
    // still confirm the bump. Then they are given back.
    assert!(chain.released_bumps().is_empty(), "given back at one block");
    for _ in 0..hub_api::chain::PAYMENT_FINALITY {
        chain.advance(1);
        e.tick();
    }
    assert_eq!(chain.released_bumps(), vec![(candidates[1].txid, first)]);
}

/// With `max_feerate_sat_vb`, the bumps stop at the cap however long it waits.
#[test]
fn with_bitcoind_fee_bumps_stop_at_the_cap() {
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.rbf_after_blocks = 1;
    cfg.wallet.max_feerate_sat_vb = 4;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.pay_external(&cfg.payout_script().unwrap(), 5_000_000);
    chain.advance(1);
    chain.set_fee_rates(1.0, 1_000.0);
    let key = cfg.hub_key().unwrap();
    let mut e = Engine::new(cfg, key, chain.clone(), None, None).unwrap();
    credit(&mut e, 1, 1_000_000);
    e.tick();
    let first = e.state.distributions[0].txid;
    for _ in 0..8 {
        chain.advance(1);
        e.tick();
    }
    let rates: Vec<f64> = e
        .payment_candidates(&first)
        .iter()
        .map(|c| c.meta.feerate_sat_vb.unwrap())
        .collect();
    assert_eq!(rates, vec![1.0, 2.0, 3.0, 4.0], "1 more each, then the cap");
    assert!(chain.payments_to(&script_of(1)).is_empty());
    assert_eq!(e.unconfirmed_distributions().len(), 1);
}

/// More payouts due than `max_outputs_per_tx`: 25 miners at 10 to a transaction are paid in three
/// distributions, a block for each, each recorded before it is sent, every miner exactly, its page
/// naming its transaction and output.
#[test]
fn with_bitcoind_twenty_five_miners_at_ten_a_transaction_are_paid_in_three() {
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.max_outputs_per_tx = 10;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.pay_external(&cfg.payout_script().unwrap(), 50_000_000);
    chain.advance(1);
    let key = cfg.hub_key().unwrap();
    let mut e = Engine::new(cfg, key, chain.clone(), None, None).unwrap();
    let miners: Vec<(Key32, u64)> = (1..=25u8)
        .map(|i| {
            (
                credit(&mut e, i, 100_000 + i as i64 * 1_000),
                100_000 + i as u64 * 1_000,
            )
        })
        .collect();
    // One transaction in flight at a time: a block for each.
    for n in 1..=3 {
        e.tick();
        e.tick();
        assert_eq!(e.state.distributions.len(), n);
        chain.advance(1);
    }
    e.tick();
    let sizes: Vec<usize> = e
        .state
        .distributions
        .iter()
        .map(|d| d.outputs.len())
        .collect();
    assert_eq!(sizes, vec![10, 10, 5]);
    assert!(e.unconfirmed_distributions().is_empty());
    for (i, (npub, owed)) in miners.iter().enumerate() {
        let paid = chain.payments_to(&script_of(i as u8 + 1));
        assert_eq!(paid.len(), 1, "miner {i}");
        assert_eq!(paid[0].sats, *owed, "miner {i}");
        assert_eq!(e.state.balance(npub), 0);
        assert_eq!(
            page_payouts(&e, npub),
            vec![(
                hubledger::btc::display_hex(&paid[0].txid.0),
                paid[0].vout as u64
            )],
            "miner {i}"
        );
    }
}

/// The second of two transactions cannot be paid: its miners and those after it stay owed, the
/// first is recorded and sent, and `/health` says which one waits. One the wallet's coins cannot
/// pay in one transaction has them merged first, and is paid once a block has the merges.
#[test]
fn with_bitcoind_a_later_transaction_that_cannot_be_paid_leaves_only_its_miners_owed() {
    // Funds for the first only.
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.max_outputs_per_tx = 2;
    cfg.validate().unwrap();
    let payout = cfg.payout_script().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.pay_external(&payout, 2_500_000);
    chain.advance(1);
    let key = cfg.hub_key().unwrap();
    let mut e = Engine::new(cfg.clone(), key.clone(), chain.clone(), None, None).unwrap();
    let a = credit(&mut e, 1, 1_000_000);
    let b = credit(&mut e, 2, 1_000_000);
    let c = credit(&mut e, 3, 1_000_000);
    e.tick();
    assert_eq!(e.state.distributions.len(), 1);
    assert_eq!((e.state.balance(&a), e.state.balance(&b)), (0, 0));
    assert_eq!(e.state.balance(&c), 1_000_000, "still owed");
    // The second is tried once a block has the first, and there is too little for it.
    chain.advance(1);
    e.tick();
    assert_eq!(e.state.distributions.len(), 1);
    assert_eq!(e.state.balance(&c), 1_000_000, "still owed");
    held_up(&e).expect("held up");
    chain.pay_external(&payout, 2_000_000);
    chain.advance(1);
    e.tick();
    assert_eq!(e.state.balance(&c), 0);
    assert_eq!(chain.payments_to(&script_of(3)).len(), 1);

    // Too many coins for the second: merged, then paid.
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.max_outputs_per_tx = 1;
    cfg.validate().unwrap();
    let payout = cfg.payout_script().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    for sats in [600_000, 1_000_000, 1_000_000, 1_000_000, 1_000_000] {
        chain.pay_external(&payout, sats);
    }
    chain.advance(1);
    chain.limit_inputs(3);
    let key = cfg.hub_key().unwrap();
    let mut e = Engine::new(cfg, key, chain.clone(), None, None).unwrap();
    let small = credit(&mut e, 1, 500_000);
    let large = credit(&mut e, 2, 3_500_000);
    e.tick();
    assert_eq!(e.state.distributions.len(), 1, "the first");
    assert_eq!(e.state.balance(&small), 0);
    chain.advance(1);
    e.tick();
    assert_eq!(e.state.distributions.len(), 1);
    assert_eq!(e.state.balance(&large), 3_500_000, "still owed");
    assert!(
        !e.unconfirmed_consolidations().is_empty(),
        "its coins merged"
    );
    chain.advance(1);
    e.tick();
    chain.advance(1);
    e.tick();
    assert_eq!(e.state.balance(&large), 0);
    let paid = chain.payments_to(&script_of(2));
    assert_eq!(paid.len(), 1);
    assert_eq!(paid[0].sats, 3_500_000);
}

/// A hub on the BDK wallet as [`hub`] makes it, with `tweak` applied to its config.
fn hub_with(name: &str, funds: u64, tweak: impl FnOnce(&mut HubConfig, &std::path::Path)) -> Hub {
    let h = hub(name, funds, None);
    let mut cfg = h.cfg.clone();
    tweak(&mut cfg, &h.dir);
    cfg.validate().unwrap();
    let key = cfg.hub_key().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    let engine = Engine::new(cfg.clone(), key, chain, None, None).unwrap();
    let dir = h.dir.clone();
    let payout = h.payout.clone();
    let node = h.node.clone();
    let anchor = h.anchor.clone();
    std::mem::forget(h);
    let h = Hub {
        dir,
        cfg,
        payout,
        node,
        engine: Mutex::new(engine),
        anchor,
    };
    h.adopt_anchor();
    h
}

/// What `txs` pay `script`.
fn received_in(txs: &[Transaction], script: &[u8]) -> u64 {
    txs.iter()
        .flat_map(|t| &t.output)
        .filter(|o| o.script_pubkey.as_bytes() == script)
        .map(|o| o.value.to_sat())
        .sum()
}

/// What the chain's blocks pay `script`: rule 5's "received", read from the chain.
fn received(node: &Node, script: &[u8]) -> u64 {
    node.blocks
        .lock()
        .unwrap()
        .iter()
        .flat_map(|b| b.txdata.iter().skip(1))
        .flat_map(|t| t.output.iter())
        .filter(|o| o.script_pubkey.as_bytes() == script)
        .map(|o| o.value.to_sat())
        .sum()
}

/// The BDK wallet: a distribution no block has after `rbf_after_blocks` is replaced by one paying
/// the miner the same, its fee from the hub's coins, recorded before it is sent. A block with the
/// bump confirms the distribution as the bump; one with the first (the race) as the first. Either
/// way the miner is paid exactly once on the chain, as rule 5 reads it, and nothing is read as
/// replaced.
#[test]
fn with_a_bdk_wallet_a_stuck_distribution_is_bumped_and_whichever_confirms_is_the_payment() {
    for first_wins in [false, true] {
        let h = hub_with(&format!("bdk-rbf-{first_wins}"), 5_000_000, |cfg, _| {
            cfg.wallet.rbf_after_blocks = 2;
        });
        let npub = h.credit(1, 1_000_000);
        let mut w = h.wallet();
        wallet::cycle(&h.engine, &mut w).unwrap();
        let first = h.node.sent()[0].clone();
        for _ in 0..2 {
            h.node.mine(&ScriptBuf::new(), 0, vec![]);
            wallet::cycle(&h.engine, &mut w).unwrap();
        }
        let sent = h.node.sent();
        let bump = sent.last().unwrap().clone();
        {
            let e = h.engine.lock().unwrap();
            let c = e.payment_candidates(&Key32(first.compute_txid().to_byte_array()));
            assert_ne!(
                bump.compute_txid(),
                first.compute_txid(),
                "bumped: {:?} {c:?}",
                e.alerts
            );
        }
        // It conflicts with the first, pays the miner the same, and more fee.
        assert!(bump.input.iter().any(|i| first
            .input
            .iter()
            .any(|f| f.previous_output == i.previous_output)));
        let pays = |t: &Transaction| -> u64 {
            t.output
                .iter()
                .filter(|o| o.script_pubkey.as_bytes() == &script_of(1)[..])
                .map(|o| o.value.to_sat())
                .sum()
        };
        assert_eq!(pays(&bump), 1_000_000);
        assert!(bump.input.iter().all(|i| i.sequence.is_rbf()));
        let origin = Key32(first.compute_txid().to_byte_array());
        {
            let e = h.engine.lock().unwrap();
            let c = e.payment_candidates(&origin);
            assert_eq!(c.len(), 2);
            assert!(c[1].meta.fee_sats > c[0].meta.fee_sats, "{c:?}");
            assert!(
                c[1].meta.feerate_sat_vb.unwrap() >= c[0].meta.feerate_sat_vb.unwrap() + 1.0 - 1e-9,
                "{c:?}"
            );
        }
        let winner = if first_wins {
            first.clone()
        } else {
            bump.clone()
        };
        h.node.mine(&ScriptBuf::new(), 0, vec![winner.clone()]);
        wallet::cycle(&h.engine, &mut w).unwrap();
        let e = h.engine.lock().unwrap();
        assert!(e.unconfirmed_wallet_txs().is_empty(), "confirmed");
        assert_eq!(
            e.state.distributions[0].txid.0,
            winner.compute_txid().to_byte_array()
        );
        let page = e.miner_body(Path::Federation, &npub);
        assert_eq!(
            page["payouts"][0]["txid"],
            winner.compute_txid().to_string()
        );
        assert_eq!(
            received(&h.node, &script_of(1)),
            1_000_000,
            "rule 5: paid once"
        );
        assert!(
            !e.alerts.iter().any(|a| a.contains("replaced")),
            "{:?}",
            e.alerts
        );
        assert_eq!(e.state.balance(&npub), 0);
    }
}

/// The BDK wallet pays 25 miners at 10 to a transaction in three, each once a block has the one
/// before: every miner exactly, its page naming its transaction and output.
#[test]
fn with_a_bdk_wallet_twenty_five_miners_at_ten_a_transaction_are_paid_in_three() {
    let h = hub_with("bdk-batch", 1_000_000, |cfg, _| {
        cfg.wallet.max_outputs_per_tx = 10;
    });
    let coins = paid_from_outside(&h.payout, &[1_000_000; 3], 3);
    h.node.mine(&ScriptBuf::new(), 0, vec![coins]);
    let miners: Vec<(Key32, u64)> = (1..=25u8)
        .map(|i| {
            (
                h.credit(i, 40_000 + i as i64 * 100),
                40_000 + i as u64 * 100,
            )
        })
        .collect();
    let mut w = h.wallet();
    // One transaction in flight at a time: a block for each, spending the anchor of the last.
    for n in 1..=3 {
        wallet::cycle(&h.engine, &mut w).unwrap();
        wallet::cycle(&h.engine, &mut w).unwrap();
        let sent = h.node.sent();
        assert_eq!(sent.len(), n);
        if n > 1 {
            let anchor = OutPoint::new(sent[n - 2].compute_txid(), 0);
            assert_eq!(sent[n - 1].input[0].previous_output, anchor);
        }
        h.node.mine(&ScriptBuf::new(), 0, vec![sent[n - 1].clone()]);
    }
    let sent = h.node.sent();
    let mut spent: Vec<OutPoint> = sent
        .iter()
        .flat_map(|t| t.input.iter().map(|i| i.previous_output))
        .collect();
    let n = spent.len();
    spent.sort();
    spent.dedup();
    assert_eq!(spent.len(), n, "no coin spent twice");
    wallet::cycle(&h.engine, &mut w).unwrap();
    let e = h.engine.lock().unwrap();
    assert_eq!(e.state.distributions.len(), 3);
    assert!(e.unconfirmed_wallet_txs().is_empty());
    for (i, (npub, owed)) in miners.iter().enumerate() {
        let script = script_of(i as u8 + 1);
        assert_eq!(received(&h.node, &script), *owed, "miner {i}");
        assert_eq!(e.state.balance(npub), 0);
        let page = e.miner_body(Path::Federation, npub);
        let txid = page["payouts"][0]["txid"].as_str().unwrap().to_string();
        let vout = page["payouts"][0]["vout"].as_u64().unwrap() as usize;
        let tx = sent
            .iter()
            .find(|t| t.compute_txid().to_string() == txid)
            .expect("a transaction sent");
        assert_eq!(tx.output[vout].script_pubkey.as_bytes(), &script[..]);
        assert_eq!(tx.output[vout].value.to_sat(), *owed);
    }
}

/// `hb-hub new-wallet` then `encrypt-wallet`: the hub loads the encrypted file with its key file
/// and pays from it. The wrong key, or none, and it does not start.
#[test]
fn an_encrypted_descriptor_file_loads_with_its_key_and_pays() {
    let h = hub_with("encrypted", 5_000_000, |cfg, dir| {
        let plain = cfg.wallet.descriptor_file.clone().unwrap();
        let key = dir.join("wallet.key");
        hub_api::walletcrypt::new_key_file(&key).unwrap();
        let secret = hub_api::walletcrypt::WalletSecret::from_config(key.to_str(), None)
            .unwrap()
            .unwrap();
        let text = std::fs::read(&plain).unwrap();
        let sealed = hub_api::walletcrypt::encrypt(&text, &secret).unwrap();
        let enc = dir.join("wallet.desc.enc");
        hub_api::walletcrypt::write_private(&enc, &sealed).unwrap();
        std::fs::remove_file(&plain).unwrap();
        cfg.wallet.descriptor_file = Some(enc.to_str().unwrap().into());
        cfg.wallet.descriptor_key_file = Some(key.to_str().unwrap().into());
    });
    let enc = std::fs::read(h.cfg.wallet.descriptor_file.as_deref().unwrap()).unwrap();
    assert!(enc.starts_with(b"HBENC1\n"));
    assert!(
        !String::from_utf8_lossy(&enc).contains("prv"),
        "no key in the clear"
    );

    // Without its key, and with another, it does not open.
    let mut no_key = h.cfg.wallet.clone();
    no_key.descriptor_key_file = None;
    let open = |cfg: &hub_api::config::WalletCfg| {
        HubWallet::open(cfg, "regtest", h.payout.as_bytes(), None, h.node.clone())
    };
    let err = open(&no_key).err().unwrap();
    assert!(err.to_string().contains("encrypted"), "{err:#}");
    let other = h.dir.join("other.key");
    hub_api::walletcrypt::new_key_file(&other).unwrap();
    let mut wrong = h.cfg.wallet.clone();
    wrong.descriptor_key_file = Some(other.to_str().unwrap().into());
    let err = open(&wrong).err().unwrap();
    assert!(format!("{err:#}").contains("cannot open"), "{err:#}");

    let a = h.credit(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sent = h.node.sent();
    assert_eq!(sent.len(), 1);
    assert!(sent[0]
        .output
        .iter()
        .any(|o| o.script_pubkey.as_bytes() == &script_of(1)[..] && o.value.to_sat() == 1_000_000));
    assert_eq!(h.balance(&a), 0);
}

/// A watch-only hub (public descriptors, `psbt_dir`): a distribution is recorded, then written out
/// as a PSBT, and nothing leaves. `sign-psbt` signs it with the private descriptors; the hub checks
/// what comes back is the transaction it recorded, and sends it. A signer that changed a payout
/// is refused, alerted, and its answer set aside; the distribution waits for a good one. Without
/// `psbt_dir` public descriptors are refused.
#[test]
fn a_watch_only_hub_pays_through_its_external_signer_and_refuses_a_tampered_answer() {
    let mut private = String::new();
    let h = hub_with("watch-only", 5_000_000, |cfg, dir| {
        let plain = cfg.wallet.descriptor_file.clone().unwrap();
        private = std::fs::read_to_string(&plain).unwrap();
        let mut lines = private.lines();
        let (ext, chg) = (lines.next().unwrap(), lines.next().unwrap());
        let (pub_ext, pub_chg) = wallet::public_descriptors(ext, chg, "regtest").unwrap();
        assert!(!pub_ext.contains("prv") && !pub_chg.contains("prv"));
        let public = dir.join("wallet.pub.desc");
        std::fs::write(&public, format!("{pub_ext}\n{pub_chg}\n")).unwrap();
        cfg.wallet.descriptor_file = Some(public.to_str().unwrap().into());
        cfg.wallet.psbt_dir = Some(dir.join("psbt").to_str().unwrap().into());
    });
    // Public descriptors with no signer to sign: refused.
    let mut no_signer = h.cfg.wallet.clone();
    no_signer.psbt_dir = None;
    let err = HubWallet::open(
        &no_signer,
        "regtest",
        h.payout.as_bytes(),
        None,
        h.node.clone(),
    )
    .err()
    .unwrap();
    assert!(err.to_string().contains("psbt_dir"), "{err:#}");

    let a = h.credit(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(h.node.sent().is_empty(), "nothing leaves unsigned");
    assert_eq!(h.balance(&a), 0, "recorded, with its ledger entries");
    let pending = h.engine.lock().unwrap().pending_psbts();
    assert_eq!(pending.len(), 1);
    let id = bdk_wallet::bitcoin::Txid::from_byte_array(pending[0].txid.0);
    let dir = std::path::PathBuf::from(h.cfg.wallet.psbt_dir.as_deref().unwrap());
    let unsigned = std::fs::read(dir.join(format!("distribution-{id}.psbt"))).unwrap();
    // Nothing more is built, nor sent again, while it waits.
    h.node.mine(&ScriptBuf::new(), 0, vec![]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(h.node.sent().is_empty());
    assert_eq!(h.engine.lock().unwrap().pending_psbts().len(), 1);

    // A signer that pays itself what was the miner's.
    let mut tampered = bdk_wallet::bitcoin::Psbt::deserialize(&unsigned).unwrap();
    let miner_out = tampered
        .unsigned_tx
        .output
        .iter_mut()
        .find(|o| o.script_pubkey.as_bytes() == &script_of(1)[..])
        .unwrap();
    miner_out.script_pubkey = ScriptBuf::from_bytes(script_of(66));
    let signed = wallet::sign_psbt(&private, &tampered.serialize()).unwrap();
    let answer = dir.join(format!("distribution-{id}.signed.psbt"));
    std::fs::write(&answer, signed).unwrap();
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(h.node.sent().is_empty(), "a tampered answer was sent");
    {
        let e = h.engine.lock().unwrap();
        assert!(
            e.alerts.iter().any(|m| m.contains("was refused")),
            "{:?}",
            e.alerts
        );
        assert_eq!(e.pending_psbts().len(), 1, "it still waits");
    }
    assert!(!answer.exists(), "set aside");
    assert!(dir
        .join(format!("distribution-{id}.signed.rejected"))
        .exists());

    // Signed as recorded: checked, sent, and confirmed.
    let signed = wallet::sign_psbt(&private, &unsigned).unwrap();
    std::fs::write(&answer, signed).unwrap();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sent = h.node.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].compute_txid(), id);
    assert!(h.engine.lock().unwrap().pending_psbts().is_empty());
    h.node.mine(&ScriptBuf::new(), 0, sent.clone());
    wallet::cycle(&h.engine, &mut w).unwrap();
    let e = h.engine.lock().unwrap();
    assert!(e.unconfirmed_wallet_txs().is_empty(), "confirmed");
    assert_eq!(
        received(&h.node, &script_of(1)),
        1_000_000,
        "rule 5: paid exactly"
    );
    let page = e.miner_body(Path::Federation, &a);
    assert_eq!(page["payouts"][0]["txid"], id.to_string());
}

/// A federation whose chain takes no payment under 1.5 sat/vB, where hubs sign at 1: every
/// distribution waits, is bumped a block later, and confirms as the bump; and paid one miner to a
/// transaction. The auditor's rule 5, read from the chain, passes for every miner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bumped_and_batched_distributions_pass_rule_5() {
    let net = Devnet::start(DevnetConfig {
        hubs: 2,
        miners_per_hub: 3,
        local_difficulty: 1.0 / 16384.0,
        federation_difficulty: 1.0 / 2048.0,
        bitcoin_difficulty: 1.0 / 256.0,
        window_shares: 40,
        coinbase_maturity: 2,
        external_block_secs: 1.0,
        rbf_after_blocks: 1,
        max_outputs_per_tx: 1,
        ..Default::default()
    })
    .await
    .expect("devnet starts");
    net.chain.set_fee_rates(1.0, 1.5);
    net.start_mining();
    let mined = net
        .wait_for(Duration::from_secs(120), |n| {
            n.miners
                .iter()
                .filter(|m| m.hub == 0)
                .all(|m| m.stats.accepted.load(Ordering::Relaxed) >= 3)
        })
        .await;
    assert!(mined, "a miner of hub 0 had no shares accepted");
    let from = net.chain.height();
    // Paid by a federation block found after every miner was in, in more than one transaction,
    // and a bump confirmed.
    let paid = net
        .wait_for(Duration::from_secs(240), |n| {
            let e = n.hubs[0].engine.lock().unwrap();
            let paid_ms = e
                .state
                .window_payouts
                .iter()
                .filter(|w| w.height > from)
                .map(|w| w.received_ms)
                .min();
            let after: Vec<_> = e
                .state
                .distributions
                .iter()
                .filter(|d| paid_ms.is_some_and(|t| d.created_ms >= t))
                .collect();
            after.len() >= 2 && e.metrics.rbf_bumps > 0
        })
        .await;
    assert!(paid, "hub 0 never paid in several bumped transactions");
    net.stop_mining();
    // Mature every block found before `stop_mining` (`coinbase_maturity = 2`), then wait
    // for every resulting bumped distribution to confirm.
    let h_stop = net.chain.height();
    assert!(
        net.wait_for(Duration::from_secs(30), |n| n.chain.height() >= h_stop + 3)
            .await
    );
    let settled = net
        .wait_for(Duration::from_secs(60), |n| {
            n.chain.stalled().is_empty()
                && n.hubs.iter().all(|h| {
                    let e = h.engine.lock().unwrap();
                    e.unconfirmed_distributions().is_empty()
                        && n.miners.iter().filter(|m| m.hub == 0).all(|m| {
                            (e.state.balance(&m.key.pubkey()).max(0) as u64)
                                < e.cfg.wallet.distribution_min_sats
                        })
                })
        })
        .await;
    assert!(
        settled,
        "distributions still waiting: {:?}",
        net.chain.stalled()
    );
    let h = net.chain.height();
    assert!(
        net.wait_for(Duration::from_secs(30), |n| n.chain.height() >= h + 4)
            .await
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    {
        let e = net.hubs[0].engine.lock().unwrap();
        assert!(e.state.distributions.iter().all(|d| d.outputs.len() <= 1));
        assert!(
            !e.alerts.iter().any(|a| a.contains("replaced")),
            "{:?}",
            e.alerts
        );
    }
    for i in 0..net.miners.len() {
        if net.miners[i].hub == 0 {
            let r = net.audit(i, 1).await.expect("audit runs");
            assert!(
                r.ok(),
                "miner {i}: failures={:?} rules={:?} notes={:?}",
                r.failures,
                r.rules,
                r.notes
            );
            assert!(r.received_sats >= r.expected_sats, "rule 5: {r:?}");
        }
    }
}

/// The live soak's `hub-b` (Bitcoin Core's wallet, `max_outputs_per_tx = 2`,
/// `rbf_after_blocks = 1`): a round paying five miners in three transactions waits under what
/// blocks take, is bumped a block later and again, and more becomes owed meanwhile. Then a miner
/// that had not seen the bumps takes each first transaction. No second round is signed while the
/// first is in flight: on Bitcoin Core it would have been funded from a bump's unconfirmed
/// change, which the block taking the first transaction conflicts, and its miners debited and
/// never paid. It is signed at the block that has the first round; nothing is read as replaced,
/// and each miner receives what it was owed, once.
#[test]
fn with_bitcoind_no_round_is_signed_while_a_bumped_round_is_in_flight() {
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.rbf_after_blocks = 1;
    cfg.wallet.max_outputs_per_tx = 2;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.pay_external(&cfg.payout_script().unwrap(), 20_000_000);
    chain.advance(1);
    chain.set_fee_rates(1.0, 1_000.0);
    let key = cfg.hub_key().unwrap();
    let mut e = Engine::new(cfg, key, chain.clone(), None, None).unwrap();
    let miners: Vec<Key32> = (1..=5).map(|i| credit(&mut e, i, 1_000_000)).collect();
    e.tick();
    let round1: Vec<Key32> = e.state.distributions.iter().map(|d| d.txid).collect();
    assert_eq!(
        round1.len(),
        1,
        "five payouts at two to a transaction, one at a time"
    );
    assert_eq!(chain.stalled().len(), 1, "under what blocks take");
    let signs = chain.sign_calls();

    // A block: each is bumped, and its bump waits too. More is owed meanwhile: not paid.
    chain.advance(1);
    for i in 1..=2 {
        credit(&mut e, i, 500_000);
    }
    e.tick();
    for t in &round1 {
        assert_eq!(e.payment_candidates(t).len(), 2, "bumped");
    }
    assert_eq!(
        chain.sign_calls(),
        signs,
        "a second transaction while the first is in flight"
    );
    assert_eq!(e.state.distributions.len(), 1);
    // Another block, the first round still in flight: bumped again, and still no second round.
    chain.advance(1);
    e.tick();
    for t in &round1 {
        assert_eq!(e.payment_candidates(t).len(), 3, "bumped again");
    }
    assert_eq!(chain.sign_calls(), signs);
    // Held for the block: more ticks at the same height look up and send nothing again.
    let resends = chain.resend_calls();
    for _ in 0..3 {
        e.tick();
    }
    assert_eq!(chain.resend_calls(), resends, "sent again at each tick");
    for (i, m) in miners.iter().enumerate() {
        let owed = if i < 2 { 500_000 } else { 1_000_000 };
        assert_eq!(e.state.balance(m), owed, "still owed");
    }

    // A miner that had not seen the bumps takes each first transaction; blocks take any fee
    // rate from now on.
    for t in &round1 {
        chain.mine_stalled(t);
    }
    chain.set_fee_rates(1.0, 0.0);
    chain.advance(1);
    e.tick();
    let confirmed_at = chain.height();
    for (t, d) in round1.iter().zip(&e.state.distributions) {
        assert_eq!(d.txid, *t, "confirmed as the first transaction");
    }
    // The second, signed at the block that has the first; and the rest, a block for each.
    assert_eq!(chain.sign_calls(), signs + 1, "the second transaction");
    assert_eq!(e.state.distributions.len(), 2);
    let created = e.payment_candidates(&e.state.distributions[1].txid)[0]
        .meta
        .created_height;
    assert_eq!(created, Some(confirmed_at));
    for _ in 0..3 {
        chain.advance(1);
        e.tick();
    }
    assert_eq!(e.state.distributions.len(), 4);
    assert!(e.unconfirmed_distributions().is_empty());
    assert!(
        !e.alerts
            .iter()
            .any(|a| a.contains("replaced") || a.contains("could not sign")),
        "{:?}",
        e.alerts
    );
    for (i, m) in (1..=5u8).zip(&miners) {
        let paid: Vec<u64> = chain
            .payments_to(&script_of(i))
            .iter()
            .map(|p| p.sats)
            .collect();
        let owed = if i <= 2 {
            vec![1_000_000, 500_000]
        } else {
            vec![1_000_000]
        };
        assert_eq!(paid, owed, "miner {i}: paid each once");
        assert_eq!(e.state.balance(m), 0);
    }
}

/// The BDK wallet holds a new round while one it sent is in no block, as `bitcoind`'s does: a
/// distribution bumped a block later, more owed meanwhile, and a block that takes the first
/// transaction. The second distribution is built only then, from coins that block confirmed, never
/// from the change of the bump it conflicted.
#[test]
fn with_a_bdk_wallet_no_round_is_built_while_a_bumped_one_is_in_flight() {
    let h = hub_with("bdk-in-flight", 5_000_000, |cfg, _| {
        cfg.wallet.rbf_after_blocks = 1;
    });
    let a = h.credit(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let first = h.node.sent()[0].clone();
    h.node.mine(&ScriptBuf::new(), 0, vec![]);
    let b = h.credit(2, 500_000);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let bump = h.node.sent().last().unwrap().clone();
    assert_ne!(bump.compute_txid(), first.compute_txid(), "bumped");
    let pays_b = |t: &Transaction| {
        t.output
            .iter()
            .any(|o| o.script_pubkey.as_bytes() == &script_of(2)[..])
    };
    assert!(
        !h.node.sent().iter().any(pays_b),
        "a second round while the first is in flight"
    );
    assert_eq!(h.engine.lock().unwrap().state.distributions.len(), 1);
    assert_eq!(h.balance(&b), 500_000);

    // A block takes the first transaction: the next round, from what it confirmed.
    h.node.mine(&ScriptBuf::new(), 0, vec![first.clone()]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let second = h.node.sent().into_iter().find(pays_b).expect("paid");
    assert!(second
        .input
        .iter()
        .all(|i| i.previous_output.txid != bump.compute_txid()));
    h.node.mine(&ScriptBuf::new(), 0, vec![second]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let e = h.engine.lock().unwrap();
    assert!(e.unconfirmed_wallet_txs().is_empty());
    assert!(
        !e.alerts.iter().any(|a| a.contains("replaced")),
        "{:?}",
        e.alerts
    );
    assert_eq!(received(&h.node, &script_of(1)), 1_000_000);
    assert_eq!(received(&h.node, &script_of(2)), 500_000);
    assert_eq!((e.state.balance(&a), e.state.balance(&b)), (0, 0));
}

/// The BDK wallet sweeps nothing to cold storage while a transaction it sent is in no block, bumped
/// or not: a block may take either, and the change of the one it passes over is never spendable.
/// Once a block has it, what is not owed is swept.
#[test]
fn with_a_bdk_wallet_nothing_is_swept_while_a_bumped_transaction_waits() {
    let cold = hubledger::btc::script_to_address(&script_of(9), "regtest").unwrap();
    let h = hub_with("bdk-bumped-sweep", 5_000_000, |cfg, _| {
        cfg.wallet.rbf_after_blocks = 1;
        cfg.wallet.cold_sweep_address = Some(cold.clone());
    });
    let to_cold = |t: &Transaction| {
        t.output
            .iter()
            .any(|o| o.script_pubkey.as_bytes() == &script_of(9)[..])
    };
    let mut w = h.wallet();
    // The first round: a distribution, and once it is confirmed the sweep of the rest.
    h.credit(1, 1_000_000);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sent = h.node.sent();
    assert_eq!(sent.len(), 1, "the distribution");
    assert!(!to_cold(&sent[0]));
    h.node.mine(&ScriptBuf::new(), 0, sent);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let sent = h.node.sent();
    assert_eq!(sent.len(), 2, "the sweep");
    assert!(to_cold(&sent[1]));
    h.node.mine(&ScriptBuf::new(), 0, vec![sent[1].clone()]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(h.engine.lock().unwrap().unconfirmed_wallet_txs().is_empty());

    // A distribution from what was kept, in no block a block later: bumped.
    h.credit(2, 20_000);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let first = h.node.sent().last().unwrap().clone();
    assert!(!to_cold(&first));
    h.node.mine(&ScriptBuf::new(), 0, vec![]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let origin = Key32(first.compute_txid().to_byte_array());
    assert_eq!(
        h.engine.lock().unwrap().payment_candidates(&origin).len(),
        2
    );

    // Money from outside, not owed: not swept while the bumped one waits.
    let before = h.node.sent().len();
    h.node.mine(
        &ScriptBuf::new(),
        0,
        vec![paid_from_outside(&h.payout, &[1_000_000], 7)],
    );
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(
        !h.node.sent()[before..].iter().any(to_cold),
        "swept while a bumped transaction waits"
    );
    // A block takes the first: then it is swept.
    h.node.mine(&ScriptBuf::new(), 0, vec![first]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let swept: u64 = h
        .node
        .sent()
        .iter()
        .skip(before)
        .filter(|t| to_cold(t))
        .flat_map(|t| t.output.iter())
        .filter(|o| o.script_pubkey.as_bytes() == &script_of(9)[..])
        .map(|o| o.value.to_sat())
        .sum();
    assert!(swept > 900_000 && swept < 1_000_000, "swept {swept}");
}

/// The same on a federation whose blocks take no payment under 1,000 sat/vB while it mines: five
/// miners of hub 0 paid two to a transaction, every round bumped each block, until a miner takes
/// each first transaction. No round is signed while one before it is in no block, and the
/// auditor's rules 1 to 7 pass for every miner, each receiving what it is due.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bumped_round_whose_first_transactions_confirm_holds_the_next_and_passes_rule_5() {
    let net = Devnet::start(DevnetConfig {
        hubs: 2,
        miners_per_hub: 5,
        local_difficulty: 1.0 / 16384.0,
        federation_difficulty: 1.0 / 2048.0,
        bitcoin_difficulty: 1.0 / 256.0,
        window_shares: 40,
        coinbase_maturity: 2,
        external_block_secs: 1.0,
        rbf_after_blocks: 1,
        max_outputs_per_tx: 2,
        ..Default::default()
    })
    .await
    .expect("devnet starts");
    net.chain.set_fee_rates(1.0, 1_000.0);
    net.start_mining();
    let mined = net
        .wait_for(Duration::from_secs(120), |n| {
            n.miners
                .iter()
                .filter(|m| m.hub == 0)
                .all(|m| m.stats.accepted.load(Ordering::Relaxed) >= 3)
        })
        .await;
    assert!(mined, "a miner of hub 0 had no shares accepted");
    // A transaction in flight and bumped, and more owed meanwhile.
    let in_flight = net
        .wait_for(Duration::from_secs(240), |n| {
            let e = n.hubs[0].engine.lock().unwrap();
            let pending = e.unconfirmed_distributions();
            !pending.is_empty()
                && pending
                    .iter()
                    .all(|d| e.payment_candidates(&d.txid).len() >= 2)
                && n.miners.iter().filter(|m| m.hub == 0).any(|m| {
                    e.state.balance(&m.key.pubkey()).max(0) as u64
                        >= e.cfg.wallet.distribution_min_sats
                })
        })
        .await;
    assert!(
        in_flight,
        "hub 0 never had a bumped round in flight with more owed"
    );
    // Some blocks more with the round in flight.
    let h = net.chain.height();
    assert!(
        net.wait_for(Duration::from_secs(30), |n| n.chain.height() >= h + 3)
            .await
    );
    net.stop_mining();
    // A miner that had not seen the bumps takes each first transaction.
    for hub in &net.hubs {
        let origins: Vec<Key32> = {
            let e = hub.engine.lock().unwrap();
            e.unconfirmed_distributions()
                .iter()
                .map(|d| d.txid)
                .collect()
        };
        let stalled = net.chain.stalled();
        for t in origins.iter().filter(|t| stalled.contains(t)) {
            net.chain.mine_stalled(t);
        }
    }
    net.chain.set_fee_rates(1.0, 0.0);
    let h_stop = net.chain.height();
    assert!(
        net.wait_for(Duration::from_secs(30), |n| n.chain.height() >= h_stop + 3)
            .await
    );
    let settled = net
        .wait_for(Duration::from_secs(60), |n| {
            n.chain.stalled().is_empty()
                && n.hubs.iter().enumerate().all(|(i, h)| {
                    let e = h.engine.lock().unwrap();
                    e.unconfirmed_distributions().is_empty()
                        && n.miners.iter().filter(|m| m.hub == i).all(|m| {
                            (e.state.balance(&m.key.pubkey()).max(0) as u64)
                                < e.cfg.wallet.distribution_min_sats
                        })
                })
        })
        .await;
    assert!(
        settled,
        "distributions still waiting: {:?}",
        net.chain.stalled()
    );
    let h = net.chain.height();
    assert!(
        net.wait_for(Duration::from_secs(30), |n| n.chain.height() >= h + 4)
            .await
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    {
        let e = net.hubs[0].engine.lock().unwrap();
        assert!(
            !e.alerts
                .iter()
                .any(|a| a.contains("replaced") || a.contains("could not sign")),
            "{:?}",
            e.alerts
        );
        // Each distribution: the height its first transaction was signed at, and the one that
        // confirmed it.
        let rows: Vec<(u32, u32)> = {
            let conn = e.store().conn();
            let mut q = conn
                .prepare(
                    "SELECT c0.created_height, d.confirmed_height FROM distributions d
                     JOIN tx_candidates c ON c.txid = d.txid
                     JOIN tx_candidates c0 ON c0.origin = c.origin AND c0.seq = 0",
                )
                .unwrap();
            q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        assert!(rows.len() >= 2, "{rows:?}");
        for (signed, _) in &rows {
            for (before, confirmed) in rows.iter().filter(|(s, _)| s < signed) {
                assert!(
                    confirmed <= signed,
                    "a round signed at {signed} while one signed at {before} was in no block until {confirmed}"
                );
            }
        }
        // A round confirmed as its first transactions, after their bumps were sent.
        let first_won: i64 = e
            .store()
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM distributions d WHERE EXISTS
                   (SELECT 1 FROM tx_candidates c WHERE c.origin = d.txid AND c.seq > 0)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            first_won >= 1,
            "{first_won} distributions confirmed as their first"
        );
    }
    for i in 0..net.miners.len() {
        if net.miners[i].hub == 0 {
            let r = net.audit(i, 1).await.expect("audit runs");
            assert!(
                r.ok(),
                "miner {i}: failures={:?} rules={:?} notes={:?}",
                r.failures,
                r.rules,
                r.notes
            );
            assert_eq!(r.received_sats, r.expected_sats, "rule 5: {r:?}");
        }
    }
}

// ---- Review fixes (B1-B7, M2, M4) ----

/// The watch-only hub of [`a_watch_only_hub_pays_through_its_external_signer_and_refuses_a_tampered_answer`],
/// with `rbf_after_blocks`: its private descriptors, for signing, and its PSBT directory.
fn watch_only_hub(name: &str, rbf_after: u32) -> (Hub, String, std::path::PathBuf) {
    let mut private = String::new();
    let h = hub_with(name, 5_000_000, |cfg, dir| {
        watch_only(cfg, dir, &mut private);
        cfg.wallet.rbf_after_blocks = rbf_after;
    });
    let dir = std::path::PathBuf::from(h.cfg.wallet.psbt_dir.as_deref().unwrap());
    (h, private, dir)
}

/// Leave `cfg` its wallet's public descriptors, and `private` the others.
fn watch_only(cfg: &mut HubConfig, dir: &std::path::Path, private: &mut String) {
    let plain = cfg.wallet.descriptor_file.clone().unwrap();
    *private = std::fs::read_to_string(&plain).unwrap();
    let mut lines = private.lines();
    let (ext, chg) = (lines.next().unwrap(), lines.next().unwrap());
    let (pub_ext, pub_chg) = wallet::public_descriptors(ext, chg, "regtest").unwrap();
    let public = dir.join("wallet.pub.desc");
    std::fs::write(&public, format!("{pub_ext}\n{pub_chg}\n")).unwrap();
    cfg.wallet.descriptor_file = Some(public.to_str().unwrap().into());
    cfg.wallet.psbt_dir = Some(dir.join("psbt").to_str().unwrap().into());
}

/// The database owes miner `id` `sats`, as [`Hub::credit`] says in memory.
fn put_owed(e: &Engine, id: u8, sats: i64) {
    let script = script_of(id);
    let conn = e.store().conn();
    conn.execute(
        "INSERT INTO ledger_entries (npub, path, kind, sats, created_ms)
         VALUES (?1, 'federation', 'credit', ?2, 1)",
        (&[id; 32][..], sats),
    )
    .unwrap();
    conn.execute(
        "INSERT INTO account_balances (npub, path, balance_sats) VALUES (?1, 'federation', ?2)
         ON CONFLICT (npub, path) DO UPDATE SET balance_sats = balance_sats + excluded.balance_sats",
        (&[id; 32][..], sats),
    )
    .unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO pay_scripts (npub, script) VALUES (?1, ?2)",
        (&[id; 32][..], &script[..]),
    )
    .unwrap();
}

/// The one PSBT waiting for the signer: its kind, txid as explorers show it, and file.
fn waiting_psbt(h: &Hub, dir: &std::path::Path) -> (String, String, std::path::PathBuf) {
    let pending = h.engine.lock().unwrap().pending_psbts();
    assert_eq!(pending.len(), 1, "one PSBT waits");
    let id = bdk_wallet::bitcoin::Txid::from_byte_array(pending[0].txid.0).to_string();
    let kind = pending[0].kind.clone();
    let path = dir.join(format!("{kind}-{id}.psbt"));
    (kind, id, path)
}

/// B1. A watch-only hub's first transaction confirms while its fee bump waits for the signer:
/// the bump's PSBT is dropped (its row and its file), a signature for it dropped in afterwards
/// is ignored, and the hub goes on to the next distribution rather than waiting forever.
#[test]
fn a_bump_waiting_for_its_signer_when_the_first_confirms_holds_nothing_up() {
    let (h, private, dir) = watch_only_hub("b1", 2);
    h.credit(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let (_, id, path) = waiting_psbt(&h, &dir);
    let signed = wallet::sign_psbt(&private, &std::fs::read(&path).unwrap()).unwrap();
    std::fs::write(dir.join(format!("distribution-{id}.signed.psbt")), signed).unwrap();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let first = h.node.sent()[0].clone();
    assert_eq!(first.compute_txid().to_string(), id);
    for _ in 0..2 {
        h.node.mine(&ScriptBuf::new(), 0, vec![]);
        wallet::cycle(&h.engine, &mut w).unwrap();
    }
    let (kind, bump_id, bump_path) = waiting_psbt(&h, &dir);
    assert_eq!(kind, "bump");
    assert!(bump_path.exists());
    let bump_unsigned = std::fs::read(&bump_path).unwrap();

    // The first confirms: the bump waits for nothing now.
    h.node.mine(&ScriptBuf::new(), 0, vec![first.clone()]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(h.engine.lock().unwrap().pending_psbts().is_empty());
    assert!(!bump_path.exists(), "its PSBT file removed");
    // Its signature, arriving late, is ignored.
    let late = wallet::sign_psbt(&private, &bump_unsigned).unwrap();
    std::fs::write(dir.join(format!("bump-{bump_id}.signed.psbt")), late).unwrap();
    let b = h.credit(2, 700_000);
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(
        h.node
            .sent()
            .iter()
            .all(|t| t.compute_txid() == first.compute_txid()),
        "the late bump was sent"
    );
    let (kind, _, _) = waiting_psbt(&h, &dir);
    assert_eq!(kind, "distribution", "the next distribution goes ahead");
    assert_eq!(h.balance(&b), 0, "recorded");
    let e = h.engine.lock().unwrap();
    assert!(
        e.unconfirmed_wallet_txs().is_empty(),
        "the first is confirmed"
    );
    assert_eq!(
        e.state.distributions[0].txid.0,
        first.compute_txid().to_byte_array()
    );
}

/// B2 and M2. A PSBT recorded whose file is gone (the hub stopped before writing it, or the
/// directory was cleared) is written out again. An answer whose signature does not verify, or
/// one too large to read, is refused and set aside before anything is recorded; a good one is
/// then taken.
#[test]
fn a_psbt_whose_file_is_lost_is_written_again_and_a_bad_signature_is_refused() {
    let (h, private, dir) = watch_only_hub("b2", 0);
    h.credit(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let (_, id, path) = waiting_psbt(&h, &dir);
    let unsigned = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), unsigned, "written out again");

    // Signed, but a signature replaced: it finalizes, and does not verify.
    let signed = wallet::sign_psbt(&private, &unsigned).unwrap();
    let mut bad = bdk_wallet::bitcoin::Psbt::deserialize(&signed).unwrap();
    for input in &mut bad.inputs {
        for sig in input.partial_sigs.values_mut() {
            sig.signature =
                bdk_wallet::bitcoin::secp256k1::ecdsa::Signature::from_compact(&[1; 64]).unwrap();
        }
    }
    let answer = dir.join(format!("distribution-{id}.signed.psbt"));
    std::fs::write(&answer, bad.serialize()).unwrap();
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(h.node.sent().is_empty(), "a bad signature sent");
    assert!(h
        .engine
        .lock()
        .unwrap()
        .alerts
        .iter()
        .any(|a| a.contains("does not verify")));
    assert!(!answer.exists());
    assert!(
        h.engine.lock().unwrap().unconfirmed_wallet_txs().is_empty(),
        "nothing recorded"
    );

    // Too large to read.
    let raw = dir.join(format!("distribution-{id}.raw"));
    std::fs::File::create(&raw)
        .unwrap()
        .set_len(33 << 20)
        .unwrap();
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(h.node.sent().is_empty());
    assert!(!raw.exists(), "set aside");

    std::fs::write(&answer, signed).unwrap();
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(h.node.sent().len(), 1);
    assert_eq!(h.node.sent()[0].compute_txid().to_string(), id);
}

/// B3. Through `bitcoind`'s wallet, which orders a transaction's outputs its own way and a fee
/// bump's differently: confirmed as the bump, every miner's page names the output that pays it
/// in the bump, in memory, in the database and after a restart, and is paid exactly once.
#[test]
fn with_bitcoind_a_bump_ordering_its_outputs_differently_keeps_each_miners_vout() {
    let db = temp_db("shuffled");
    let mut cfg = hub_config(Some(db.clone()), "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.rbf_after_blocks = 1;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.pay_external(&cfg.payout_script().unwrap(), 50_000_000);
    chain.advance(1);
    chain.shuffle_outputs();
    chain.set_fee_rates(1.0, 1.5);
    let key = cfg.hub_key().unwrap();
    let mut e = Engine::new(cfg.clone(), key.clone(), chain.clone(), None, None).unwrap();
    let miners: Vec<(Key32, u64)> = (1..=5u8)
        .map(|i| (credit(&mut e, i, 100_000 * i as i64), 100_000 * i as u64))
        .collect();
    e.tick();
    let first = e.state.distributions[0].txid;
    chain.advance(1);
    e.tick();
    assert_eq!(e.payment_candidates(&first).len(), 2, "bumped");
    chain.advance(1);
    e.tick();
    assert!(e.unconfirmed_distributions().is_empty());
    let bump = e.state.distributions[0].txid;
    assert_ne!(bump, first);
    let check = |e: &Engine| {
        for (i, (npub, owed)) in miners.iter().enumerate() {
            let paid = chain.payments_to(&script_of(i as u8 + 1));
            assert_eq!(paid.len(), 1, "miner {i} paid once");
            assert_eq!((paid[0].txid, paid[0].sats), (bump, *owed), "miner {i}");
            let shown = hubledger::btc::display_hex(&bump.0);
            assert_eq!(
                page_payouts(e, npub),
                vec![(shown, paid[0].vout as u64)],
                "miner {i}: the output that pays it"
            );
            let out = e.state.distributions[0]
                .outputs
                .iter()
                .find(|o| o.npub == *npub)
                .unwrap();
            assert_eq!(out.vout, paid[0].vout, "miner {i} in memory");
        }
    };
    check(&e);
    // The bump did order them differently.
    let vouts: Vec<u32> = (1..=5u8)
        .map(|i| chain.payments_to(&script_of(i))[0].vout)
        .collect();
    assert_ne!(vouts, vec![0, 1, 2, 3, 4], "{vouts:?}");
    drop(e);
    let e = Engine::new(cfg, key, chain.clone(), None, None).unwrap();
    check(&e);
    drop(e);
    cleanup(&db);
}

/// B7, through `bitcoind`'s wallet. Confirmed as its bump, a distribution is watched until final.
/// A reorganisation that orphans the bump's block and confirms the first instead re-keys it to
/// the first; one that confirms neither puts it back to sending and bumping, and it confirms
/// again. The miner is paid once either way, and its page names what a block has.
#[test]
fn with_bitcoind_a_reorganisation_after_one_confirmation_is_followed() {
    for first_wins in [true, false] {
        let (mut e, chain) = stuck_bitcoind_hub(&[5_000_000], 1.0, 1.5, 1);
        let npub = credit(&mut e, 1, 1_000_000);
        e.tick();
        let first = e.state.distributions[0].txid;
        chain.advance(1);
        e.tick();
        let bump = e.payment_candidates(&first)[1].txid;
        chain.advance(1);
        e.tick();
        assert_eq!(e.state.distributions[0].txid, bump, "confirmed as the bump");
        assert_eq!(e.watched_payments().len(), 1, "watched until final");

        // The bump's block is taken away; nothing confirms on its own.
        chain.set_fee_rates(1.0, 1_000.0);
        chain.reorg_payments(1);
        if first_wins {
            chain.mine_stalled(&first);
        }
        chain.advance(1);
        e.tick();
        if first_wins {
            assert_eq!(
                e.state.distributions[0].txid, first,
                "re-keyed to the first"
            );
            assert!(e.unconfirmed_distributions().is_empty());
        } else {
            assert_eq!(
                e.state.distributions[0].txid, first,
                "back under its first txid"
            );
            assert_eq!(e.unconfirmed_distributions().len(), 1, "followed again");
            assert!(e.alerts.iter().any(|a| a.contains("left the chain")));
            // Sent again, bumped as it waits, and confirmed once blocks take it.
            chain.set_fee_rates(1.0, 1.5);
            chain.advance(1);
            e.tick();
            chain.advance(1);
            e.tick();
            assert!(e.unconfirmed_distributions().is_empty(), "confirmed again");
        }
        let paid = chain.payments_to(&script_of(1));
        assert_eq!(paid.len(), 1, "paid once");
        assert_eq!(e.state.distributions[0].txid, paid[0].txid);
        assert_eq!(
            page_payouts(&e, &npub),
            vec![(
                hubledger::btc::display_hex(&paid[0].txid.0),
                paid[0].vout as u64
            )]
        );
        assert!(
            !e.alerts.iter().any(|a| a.contains("replaced")),
            "{:?}",
            e.alerts
        );
        // Final after six blocks: no longer watched.
        for _ in 0..6 {
            chain.advance(1);
            e.tick();
        }
        assert!(e.watched_payments().is_empty());
    }
}

/// B7, through the BDK wallet: confirmed as its bump, whose block a reorganisation replaces with
/// one holding the first. The distribution is re-keyed to the first, and the miner paid once.
#[test]
fn with_a_bdk_wallet_a_reorganisation_confirming_the_first_is_followed() {
    let h = hub_with("bdk-reorg", 5_000_000, |cfg, _| {
        cfg.wallet.rbf_after_blocks = 2;
    });
    let npub = h.credit(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let first = h.node.sent()[0].clone();
    for _ in 0..2 {
        h.node.mine(&ScriptBuf::new(), 0, vec![]);
        wallet::cycle(&h.engine, &mut w).unwrap();
    }
    let bump = h.node.sent().last().unwrap().clone();
    assert_ne!(bump.compute_txid(), first.compute_txid());
    h.node.mine(&ScriptBuf::new(), 0, vec![bump.clone()]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(h.engine.lock().unwrap().watched_payments().len(), 1);
    // Its block replaced by one with the first.
    let height = h.node.tip().unwrap() as usize;
    h.node.blocks.lock().unwrap().truncate(height);
    h.node
        .mine(&ScriptBuf::from_bytes(vec![0x51]), 0, vec![first.clone()]);
    h.node.mine(&ScriptBuf::new(), 0, vec![]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let e = h.engine.lock().unwrap();
    assert_eq!(
        e.state.distributions[0].txid.0,
        first.compute_txid().to_byte_array()
    );
    let page = e.miner_body(Path::Federation, &npub);
    assert_eq!(page["payouts"][0]["txid"], first.compute_txid().to_string());
    assert_eq!(
        received(&h.node, &script_of(1)),
        1_000_000,
        "rule 5: paid once"
    );
    assert!(e.unconfirmed_wallet_txs().is_empty());
}

/// B9. One distribution transaction in flight at a time, however many are due: the next is made
/// once a block has the one before, and every miner is paid once.
#[test]
fn with_bitcoind_one_distribution_transaction_a_block() {
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.max_outputs_per_tx = 1;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.pay_external(&cfg.payout_script().unwrap(), 50_000_000);
    chain.advance(1);
    let key = cfg.hub_key().unwrap();
    let mut e = Engine::new(cfg, key, chain.clone(), None, None).unwrap();
    for i in 1..=8u8 {
        credit(&mut e, i, 10_000);
    }
    for n in 1..=8 {
        for _ in 0..3 {
            e.tick();
        }
        assert_eq!(
            e.state.distributions.len(),
            n,
            "one a block, however many ticks"
        );
        chain.advance(1);
    }
    e.tick();
    assert_eq!(e.state.distributions.len(), 8);
    for i in 1..=8u8 {
        assert_eq!(chain.payments_to(&script_of(i)).len(), 1, "miner {i}");
    }
}

/// B10 (Core wallet): A distribution replaced by an external spend (all candidates
/// `Conflicted`) is detected, its miners are atomically re-credited, and the next
/// round pays them on-chain. Rule 5 fails before repayment and passes once repaid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b10_core_wallet_recredits_replaced_distribution_and_passes_rule_5() {
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.coinbase_maturity = 2;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 64.0), 2));
    // Fund hub wallet with enough coins to repay the ~50 BTC standalone block after
    // the first distribution's coin is spent externally.
    chain.pay_external(&cfg.payout_script().unwrap(), 5_500_000_000);
    chain.pay_external(&cfg.payout_script().unwrap(), 5_500_000_000);
    chain.advance(1);
    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
    let engine = Arc::new(std::sync::Mutex::new(
        Engine::new(cfg.clone(), key, chain.clone(), None, None).unwrap(),
    ));
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", al.local_addr().unwrap());
    let api_task = tokio::spawn(hub_api::api::serve(engine.clone(), al));

    // Bind miner 1, submit a share so miner 1 is in snapshot 2, then mine a
    // standalone block on snapshot 2 that matures and credits miner 1.
    let miner = hubledger::SigningKey::from_seed("b10-core-miner-1");
    let miner_id = miner.pubkey();
    let miner_script = harness::devnet::p2wpkh_for(b"b10-core-miner-1");
    {
        let mut e = engine.lock().unwrap();
        let ev = hb_miner::binding_event(
            &miner,
            &hb_miner::BindingSpec {
                hub: Some(hub_npub),
                payout_script: &miner_script,
                address: None,
                donation_bps: Some(0),
                alias: None,
                chain: "regtest",
                public: false,
            },
            e.now() / 1000,
        );
        e.apply_binding(&ev).unwrap();
        e.refresh().unwrap();
        let job1 = e.current_job().cloned().unwrap();
        let share_target =
            hubledger::target::normalize(hubledger::target::target_from_difficulty(1.0 / 16384.0));
        let p1 = harness::load::grind(&job1, [0, 0, 0, 1], 1, share_target);
        e.submit(miner_id, "w1", &p1).unwrap();

        // Freeze snapshot 2 containing miner 1's work, then mine a block on it.
        e.refresh().unwrap();
        let job2 = e.current_job().cloned().unwrap();
        let block_target = hubledger::target::from_compact(job2.template.bits);
        let p2 = harness::load::grind(&job2, [0, 0, 0, 2], 2, block_target);
        let a = e.submit(miner_id, "w1", &p2).unwrap();
        assert!(a.meets_bitcoin);
    }
    // Stall broadcasts so the first distribution does not mine yet.
    chain.set_fee_rates(1.0, 5.0);
    chain.advance(3);
    {
        let mut e = engine.lock().unwrap();
        e.tick();
        assert_eq!(e.state.distributions.len(), 1, "first distribution signed");
        assert_eq!(
            e.state.balance(&miner_id),
            0,
            "debited by first distribution"
        );
    }
    let replaced_txid = engine.lock().unwrap().state.distributions[0].txid;
    // External spend conflicts the stalled distribution: miner 1 got 0 on-chain!
    chain.conflict_stalled(&replaced_txid);
    chain.advance(1);

    // Before recovery runs, Rule 5 MUST FAIL because the miner was never paid on-chain.
    let audit_before = {
        let chain = chain.clone();
        let api_url = api_url.clone();
        let miner_script = miner_script.clone();
        tokio::task::spawn_blocking(move || {
            let src = auditor::NodeSources::new(api_url, chain, Some(miner_script.clone()), 0);
            auditor::audit(
                &auditor::AuditConfig {
                    miner_npub: miner_id,
                    miner_key: Some(miner),
                    hub_npub,
                    expected_script: Some(miner_script),
                    donation_bps: Some(0),
                    accepted_mode: Default::default(),
                    accepted_shares: None,
                    grace_blocks: 0,
                    credit_tolerance_ppm: 0,
                    chain: "regtest".into(),
                    path: Path::Federation,
                    known_terms: vec![],
                    federation_id: None,
                    limits: None,
                    split: None,
                    account: None,
                    pool_days_file: None,
                    account_since_ms: None,
                    max_unpaid_sats: None,
                    max_interval_days: None,
                    max_settle_days: None,
                    max_outage_secs_per_day: None,
                    genesis_share_hash: None,
                    ehash_wallet_file: None,
                    max_ehash_hold_days: None,
                    clock: Default::default(),
                },
                &src,
            )
            .unwrap()
        })
        .await
        .unwrap()
    };
    assert_eq!(
        audit_before.rules[&5],
        auditor::Status::Fail,
        "Rule 5 must fail when replaced payment left miner unpaid: {:?}",
        audit_before.rules
    );

    // Allow broadcasts to confirm. First, with fewer than PAYMENT_FINALITY (6) confirmations
    // on the non-paying conflict, the hub MUST wait and NOT re-credit prematurely (Q2).
    chain.set_fee_rates(1.0, 0.0);
    let tip_early = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip_early);
    {
        let e = engine.lock().unwrap();
        assert_eq!(
            e.state.distributions.len(),
            1,
            "must not re-credit before PAYMENT_FINALITY (6) confirmations"
        );
        assert!(
            !e.alerts.iter().any(|a| a.contains("re-credited")),
            "premature re-credit before finality: {:?}",
            e.alerts
        );
    }

    // Advance to PAYMENT_FINALITY (6) confirmations on the non-paying conflict -> now
    // `core_wallet::step` detects `NotPaid`, re-credits miner 1, and signs + broadcasts
    // a fresh distribution that confirms!
    chain.advance(5);
    let tip = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip);
    chain.advance(1);
    let tip2 = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip2);

    {
        let e = engine.lock().unwrap();
        assert_eq!(
            e.state.distributions.len(),
            2,
            "repayment distribution signed"
        );
        assert_eq!(
            e.state.balance(&miner_id),
            0,
            "balance cleared by repayment"
        );
        assert!(
            e.alerts.iter().any(|a| a.contains("re-credited")),
            "expected re-credit alert: {:?}",
            e.alerts
        );
    }

    // After repayment confirms, Rule 5 MUST PASS!
    let audit_after = {
        let chain = chain.clone();
        let miner = hubledger::SigningKey::from_seed("b10-core-miner-1");
        tokio::task::spawn_blocking(move || {
            let src = auditor::NodeSources::new(api_url, chain, Some(miner_script.clone()), 0);
            auditor::audit(
                &auditor::AuditConfig {
                    miner_npub: miner_id,
                    miner_key: Some(miner),
                    hub_npub,
                    expected_script: Some(miner_script),
                    donation_bps: Some(0),
                    accepted_mode: Default::default(),
                    accepted_shares: None,
                    grace_blocks: 0,
                    credit_tolerance_ppm: 0,
                    chain: "regtest".into(),
                    path: Path::Federation,
                    known_terms: vec![],
                    federation_id: None,
                    limits: None,
                    split: None,
                    account: None,
                    pool_days_file: None,
                    account_since_ms: None,
                    max_unpaid_sats: None,
                    max_interval_days: None,
                    max_settle_days: None,
                    max_outage_secs_per_day: None,
                    genesis_share_hash: None,
                    ehash_wallet_file: None,
                    max_ehash_hold_days: None,
                    clock: Default::default(),
                },
                &src,
            )
            .unwrap()
        })
        .await
        .unwrap()
    };
    api_task.abort();
    assert!(
        audit_after.ok(),
        "Rule 5 must pass after Core wallet re-credits and repays: failures={:?} rules={:?} notes={:?}",
        audit_after.failures,
        audit_after.rules,
        audit_after.notes
    );
    assert_eq!(audit_after.rules[&5], auditor::Status::Pass);
    assert_eq!(audit_after.received_sats, audit_after.expected_sats);
}

/// A hub on the BDK wallet with its database in a file, 10,000,000 sats in two coins.
fn durable_hub(name: &str, tweak: impl FnOnce(&mut HubConfig, &std::path::Path)) -> Hub {
    let h = hub_with(name, 5_000_000, |cfg, dir| {
        cfg.storage.db_path = Some(dir.join("hub.sqlite").to_str().unwrap().into());
        cfg.wallet.distribution_min_sats = 100_000;
        cfg.wallet.rbf_after_blocks = 0;
        tweak(cfg, dir);
    });
    h.node.mine(&h.payout, 5_000_000, vec![]);
    h.node.mine_empty(100);
    h
}

impl Node {
    fn mine_empty(&self, n: u32) {
        for _ in 0..n {
            self.mine(&ScriptBuf::new(), 0, vec![]);
        }
    }
}

impl Hub {
    /// [`Self::credit`], in the database too.
    fn owe(&self, id: u8, sats: i64) -> Key32 {
        let npub = self.credit(id, sats);
        put_owed(&self.engine.lock().unwrap(), id, sats);
        npub
    }

    fn db(&self) -> String {
        self.cfg.storage.db_path.clone().unwrap()
    }

    /// The hub stops, and starts again on `db`, or on its own database as it is.
    fn restart(&self, db: Option<&std::path::Path>) {
        let mut e = self.engine.lock().unwrap();
        // The database is closed first, its log with it.
        let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
        let key = self.cfg.hub_key().unwrap();
        let mut idle = self.cfg.clone();
        idle.storage.db_path = None;
        *e = Engine::new(idle, key.clone(), chain.clone(), None, None).unwrap();
        if let Some(from) = db {
            for ext in ["-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{ext}", self.db()));
            }
            std::fs::copy(from, self.db()).unwrap();
        }
        *e = Engine::new(self.cfg.clone(), key, chain, None, None).unwrap();
    }

    /// A copy of the database as it is now.
    fn back_up(&self) -> std::path::PathBuf {
        let to = self.dir.join("backup.sqlite");
        let _ = std::fs::remove_file(&to);
        let e = self.engine.lock().unwrap();
        e.store()
            .conn()
            .execute("VACUUM INTO ?1", [to.to_str().unwrap()])
            .unwrap();
        to
    }

    /// `hb-hub reconcile`, the hub stopped, then the hub started again.
    /// A dry run is as `hb-hub` does it, and is held to leaving every file as it was.
    fn reconcile(&self, ask: &reconcile::Ask) -> reconcile::Report {
        if !ask.dry_run {
            let mut w = self.wallet();
            w.sync().unwrap();
            let key = self.cfg.hub_key().unwrap().pubkey();
            let rep = self.reconcile_on(
                Store::open(Some(&self.db()), "normal", key).unwrap(),
                &w,
                ask,
            );
            self.restart(None);
            return rep;
        }
        let files = || {
            let mut all: Vec<(std::path::PathBuf, Vec<u8>)> = std::fs::read_dir(&self.dir)
                .unwrap()
                .map(|f| f.unwrap().path())
                .filter(|p| p.is_file() && !p.to_string_lossy().ends_with("-shm"))
                .map(|p| (p.clone(), std::fs::read(&p).unwrap()))
                .collect();
            all.sort();
            all
        };
        let before = files();
        let rep = {
            let mut seen = HubWallet::open_inspect(
                &self.cfg.wallet,
                &self.cfg.network.chain,
                self.payout.as_bytes(),
                None,
                self.node.clone(),
            )
            .unwrap();
            seen.wallet.sync().unwrap();
            let key = self.cfg.hub_key().unwrap().pubkey();
            let store = Store::open_inspect(&self.db(), key).unwrap();
            self.reconcile_on(store, &seen.wallet, ask)
        };
        assert!(before == files(), "a dry run changed a file");
        rep
    }

    fn reconcile_on(
        &self,
        mut store: Store,
        w: &HubWallet,
        ask: &reconcile::Ask,
    ) -> reconcile::Report {
        let fresh = hubledger::scoring::ScoreLedger::new(hubledger::scoring::DEFAULT_ALPHA_FP, 32);
        let (mut state, meta) = store.load(fresh).unwrap();
        let own = reconcile::Own {
            payout_script: self.payout.as_bytes(),
            cold_script: None,
            witness_file: self
                .cfg
                .wallet
                .witness_file
                .as_deref()
                .map(std::path::Path::new),
            now_ms: hubledger::util::now_ms(),
        };
        reconcile::reconcile(&mut store, &mut state, meta, w, &own, ask).expect("reconciles")
    }

    /// Why payments are frozen, and whether the ledger is with them.
    fn frozen(&self) -> Option<(String, bool)> {
        let e = self.engine.lock().unwrap();
        e.payments_frozen()
            .map(|r| (r.to_string(), e.ledger_frozen().is_some()))
    }
}

/// B9 (BDK wallet): the hub's distribution is replaced on the chain by a transaction it has no
/// record of, spending the same anchor. Whom that paid, it cannot know: nothing is credited
/// again and nothing more is paid, however deep it gets, until an operator accounts for it.
/// Taken as the operator's own, the distribution is voided, and its miner is paid by the next.
#[test]
fn b9_bdk_a_distribution_replaced_by_an_unknown_transaction_freezes_until_reconciled() {
    let h = durable_hub("b9-unknown", |_, _| {});
    let npub1 = h.owe(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let first = h.node.sent()[0].clone();
    assert_eq!(h.balance(&npub1), 0);

    // Its coins, the anchor among them, go to a script of nobody's.
    let mut conflict = first.clone();
    conflict.output = vec![bdk_wallet::bitcoin::TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
    }];
    let by = Key32(conflict.compute_txid().to_byte_array());
    h.node.mine(&ScriptBuf::new(), 0, vec![conflict]);
    let npub2 = h.owe(2, 500_000);
    for _ in 0..10 {
        wallet::cycle(&h.engine, &mut w).unwrap();
        h.node.mine_empty(1);
    }
    let (why, ledger) = h.frozen().expect("frozen");
    assert!(ledger, "{why}");
    assert_eq!(h.node.sent().len(), 1, "nothing more was sent");
    assert_eq!(h.balance(&npub1), 0, "never credited again by itself");
    assert_eq!(h.balance(&npub2), 500_000);

    // The operator looks, then says it was theirs.
    drop(w);
    let looked = h.reconcile(&reconcile::Ask {
        dry_run: true,
        ..Default::default()
    });
    assert!(!looked.open.is_empty());
    assert!(h.frozen().is_some(), "a dry run lifts nothing");
    let done = h.reconcile(&reconcile::Ask {
        ignore_operator_spend: vec![by],
        void_conflicted: vec![Key32(first.compute_txid().to_byte_array())],
        snapshot_seq: Some(0),
        ..Default::default()
    });
    assert!(done.open.is_empty(), "{done:?}");
    assert_eq!(h.frozen(), None);
    assert_eq!(h.balance(&npub1), 1_000_000, "owed again");

    // The anchor went with it: another is made, and once it is final both are paid.
    let mut w = h.wallet();
    for _ in 0..20 {
        let before = h.node.sent().len();
        wallet::cycle(&h.engine, &mut w).unwrap();
        let sent = h.node.sent();
        h.node.mine(
            &ScriptBuf::new(),
            0,
            sent[before..].iter().take(1).cloned().collect(),
        );
    }
    assert_eq!((h.balance(&npub1), h.balance(&npub2)), (0, 0));
    assert_eq!(received(&h.node, &script_of(1)), 1_000_000);
    assert_eq!(received(&h.node, &script_of(2)), 500_000);
    assert_eq!(h.frozen(), None);
}

/// Q2 (Core wallet): An operator runs `bitcoin-cli bumpfee` outside the hub, replacing a
/// stalled distribution with a confirmed transaction that pays the exact same recipients.
/// The hub recognizes the paying replacement, records its txid, does NOT re-credit or
/// double-pay the miner, and passes Rule 5.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b10_core_wallet_recognizes_external_bumpfee_without_double_pay() {
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.coinbase_maturity = 2;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 64.0), 2));
    chain.pay_external(&cfg.payout_script().unwrap(), 5_500_000_000);
    chain.pay_external(&cfg.payout_script().unwrap(), 5_500_000_000);
    chain.advance(1);
    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
    let engine = Arc::new(std::sync::Mutex::new(
        Engine::new(cfg.clone(), key, chain.clone(), None, None).unwrap(),
    ));
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", al.local_addr().unwrap());
    let api_task = tokio::spawn(hub_api::api::serve(engine.clone(), al));

    let miner = hubledger::SigningKey::from_seed("q2-core-bumpfee-miner");
    let miner_id = miner.pubkey();
    let miner_script = harness::devnet::p2wpkh_for(b"q2-core-bumpfee-miner");
    {
        let mut e = engine.lock().unwrap();
        let ev = hb_miner::binding_event(
            &miner,
            &hb_miner::BindingSpec {
                hub: Some(hub_npub),
                payout_script: &miner_script,
                address: None,
                donation_bps: Some(0),
                alias: None,
                chain: "regtest",
                public: false,
            },
            e.now() / 1000,
        );
        e.apply_binding(&ev).unwrap();
        e.refresh().unwrap();
        let job1 = e.current_job().cloned().unwrap();
        let share_target =
            hubledger::target::normalize(hubledger::target::target_from_difficulty(1.0 / 16384.0));
        let p1 = harness::load::grind(&job1, [0, 0, 0, 1], 1, share_target);
        e.submit(miner_id, "w1", &p1).unwrap();

        e.refresh().unwrap();
        let job2 = e.current_job().cloned().unwrap();
        let block_target = hubledger::target::from_compact(job2.template.bits);
        let p2 = harness::load::grind(&job2, [0, 0, 0, 2], 2, block_target);
        assert!(e.submit(miner_id, "w1", &p2).unwrap().meets_bitcoin);
    }

    chain.set_fee_rates(1.0, 5.0);
    chain.advance(3);
    {
        let mut e = engine.lock().unwrap();
        e.tick();
        assert_eq!(e.state.distributions.len(), 1);
    }
    let orig_txid = engine.lock().unwrap().state.distributions[0].txid;

    // Operator runs `bitcoin-cli bumpfee`: replaces orig_txid with a confirmed tx paying
    // the exact same outputs.
    chain.advance(1);
    let rep_txid = chain.replace_stalled_with_paying_tx(&orig_txid);
    assert_ne!(rep_txid, orig_txid);

    chain.set_fee_rates(1.0, 0.0);
    // Advance past PAYMENT_FINALITY to prove it never re-credits even after 6+ blocks.
    chain.advance(6);
    let tip = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip);
    chain.advance(1);
    let tip2 = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip2);

    {
        let e = engine.lock().unwrap();
        assert_eq!(
            e.state.distributions.len(),
            1,
            "external bumpfee must NOT create a second distribution (no double-pay)"
        );
        assert_eq!(
            e.state.distributions[0].txid, rep_txid,
            "distribution txid updated to confirmed replacement"
        );
        assert_eq!(e.state.balance(&miner_id), 0);
        assert!(
            !e.alerts.iter().any(|a| a.contains("re-credited")),
            "must not re-credit on paying replacement: {:?}",
            e.alerts
        );
        assert_eq!(
            chain.payments_to(&miner_script).len(),
            1,
            "miner paid exactly once on-chain"
        );
    }

    let audit = {
        let chain = chain.clone();
        tokio::task::spawn_blocking(move || {
            let src = auditor::NodeSources::new(api_url, chain, Some(miner_script.clone()), 0);
            auditor::audit(
                &auditor::AuditConfig {
                    miner_npub: miner_id,
                    miner_key: Some(miner),
                    hub_npub,
                    expected_script: Some(miner_script),
                    donation_bps: Some(0),
                    accepted_mode: Default::default(),
                    accepted_shares: None,
                    grace_blocks: 0,
                    credit_tolerance_ppm: 0,
                    chain: "regtest".into(),
                    path: Path::Federation,
                    known_terms: vec![],
                    federation_id: None,
                    limits: None,
                    split: None,
                    account: None,
                    pool_days_file: None,
                    account_since_ms: None,
                    max_unpaid_sats: None,
                    max_interval_days: None,
                    max_settle_days: None,
                    max_outage_secs_per_day: None,
                    genesis_share_hash: None,
                    ehash_wallet_file: None,
                    max_ehash_hold_days: None,
                    clock: Default::default(),
                },
                &src,
            )
            .unwrap()
        })
        .await
        .unwrap()
    };
    api_task.abort();
    assert!(
        audit.ok(),
        "Rule 5 must pass after external bumpfee: failures={:?} rules={:?}",
        audit.failures,
        audit.rules
    );
    assert_eq!(audit.rules[&5], auditor::Status::Pass);
    assert_eq!(audit.received_sats, audit.expected_sats);
}

/// B9 (BDK wallet): a transaction the hub has no record of replaces its distribution and pays the
/// same miner the same: a fee bump by hand, or a payment of a later copy of the hub. Payments
/// freeze; `reconcile --adopt` debits what it paid, the distribution it replaced is credited
/// back once that is final, and the miner is paid once.
#[test]
fn b9_bdk_a_payment_unknown_to_the_database_is_adopted_and_not_paid_twice() {
    let h = durable_hub("b9-adopt", |_, _| {});
    let npub1 = h.owe(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let first = h.node.sent()[0].clone();
    let mut rep = first.clone();
    rep.output.last_mut().unwrap().value -= Amount::from_sat(500);
    assert_ne!(rep.compute_txid(), first.compute_txid());
    h.node.mine(&ScriptBuf::new(), 0, vec![rep.clone()]);
    h.node.mine_empty(6);
    wallet::cycle(&h.engine, &mut w).unwrap();
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert!(h.frozen().is_some());
    assert_eq!(h.node.sent().len(), 1);
    assert_eq!(h.balance(&npub1), 0);

    drop(w);
    let done = h.reconcile(&reconcile::Ask {
        adopt: true,
        snapshot_seq: Some(0),
        ..Default::default()
    });
    assert!(done.open.is_empty(), "{done:?}");
    // Debited for both, until the one it replaced is voided, as the hub does by itself now that
    // it knows what replaced it.
    assert_eq!(h.balance(&npub1), -1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    h.node.mine_empty(1);
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(h.balance(&npub1), 0);
    assert_eq!(h.frozen(), None);
    // And it goes on from the anchor that payment made.
    let npub2 = h.owe(2, 500_000);
    h.node.mine_empty(1);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let second = h.node.sent().last().unwrap().clone();
    assert_eq!(
        second.input[0].previous_output,
        OutPoint::new(rep.compute_txid(), 0)
    );
    h.node.mine(&ScriptBuf::new(), 0, vec![second]);
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(h.balance(&npub2), 0);
    assert_eq!(received(&h.node, &script_of(1)), 1_000_000, "paid once");
    assert_eq!(received(&h.node, &script_of(2)), 500_000);
    // Paid again for later work, the miner has two payments of two obligations: rule 5 would
    // read one id on two transactions as one obligation paid twice.
    h.owe(1, 300_000);
    h.node.mine_empty(1);
    wallet::cycle(&h.engine, &mut w).unwrap();
    let third = h.node.sent().last().unwrap().compute_txid();
    let e = h.engine.lock().unwrap();
    let ids = e.store().miner_obligations(&npub1).unwrap();
    let id_of = |t: bdk_wallet::bitcoin::Txid| {
        let of: Vec<_> = ids
            .iter()
            .filter(|(x, ..)| x.0 == t.to_byte_array())
            .map(|(_, _, id, _)| *id)
            .collect();
        assert_eq!(of.len(), 1, "{ids:?}");
        of[0]
    };
    assert_ne!(id_of(third), id_of(rep.compute_txid()));
    // The one it was adopted in place of had settled the same.
    assert_eq!(id_of(first.compute_txid()), id_of(rep.compute_txid()));
}

/// B9 (BDK wallet): the hub's database is restored from before a distribution, and still owes what
/// that paid. Before it was broadcast, in the mempool, and once a block has it: the hub never pays
/// it a second time.
#[test]
fn b9_bdk_a_restored_database_does_not_pay_again() {
    for (name, mined) in [("mempool", false), ("block", true)] {
        let h = durable_hub(&format!("b9-restore-{name}"), |_, _| {});
        let npub = h.owe(1, 4_950_000);
        let backup = h.back_up();
        let mut w = h.wallet();
        wallet::cycle(&h.engine, &mut w).unwrap();
        let paid = h.node.sent()[0].clone();
        if mined {
            h.node.mine(&ScriptBuf::new(), 0, vec![paid.clone()]);
        }
        drop(w);
        h.restart(Some(&backup));
        // The wallet's own state is as old as the database, or gone.
        std::fs::remove_file(h.cfg.wallet.state_file.as_deref().unwrap()).unwrap();
        assert_eq!(h.balance(&npub), 4_950_000, "owed again, it thinks");
        let mut w = h.wallet();
        for _ in 0..8 {
            wallet::cycle(&h.engine, &mut w).unwrap();
            h.node.mine_empty(1);
        }
        let (why, ledger) = h.frozen().expect("frozen");
        assert!(ledger, "{why}");
        assert_eq!(h.node.sent().len(), 1, "{name}: paid again");

        if !mined {
            h.node.mine(&ScriptBuf::new(), 0, vec![paid.clone()]);
            h.node.mine_empty(5);
        }
        drop(w);
        let done = h.reconcile(&reconcile::Ask {
            adopt: true,
            snapshot_seq: Some(0),
            ..Default::default()
        });
        assert!(done.open.is_empty(), "{done:?}");
        assert_eq!(h.balance(&npub), 0);
        let mut w = h.wallet();
        h.node.mine_empty(1);
        wallet::cycle(&h.engine, &mut w).unwrap();
        assert_eq!(h.frozen(), None);
        assert_eq!(h.node.sent().len(), 1);
        assert_eq!(received(&h.node, &script_of(1)), 4_950_000, "{name}");
    }
}

/// B9 (watch-only): the external signer holds a PSBT the restored database knows nothing of,
/// where no chain or mempool shows it. The hub writes a second, spending the same anchor: of the
/// two only one can confirm, and when the one it does not know does, payments freeze.
#[test]
fn b9_watch_only_a_restored_database_and_an_old_psbt_pay_once() {
    let mut private = String::new();
    let h = durable_hub("b9-psbt", |cfg, dir| watch_only(cfg, dir, &mut private));
    let dir = std::path::PathBuf::from(h.cfg.wallet.psbt_dir.as_deref().unwrap());
    let npub = h.owe(1, 4_950_000);
    let backup = h.back_up();
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let (_, id, path) = waiting_psbt(&h, &dir);
    let old = wallet::sign_psbt(&private, &std::fs::read(&path).unwrap()).unwrap();
    drop(w);
    h.restart(Some(&backup));
    std::fs::remove_file(h.cfg.wallet.state_file.as_deref().unwrap()).unwrap();
    std::fs::remove_file(&path).unwrap();
    // Another miner is owed by now, so the second is not the first over again.
    h.owe(2, 700_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let (_, second, path) = waiting_psbt(&h, &dir);
    assert_ne!(second, id);
    let (old, new) = (
        bdk_wallet::bitcoin::Psbt::deserialize(&old).unwrap(),
        bdk_wallet::bitcoin::Psbt::deserialize(&std::fs::read(&path).unwrap()).unwrap(),
    );
    assert_eq!(
        old.unsigned_tx.input[0].previous_output, new.unsigned_tx.input[0].previous_output,
        "both spend the anchor"
    );
    // The signer sends the old one itself.
    h.node
        .mine(&ScriptBuf::new(), 0, vec![old.unsigned_tx.clone()]);
    for _ in 0..8 {
        wallet::cycle(&h.engine, &mut w).unwrap();
        h.node.mine_empty(1);
    }
    assert!(h.frozen().is_some());
    assert_eq!(h.balance(&npub), 0, "not credited again");
    assert!(h.node.sent().is_empty());
    assert_eq!(received(&h.node, &script_of(1)), 4_950_000);
}

/// The external signer signed a fee bump and sent it itself, and never answered the hub. The
/// block that has it settles the payment, however late the hub sees it: nobody is credited
/// again, then or once it is final, and the next payment goes on from its anchor.
#[test]
fn b9_watch_only_a_bump_the_signer_sent_itself_is_the_payment() {
    for late in [0, 9] {
        let (h, private, dir) = watch_only_hub(&format!("b9-own-bump-{late}"), 2);
        let npub = h.credit(1, 1_000_000);
        let mut w = h.wallet();
        wallet::cycle(&h.engine, &mut w).unwrap();
        let (_, id, path) = waiting_psbt(&h, &dir);
        let signed = wallet::sign_psbt(&private, &std::fs::read(&path).unwrap()).unwrap();
        std::fs::write(dir.join(format!("distribution-{id}.signed.psbt")), signed).unwrap();
        wallet::cycle(&h.engine, &mut w).unwrap();
        for _ in 0..2 {
            h.node.mine_empty(1);
            wallet::cycle(&h.engine, &mut w).unwrap();
        }
        let (kind, bump_id, bump_path) = waiting_psbt(&h, &dir);
        assert_eq!(kind, "bump");
        let bump = bdk_wallet::bitcoin::Psbt::deserialize(&std::fs::read(&bump_path).unwrap())
            .unwrap()
            .unsigned_tx;
        h.node.mine(&ScriptBuf::new(), 0, vec![bump.clone()]);
        h.node.mine_empty(late);
        for _ in 0..10 {
            wallet::cycle(&h.engine, &mut w).unwrap();
            assert_eq!(h.balance(&npub), 0, "credited again");
            h.node.mine_empty(1);
        }
        assert_eq!(h.frozen(), None);
        assert!(h.engine.lock().unwrap().pending_psbts().is_empty());
        assert!(!bump_path.exists());
        let e = h.engine.lock().unwrap();
        assert_eq!(e.state.distributions.len(), 1);
        assert_eq!(
            e.state.distributions[0].txid.0,
            bump.compute_txid().to_byte_array()
        );
        assert_eq!(bump.compute_txid().to_string(), bump_id);
        assert!(e.unconfirmed_wallet_txs().is_empty());
        drop(e);
        assert_eq!(received(&h.node, &script_of(1)), 1_000_000, "paid once");
        h.credit(2, 700_000);
        wallet::cycle(&h.engine, &mut w).unwrap();
        let (_, _, path) = waiting_psbt(&h, &dir);
        let next = bdk_wallet::bitcoin::Psbt::deserialize(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            next.unsigned_tx.input[0].previous_output,
            OutPoint::new(bump.compute_txid(), 0)
        );
    }
}

/// A restored database's payment is on the chain one block deep. It is not adopted there: the
/// block goes, and nothing of it is left to undo. Final, in another block, it is; and a later
/// deposit of an anchor's size to the anchor's address is not taken for the anchor.
#[test]
fn b9_bdk_adoption_waits_for_finality_and_follows_the_anchors() {
    let h = durable_hub("b9-finality", |_, _| {});
    let npub = h.owe(1, 1_000_000);
    let backup = h.back_up();
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let paid = h.node.sent()[0].clone();
    drop(w);
    h.restart(Some(&backup));
    std::fs::remove_file(h.cfg.wallet.state_file.as_deref().unwrap()).unwrap();
    h.node.mine(&ScriptBuf::new(), 0, vec![paid.clone()]);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    drop(w);
    assert!(h.frozen().is_some());
    let adopt = reconcile::Ask {
        adopt: true,
        snapshot_seq: Some(0),
        ..Default::default()
    };
    let early = h.reconcile(&adopt);
    assert!(
        early.open.iter().any(|o| o.contains("6 blocks deep")),
        "{early:?}"
    );
    assert_eq!(h.balance(&npub), 1_000_000);
    assert!(h.frozen().is_some());

    h.node.blocks.lock().unwrap().pop();
    h.node.mine_empty(1);
    h.node.mine(&ScriptBuf::new(), 0, vec![paid.clone()]);
    let mut deposit = paid.clone();
    deposit.input = vec![TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), 0),
        ..Default::default()
    }];
    deposit.output.truncate(1);
    assert_eq!(deposit.output[0].value.to_sat(), 1_000);
    h.node.mine(&ScriptBuf::new(), 0, vec![deposit]);
    h.node.mine_empty(6);
    let looked = h.reconcile(&reconcile::Ask {
        dry_run: true,
        ..adopt.clone()
    });
    assert!(looked.open.is_empty(), "{looked:?}");
    assert_eq!(h.balance(&npub), 1_000_000, "a dry run adopts nothing");
    let done = h.reconcile(&adopt);
    assert!(done.open.is_empty(), "{done:?}");
    assert_eq!(h.balance(&npub), 0);
    h.owe(2, 500_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let next = h.node.sent().last().unwrap().clone();
    assert_eq!(
        next.input[0].previous_output,
        OutPoint::new(paid.compute_txid(), 0)
    );
    assert_eq!(h.frozen(), None);
}

/// Once payments are frozen the wallet sends nothing, writes no PSBT out and takes no signature:
/// not a payment stuck in the mempool, its fee bump, a signed answer or a sweep, though each is
/// due, and not what was already recorded when the freeze came between two sends.
#[test]
fn b9_bdk_nothing_leaves_after_a_freeze() {
    // The signer's answer waits, and then a fee bump is due.
    let (h, private, dir) = watch_only_hub("b9-frozen-psbt", 2);
    h.credit(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let (_, id, path) = waiting_psbt(&h, &dir);
    let signed = wallet::sign_psbt(&private, &std::fs::read(&path).unwrap()).unwrap();
    std::fs::write(dir.join(format!("distribution-{id}.signed.psbt")), signed).unwrap();
    std::fs::remove_file(&path).unwrap();
    h.engine
        .lock()
        .unwrap()
        .freeze_payments("a test".into(), true);
    for _ in 0..4 {
        wallet::cycle(&h.engine, &mut w).unwrap();
        h.node.mine_empty(1);
    }
    assert!(h.node.sent().is_empty(), "a signed payment was sent");
    assert!(!path.exists(), "a PSBT was written out");
    assert_eq!(h.engine.lock().unwrap().pending_psbts().len(), 1);

    let h = hub_with("b9-frozen-bump", 5_000_000, |cfg, _| {
        cfg.wallet.rbf_after_blocks = 2;
    });
    let npub = h.credit(1, 1_000_000);
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    assert_eq!(h.node.sent().len(), 1);
    h.engine
        .lock()
        .unwrap()
        .freeze_payments("a test".into(), false);
    for _ in 0..5 {
        h.node.mine_empty(1);
        wallet::cycle(&h.engine, &mut w).unwrap();
    }
    assert_eq!(h.node.sent().len(), 1, "sent again, or bumped");
    let origin = h.engine.lock().unwrap().state.distributions[0].txid;
    let candidates = h.engine.lock().unwrap().payment_candidates(&origin);
    assert_eq!(candidates.len(), 1, "a bump was signed");
    assert_eq!(h.balance(&npub), 0);

    // The freeze comes as the distribution goes out: the sweep that follows it, once a block has
    // it, does not.
    for freezes in [false, true] {
        let cold = hubledger::btc::script_to_address(&script_of(9), "regtest").unwrap();
        let h: &'static Hub = Box::leak(Box::new(hub(
            &format!("b9-frozen-sweep-{freezes}"),
            5_000_000,
            Some(&cold),
        )));
        if freezes {
            *h.node.on_broadcast.lock().unwrap() = Some(Box::new(|| {
                let mut e = h.engine.lock().unwrap();
                e.freeze_payments("a relay".into(), true);
            }));
        }
        h.credit(1, 1_000_000);
        let mut w = h.wallet();
        let mut mined = 0;
        for _ in 0..3 {
            wallet::cycle(&h.engine, &mut w).unwrap();
            let sent = h.node.sent();
            h.node.mine(&ScriptBuf::new(), 0, sent[mined..].to_vec());
            mined = sent.len();
        }
        let swept = received_in(&h.node.sent(), &script_of(9));
        assert_eq!(swept > 0, !freezes, "{swept} swept");
        // What was swept backs no debt any longer.
        let spendable = h.engine.lock().unwrap().wallet_spendable();
        assert_eq!(spendable, Some(w.spendable()));
        std::fs::remove_dir_all(&h.dir).unwrap();
    }
}

/// B9: a hub from before there were anchors has paid already, and freezes its payments, not its
/// ledger, until its operator adopts what it paid. Then it makes its first anchor and pays on.
#[test]
fn b9_a_database_that_paid_before_anchors_is_adopted_once() {
    let mut h = hub_without_anchor("b9-old", 5_000_000, None);
    let mut cfg = h.cfg.clone();
    cfg.storage.db_path = Some(h.dir.join("hub.sqlite").to_str().unwrap().into());
    h.cfg = cfg;
    h.restart(None);
    h.owe(1, 1_000_000);
    {
        let e = h.engine.lock().unwrap();
        e.store()
            .conn()
            .execute(
                "INSERT INTO distributions (txid, created_ms, fee_sats, status, confirmed_height)
                 VALUES (x'0707070707070707070707070707070707070707070707070707070707070707',
                   0, 0, 'confirmed', 3)",
                [],
            )
            .unwrap();
    }
    let mut w = h.wallet();
    wallet::cycle(&h.engine, &mut w).unwrap();
    let (why, ledger) = h.frozen().expect("frozen");
    assert!(
        why.contains("before the hub kept a payment anchor") && !ledger,
        "{why}"
    );
    assert!(h.node.sent().is_empty());
    drop(w);
    let looked = h.reconcile(&reconcile::Ask::default());
    assert_eq!(looked.open.len(), 1, "{looked:?}");
    let done = h.reconcile(&reconcile::Ask {
        adopt: true,
        ..Default::default()
    });
    assert!(done.open.is_empty(), "{done:?}");
    let mut w = h.wallet();
    for _ in 0..10 {
        let before = h.node.sent().len();
        wallet::cycle(&h.engine, &mut w).unwrap();
        let sent = h.node.sent();
        h.node.mine(
            &ScriptBuf::new(),
            0,
            sent[before..].iter().take(1).cloned().collect(),
        );
    }
    assert_eq!(h.frozen(), None);
    assert_eq!(received(&h.node, &script_of(1)), 1_000_000);
}

/// Q6: `core_wallet::step` must drive `watch_payments_off_lock`: a confirmed distribution
/// orphaned by a reorg within `PAYMENT_FINALITY` (6) blocks is detected, alerted, re-sent,
/// and re-confirmed via `core_wallet::step` (not `Engine::tick`).
#[test]
fn q6_core_wallet_step_watches_reorged_payment_and_resends() {
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.pay_external(&cfg.payout_script().unwrap(), 50_000_000);
    chain.advance(1);
    let key = cfg.hub_key().unwrap();
    let engine = Arc::new(std::sync::Mutex::new(
        Engine::new(cfg, key, chain.clone(), None, None).unwrap(),
    ));
    let _npub = credit(&mut engine.lock().unwrap(), 1, 100_000);

    // Step 1: sign, broadcast, and confirm distribution at tip.
    let tip1 = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip1);
    chain.advance(1);
    let tip2 = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip2);
    assert_eq!(engine.lock().unwrap().state.distributions.len(), 1);
    assert!(
        engine
            .lock()
            .unwrap()
            .unconfirmed_distributions()
            .is_empty(),
        "confirmed before reorg"
    );
    assert_eq!(
        engine.lock().unwrap().watched_payments().len(),
        1,
        "watched until final"
    );

    // Reorg out the confirming block (leaving payment back in stalled mempool) and advance 2
    // blocks on the new branch so `watch_payments_off_lock` must detect the orphan!
    chain.set_fee_rates(1.0, 5.0);
    chain.reorg_payments(2);
    chain.advance(2);
    let tip3 = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip3);
    {
        let e = engine.lock().unwrap();
        assert_eq!(
            e.unconfirmed_distributions().len(),
            1,
            "watch_payments_off_lock must mark distribution unconfirmed again after reorg"
        );
        assert!(
            e.alerts
                .iter()
                .any(|a| a.contains("reorg") || a.contains("left the chain")),
            "watch_payments_off_lock must raise reorg alert: {:?}",
            e.alerts
        );
    }

    // Allow mining again and confirm via `core_wallet::step`.
    chain.set_fee_rates(1.0, 0.0);
    chain.advance(1);
    let tip4 = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip4);
    assert!(
        engine
            .lock()
            .unwrap()
            .unconfirmed_distributions()
            .is_empty(),
        "reorged distribution re-confirmed via core_wallet::step"
    );
}

/// Q6: `core_wallet::step` must drive `follow_consolidations_off_lock`: a stalled coin
/// consolidation signed when inputs exceed `max_inputs` is followed, RBF-bumped after
/// `rbf_after_blocks`, confirmed, and then unblocks the pending miner payout.
#[test]
fn q6_core_wallet_step_follows_and_bumps_stalled_consolidation() {
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.rbf_after_blocks = 2;
    cfg.wallet.rbf_step_bps = 10_000;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.limit_inputs(2);
    for _ in 0..4 {
        chain.pay_external(&cfg.payout_script().unwrap(), 100_000);
    }
    chain.advance(1);
    let key = cfg.hub_key().unwrap();
    let engine = Arc::new(std::sync::Mutex::new(
        Engine::new(cfg, key, chain.clone(), None, None).unwrap(),
    ));
    let npub = credit(&mut engine.lock().unwrap(), 1, 350_000);
    // The simulated wallet reports no balance, and nothing is merged before one is read.
    let holds = hub_api::chain::WalletBalances {
        total: 400_000,
        spendable: 400_000,
        coinbases_to: None,
    };
    engine.lock().unwrap().note_wallet(holds);

    // Stall consolidation at 1 sat/vB (min 2 sat/vB) so it needs an RBF bump.
    chain.set_fee_rates(1.0, 2.0);
    let tip1 = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip1);
    let merge_count = engine.lock().unwrap().unconfirmed_consolidations().len();
    assert!(
        merge_count >= 1,
        "expected consolidation tx signed when 4 inputs exceed limit 2"
    );
    assert!(
        engine.lock().unwrap().state.distributions.is_empty(),
        "payout waits while consolidation is unconfirmed"
    );

    // Advance past `rbf_after_blocks` (2) and run `core_wallet::step`:
    // `follow_consolidations_off_lock` must RBF-bump the consolidation so it confirms!
    for _ in 0..4 {
        chain.advance(1);
        let tip = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
        hub_api::core_wallet::step(&engine, chain.as_ref(), tip);
    }
    // Now allow the resulting distribution to confirm too.
    chain.set_fee_rates(5.0, 0.0);
    chain.advance(1);
    let tip_final = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip_final);

    let e = engine.lock().unwrap();
    assert_eq!(
        e.metrics.rbf_bumps, merge_count as u64,
        "R5: each stalled consolidation bumped once through core_wallet::step must count once"
    );
    assert_eq!(
        e.state.distributions.len(),
        1,
        "miner paid after consolidation"
    );
    assert_eq!(e.state.balance(&npub), 0);
}

/// R5: One RBF fee bump on a single stalled distribution driven through `core_wallet::step`
/// must increment `metrics.rbf_bumps` (`hb_rbf_bumps_total`) by exactly 1 (never 2).
#[test]
fn r5_one_fee_bump_through_core_wallet_step_counts_once() {
    let mut cfg = hub_config(None, "normal", 1);
    cfg.wallet.distribution_min_sats = 1_000;
    cfg.wallet.rbf_after_blocks = 2;
    cfg.wallet.rbf_step_bps = 10_000;
    cfg.validate().unwrap();
    let chain = Arc::new(SimChain::new(bits_for(1.0), 2));
    chain.pay_external(&cfg.payout_script().unwrap(), 50_000_000);
    chain.advance(1);
    let key = cfg.hub_key().unwrap();
    let engine = Arc::new(std::sync::Mutex::new(
        Engine::new(cfg, key, chain.clone(), None, None).unwrap(),
    ));
    let _npub = credit(&mut engine.lock().unwrap(), 1, 100_000);

    // Stall initial distribution at 1 sat/vB (min 2 sat/vB) so 1 bump to 2 sat/vB confirms it.
    chain.set_fee_rates(1.0, 2.0);
    let tip1 = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip1);
    assert_eq!(engine.lock().unwrap().unconfirmed_distributions().len(), 1);
    assert_eq!(engine.lock().unwrap().metrics.rbf_bumps, 0);

    // Advance 2 blocks -> triggers 1 RBF bump through `core_wallet::step`.
    chain.advance(2);
    let tip2 = hub_api::chain::ChainBackend::tip(chain.as_ref()).ok();
    hub_api::core_wallet::step(&engine, chain.as_ref(), tip2);

    let e = engine.lock().unwrap();
    assert_eq!(
        e.metrics.rbf_bumps, 1,
        "R5: single RBF bump through core_wallet::step must increment rbf_bumps by 1"
    );
}
