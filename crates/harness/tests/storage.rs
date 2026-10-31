//! SQLite persistence (Phase plan 1.10): a hub killed without a clean shutdown
//! reloads exactly the ledger, receipts, snapshots, bindings and payouts it had
//! committed, and keeps issuing from where it stopped; the retention jobs delete
//! only what the Reference schemas allow. One miner mines as its address
//! (ADR-006 §6), so its implicit binding is among what must survive.

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, grind, hub_config, hub_key, MIN_DIFFICULTY};
use hb_miner::{binding_event, BindingSpec};
use hub_api::api::ApiError;
use hub_api::{Engine, HubConfig};
use hubledger::btc::script_to_address;
use hubledger::keys::address_miner_id;
use hubledger::target::{normalize, target_from_difficulty};
use hubledger::util::now_ms;
use hubledger::{Key32, SigningKey};
use serde_json::{json, Value};
use std::sync::Arc;

const MATURITY: u32 = 10;

fn temp_db(name: &str) -> String {
    let p = std::env::temp_dir().join(format!(
        "hb-{name}-{}-{}.sqlite",
        std::process::id(),
        now_ms()
    ));
    p.to_string_lossy().into_owned()
}

fn cleanup(db: &str) {
    for s in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{db}{s}"));
    }
}

struct Miners {
    keys: Vec<SigningKey>,
    /// A miner that mines as its payout address, with no binding event.
    address: Vec<u8>,
    en2: u32,
}

impl Miners {
    fn new(n: usize) -> Self {
        Self {
            keys: (0..n)
                .map(|i| SigningKey::from_seed(&format!("storage-miner-{i}")))
                .collect(),
            address: [&[0x51, 0x20][..], &hubledger::sha256(b"storage-address")].concat(),
            en2: 0,
        }
    }

    fn address_id(&self) -> Key32 {
        address_miner_id(&self.address)
    }

    /// Every miner's ledger id: the npubs, then the address miner's.
    fn ids(&self) -> Vec<Key32> {
        let mut ids: Vec<Key32> = self.keys.iter().map(|k| k.pubkey()).collect();
        ids.push(self.address_id());
        ids
    }

    fn bind(&self, e: &mut Engine) {
        let now = now_ms() / 1000;
        for (i, k) in self.keys.iter().enumerate() {
            let script = p2wpkh_for(format!("storage-miner-{i}").as_bytes());
            let alias = format!("rig-{i}");
            let ev = binding_event(
                k,
                &BindingSpec {
                    hub: Some(e.hub_npub()),
                    payout_script: &script,
                    address: None,
                    donation_bps: if i == 0 { Some(0) } else { None },
                    alias: Some(&alias),
                    chain: "regtest",
                    public: i == 1,
                },
                now,
            );
            e.apply_binding(&ev).unwrap();
        }
        let addr = script_to_address(&self.address, "regtest").unwrap();
        let (id, _) = e.authorize(&format!("{addr}.rig")).unwrap();
        assert_eq!(id, self.address_id());
    }

    /// Submit `n` shares round-robin, refreshing every `refresh_every` shares and
    /// after each block. Returns how many were blocks.
    fn mine(&mut self, e: &mut Engine, n: usize, refresh_every: usize) -> usize {
        let target = normalize(target_from_difficulty(MIN_DIFFICULTY));
        let ids = self.ids();
        let mut blocks = 0;
        for i in 0..n {
            if i % refresh_every == 0 {
                e.refresh().unwrap();
            }
            let job = e.current_job().cloned().unwrap();
            self.en2 += 1;
            let p = grind(&job, [0, 0, 0, (i % 4) as u8], self.en2, target);
            let a = e.submit(ids[i % ids.len()], "rig", &p).unwrap();
            if a.meets_bitcoin {
                blocks += 1;
                e.maybe_refresh().unwrap();
            }
        }
        blocks
    }
}

fn cfg(db: &str) -> HubConfig {
    let mut c = hub_config(Some(db.to_string()), "full", 30);
    c.wallet.coinbase_maturity = MATURITY;
    c
}

fn engine(db: &str, chain: &Arc<SimChain>) -> Engine {
    Engine::new(cfg(db), hub_key(), chain.clone(), None, None).unwrap()
}

/// Everything a restart must preserve, as JSON so a mismatch prints a diff.
fn durable_view(e: &mut Engine, miners: &Miners) -> Value {
    let st = &e.state;
    let mut v = json!({
        "ledger": st.ledger,
        "next_snapshot_seq": st.next_snapshot_seq,
        "next_receipt_seq": st.next_receipt_seq,
        "next_template_id": st.next_template_id,
        "bindings": st.bindings,
        "aliases": st.aliases,
        "rescales": st.rescales.iter().map(|r| hex::encode(r.to_bytes())).collect::<Vec<_>>(),
        "hub_shares": st.hub_shares,
        "window_payouts": st.window_payouts,
        "ledger_entries": st.ledger_entries,
        "distributions": st.distributions,
        "standalone_blocks": st.standalone_blocks,
        "pay_scripts": st.pay_scripts,
        "last_distribution_ms": st.last_distribution_ms,
        "miners": st.miners.iter().map(|(k, m)| (k.hex(), json!({"alias": m.alias, "first_seen_ms": m.first_seen_ms}))).collect::<serde_json::Map<_, _>>(),
    });
    let newest = st.next_snapshot_seq - 1;
    v["ledger_newest"] = e.ledger_body(newest).unwrap();
    for pk in miners.ids() {
        v[format!("receipts_{}", pk.short())] = e.receipts_body(&pk, 0, 1000);
        v[format!("proof_{}", pk.short())] = e.proof_body(newest, &pk).unwrap();
        let mut m = e.miner_body(&pk);
        // Hashrate windows and worker counters are not durable (flushed per refresh).
        m["workers"] = Value::Null;
        v[format!("miner_{}", pk.short())] = m;
    }
    v
}

#[test]
fn restart_reloads_committed_state_and_continues() {
    let db = temp_db("restart");
    // One share in eight is a block, so standalone blocks, payouts and a
    // distribution all happen and must survive the restart.
    let chain = Arc::new(SimChain::new(bits_for(MIN_DIFFICULTY * 8.0), MATURITY));
    let mut miners = Miners::new(4);
    let mut e = engine(&db, &chain);
    miners.bind(&mut e);
    let blocks = miners.mine(&mut e, 120, 10);
    assert!(blocks > 0, "no blocks in 120 shares at 1/8 odds");
    chain.advance(MATURITY + 1);
    e.tick();
    assert!(
        !e.state.window_payouts.is_empty(),
        "matured blocks were not paid"
    );
    assert!(!e.state.distributions.is_empty(), "nothing was distributed");
    // Shares after the last refresh: only the per-share transaction covers them.
    miners.mine(&mut e, 7, 1000);
    let accepted = e.metrics.shares_accepted;
    let before = durable_view(&mut e, &miners);
    let last_job = e.current_job().unwrap().job_id;
    let workers_before = e.state.workers.clone();
    assert_eq!(e.store().count("receipts").unwrap(), accepted);
    assert_eq!(e.store().count("shares").unwrap(), accepted);
    drop(e); // no persist(): a crash, not a clean shutdown

    let mut e = engine(&db, &chain);
    let after = durable_view(&mut e, &miners);
    assert_eq!(before, after, "state after restart differs");
    // The address miner's binding came back without an event, its leaf pays
    // its address, and the hub paid it there.
    let id = miners.address_id();
    let b = e.state.bindings[&id].active.clone().unwrap();
    assert!(b.raw_event.is_none() && b.payout_script == miners.address);
    let newest = e.state.next_snapshot_seq - 1;
    let leaf = e.proof_body(newest, &id).unwrap()["leaf"].clone();
    assert_eq!(leaf["payout_script"], hex::encode(&miners.address));
    assert!(e
        .state
        .distributions
        .iter()
        .flat_map(|d| &d.outputs)
        .any(|o| o.npub == id && o.script == miners.address));
    for (k, w) in &e.state.workers {
        let b = &workers_before[k];
        assert!(w.accepted <= b.accepted && w.accepted > 0, "worker {k}");
    }

    // It continues: new jobs, snapshots and receipts never reuse an id.
    let next_receipt = e.state.next_receipt_seq;
    let next_snapshot = e.state.next_snapshot_seq;
    miners.mine(&mut e, 8, 4);
    assert!(e.current_job().unwrap().job_id > last_job);
    // Two scheduled refreshes, plus one per block found.
    assert!(e.state.next_snapshot_seq >= next_snapshot + 2);
    assert_eq!(e.state.next_receipt_seq, next_receipt + 8);
    let pk = miners.keys[0].pubkey();
    let r = e.receipts_body(&pk, 0, 1000);
    let seqs: Vec<u64> = r["receipts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["seq"].as_u64().unwrap())
        .collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]));
    assert!(*seqs.last().unwrap() >= next_receipt);
    assert_eq!(e.store().count("receipts").unwrap(), accepted + 8);
    assert!(e.storage_error.is_none());
    drop(e);

    // The database is bound to its hub key.
    let mut other = cfg(&db);
    other.identity.hub_nsec = Some(hex::encode(SigningKey::from_seed("other").secret_bytes()));
    let err = Engine::new(
        other,
        SigningKey::from_seed("other"),
        chain.clone(),
        None,
        None,
    )
    .err()
    .expect("opened another hub's database");
    assert!(err.to_string().contains("belongs to hub"), "{err}");
    cleanup(&db);
}

#[test]
fn retention_prunes_only_what_the_schema_allows() {
    let db = temp_db("retention");
    let chain = Arc::new(SimChain::new(bits_for(MIN_DIFFICULTY * 8.0), MATURITY));
    let mut miners = Miners::new(3);
    let mut c = cfg(&db);
    c.storage.retention_shares = "1h".into();
    c.storage.receipts_days_after_maturity = 30;
    let mut e = Engine::new(c, hub_key(), chain.clone(), None, None).unwrap();
    miners.bind(&mut e);
    let blocks = miners.mine(&mut e, 160, 10);
    assert!(blocks > 0);
    chain.advance(MATURITY + 1);
    e.tick();
    let paid_seqs: Vec<u32> = e
        .state
        .window_payouts
        .iter()
        .flat_map(|w| w.shares.iter().map(|s| s.snapshot_seq))
        .collect();
    assert!(!paid_seqs.is_empty());
    let count = |e: &Engine, t: &str| e.store().count(t).unwrap();
    let keep = [
        "ledger_entries",
        "distributions",
        "distribution_outputs",
        "window_payouts",
        "payout_shares",
        "rescales",
        "hub_shares",
        "bindings",
    ];
    let kept_before: Vec<u64> = keep.iter().map(|t| count(&e, t)).collect();
    let shares = count(&e, "shares");
    let receipts = count(&e, "receipts");
    let hub_shares = count(&e, "hub_shares");
    let snapshots = count(&e, "snapshots");
    let newest = e.state.next_snapshot_seq - 1;
    // tick() already ran the first hourly pass: stale unreferenced snapshots are gone.
    assert!(snapshots < newest as u64, "no snapshot was pruned");

    // Not yet expired: nothing goes.
    e.run_retention(now_ms());
    assert_eq!(count(&e, "shares"), shares);
    assert_eq!(count(&e, "receipts"), receipts);

    // Two hours on: every share past 1 h goes except the hub-shares (blocks);
    // unreferenced snapshots of stale job sets go; receipts stay (block not
    // 30 days past maturity).
    let t1 = now_ms() + 2 * 3_600_000;
    for _ in 0..5 {
        e.run_retention(t1);
    }
    assert_eq!(count(&e, "shares"), hub_shares);
    assert_eq!(count(&e, "receipts"), receipts);
    assert!(count(&e, "snapshots") <= snapshots);
    for s in &paid_seqs {
        assert!(
            e.ledger_body(*s).is_ok(),
            "referenced snapshot {s} was pruned"
        );
    }
    assert!(e.ledger_body(newest).is_ok(), "newest snapshot was pruned");
    let pruned = (1..newest)
        .find(|s| !paid_seqs.contains(s) && e.ledger_body(*s).is_err())
        .expect("no unreferenced snapshot was pruned");
    assert!(matches!(e.ledger_body(pruned), Err(ApiError::Gone(_))));

    // 31 days on: receipts committed in a paid snapshot go, the rest stay.
    let t2 = now_ms() + 31 * 86_400_000;
    for _ in 0..5 {
        e.run_retention(t2);
    }
    let left = count(&e, "receipts");
    assert!(left < receipts, "no receipt was pruned");
    let max_paid = *paid_seqs.iter().max().unwrap();
    let oldest_left: Option<u32> = e
        .store()
        .conn()
        .query_row("SELECT MIN(snapshot_seq) FROM receipts", [], |r| r.get(0))
        .unwrap();
    if let Some(s) = oldest_left {
        assert!(s >= max_paid, "receipt in snapshot {s} < {max_paid} kept");
    }
    let kept_after: Vec<u64> = keep.iter().map(|t| count(&e, t)).collect();
    assert_eq!(
        kept_before, kept_after,
        "retention deleted a never-delete table"
    );
    assert_eq!(e.metrics.receipts_pruned, receipts - left);
    let _: Key32 = e.hub_npub();
    drop(e);
    cleanup(&db);
}
