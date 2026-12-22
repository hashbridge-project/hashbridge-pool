//! SQLite persistence (Phase plan 1.10): a hub killed without a clean shutdown
//! reloads exactly the ledger, receipts, snapshots, bindings and payouts it had
//! committed, and keeps issuing from where it stopped; the retention jobs delete
//! only what the Reference schemas allow. One miner mines as its address
//! (ADR-006 §6), so its implicit binding is among what must survive. Each
//! snapshot commits its miners' donation rates (amendment 15), so a rate
//! change after it moves neither its payee list nor its split of a block.

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, grind, hub_config, hub_key, MIN_DIFFICULTY};
use hb_miner::{binding_event, BindingSpec};
use hub_api::api::ApiError;
use hub_api::state::EntryKind;
use hub_api::{Engine, HubConfig};
use hubledger::btc::script_to_address;
use hubledger::due::{miner_due, weighted_donation_bps};
use hubledger::keys::address_miner_id;
use hubledger::target::{normalize, target_from_difficulty};
use hubledger::types::Path;
use hubledger::util::now_ms;
use hubledger::{Key32, SigningKey};
use serde_json::{json, Value};
use std::collections::BTreeMap;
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
        let now = e.now() / 1000;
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
    let ledger = |p: Path| {
        let pl = st.path(p);
        json!({
            "ledger": pl.ledger,
            "next_snapshot_seq": pl.next_snapshot_seq,
            "rescales": pl.rescales.iter().map(|r| hex::encode(r.to_bytes())).collect::<Vec<_>>(),
        })
    };
    let mut v = json!({
        "federation": ledger(Path::Federation),
        "upstream": ledger(Path::Upstream),
        "next_receipt_seq": st.next_receipt_seq,
        "next_template_id": st.next_template_id,
        "bindings": st.bindings,
        "aliases": st.aliases,
        "window_payouts": st.window_payouts,
        "ledger_entries": st.ledger_entries,
        "distributions": st.distributions,
        "standalone_blocks": st.standalone_blocks,
        "pay_scripts": st.pay_scripts,
        "last_distribution_ms": st.last_distribution_ms,
        "miners": st.miners.iter().map(|(k, m)| (k.hex(), json!({"alias": m.alias, "first_seen_ms": m.first_seen_ms}))).collect::<serde_json::Map<_, _>>(),
    });
    let newest = st.federation.next_snapshot_seq - 1;
    v["ledger_newest"] = e.ledger_body(Path::Federation, newest).unwrap();
    for pk in miners.ids() {
        v[format!("receipts_{}", pk.short())] = e.receipts_body(Path::Federation, &pk, 0, 1000);
        v[format!("proof_{}", pk.short())] = e.proof_body(Path::Federation, newest, &pk).unwrap();
        let mut m = e.miner_body(Path::Federation, &pk);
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
    let newest = e.state.federation.next_snapshot_seq - 1;
    let leaf = e.proof_body(Path::Federation, newest, &id).unwrap()["leaf"].clone();
    assert_eq!(leaf["payout_script"], hex::encode(&miners.address));
    assert!(e
        .state
        .distributions
        .iter()
        .flat_map(|d| &d.outputs)
        .any(|o| o.npub == id && o.script == miners.address));
    for (k, w) in &e.state.workers {
        let b = &workers_before[k];
        assert!(w.accepted <= b.accepted && w.accepted > 0, "worker {k:?}");
    }

    // It continues: new jobs, snapshots and receipts never reuse an id.
    let next_receipt = e.state.next_receipt_seq;
    let next_snapshot = e.state.federation.next_snapshot_seq;
    miners.mine(&mut e, 8, 4);
    assert!(e.current_job().unwrap().job_id > last_job);
    // Two scheduled refreshes, plus one per block found.
    assert!(e.state.federation.next_snapshot_seq >= next_snapshot + 2);
    assert_eq!(e.state.next_receipt_seq, next_receipt + 8);
    let pk = miners.keys[0].pubkey();
    let r = e.receipts_body(Path::Federation, &pk, 0, 1000);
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
        .flat_map(|w| e.store().payout_shares(&w.block_hash).unwrap())
        .map(|s| s.snapshot_seq)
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
    let newest = e.state.federation.next_snapshot_seq - 1;
    // tick() already ran the first hourly pass: stale unreferenced snapshots are gone.
    assert!(snapshots < newest as u64, "no snapshot was pruned");

    // Not yet expired: nothing goes.
    e.run_retention_to_end(now_ms());
    assert_eq!(count(&e, "shares"), shares);
    assert_eq!(count(&e, "receipts"), receipts);

    // Two hours on: every share past 1 h goes except the hub-shares (blocks);
    // unreferenced snapshots of stale job sets go; receipts stay (block not
    // 30 days past maturity).
    let t1 = now_ms() + 2 * 3_600_000;
    e.run_retention_to_end(t1);
    assert_eq!(count(&e, "shares"), hub_shares);
    assert_eq!(count(&e, "receipts"), receipts);
    assert!(count(&e, "snapshots") <= snapshots);
    for s in &paid_seqs {
        assert!(
            e.ledger_body(Path::Federation, *s).is_ok(),
            "referenced snapshot {s} was pruned"
        );
    }
    assert!(
        e.ledger_body(Path::Federation, newest).is_ok(),
        "newest snapshot was pruned"
    );
    let pruned = (1..newest)
        .find(|s| !paid_seqs.contains(s) && e.ledger_body(Path::Federation, *s).is_err())
        .expect("no unreferenced snapshot was pruned");
    assert!(matches!(
        e.ledger_body(Path::Federation, pruned),
        Err(ApiError::Gone(_))
    ));

    // 31 days on: receipts committed in a paid snapshot go, the rest stay.
    let t2 = now_ms() + 31 * 86_400_000;
    e.run_retention_to_end(t2);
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

/// Amendment 15: a snapshot commits each miner's donation rate. A rate change
/// after it leaves its payee list and its split of a block as they were, the
/// next snapshot commits the new rate, and the committed rates survive a
/// restart.
#[test]
fn rate_change_after_a_snapshot_keeps_its_list_and_split() {
    let db = temp_db("rates");
    let chain = Arc::new(SimChain::new(bits_for(MIN_DIFFICULTY * 8.0), MATURITY));
    let mut miners = Miners::new(2);
    let project = p2wpkh_for(b"rates-project");
    let mut c = cfg(&db);
    c.identity.project_address = Some(script_to_address(&project, "regtest").unwrap());
    let fee_bps = c.identity.fee_bps;
    let mut e = Engine::new(c.clone(), hub_key(), chain.clone(), None, None).unwrap();
    // Miner 0 at 0 bps, miner 1 and the address miner at the hub's 100.
    miners.bind(&mut e);
    let ids = miners.ids();

    // Mine until a block commits a snapshot with every miner in it, and stop
    // there: that snapshot is the live job's, so its list can be derived.
    let target = normalize(target_from_difficulty(MIN_DIFFICULTY));
    let mut found = None;
    for i in 0..2_000usize {
        if i % 10 == 0 {
            e.refresh().unwrap();
        }
        let job = e.current_job().cloned().unwrap();
        miners.en2 += 1;
        let p = grind(&job, [0, 0, 0, (i % 4) as u8], miners.en2, target);
        if !e
            .submit(ids[i % ids.len()], "rig", &p)
            .unwrap()
            .meets_bitcoin
        {
            continue;
        }
        let b = e.state.standalone_blocks.last().cloned().unwrap();
        if e.state.federation.snapshots[&b.snapshot_seq].leaves.len() == ids.len() {
            found = Some(b);
            break;
        }
        e.maybe_refresh().unwrap();
    }
    let block = found.expect("no block paid a snapshot of every miner");
    let seq = block.snapshot_seq;
    let snap = e.state.federation.snapshots[&seq].clone();
    assert_eq!(snap.header.version, hubledger::SNAPSHOT_V2);
    let committed = |leaves: &[hubledger::LedgerLeaf], id: &Key32| {
        leaves
            .iter()
            .find(|l| &l.miner_npub == id)
            .unwrap()
            .donation_bps
    };
    assert_eq!(committed(&snap.leaves, &ids[0]), Some(0));
    assert_eq!(committed(&snap.leaves, &ids[1]), Some(100));
    assert_eq!(committed(&snap.leaves, &ids[2]), Some(100));
    assert_eq!(
        snap.header.donation_bps_committed,
        weighted_donation_bps(
            snap.leaves
                .iter()
                .map(|l| (l.stored_score, l.donation_bps.unwrap()))
        )
    );
    let list = e.payee_list(seq).unwrap();
    assert!(list.iter().any(|p| p.script == project));

    // Both bound miners change their rate, which takes effect at once.
    let rebind = |e: &mut Engine, i: usize, bps: u16| {
        let script = p2wpkh_for(format!("storage-miner-{i}").as_bytes());
        let alias = format!("rig-{i}");
        let ev = binding_event(
            &miners.keys[i],
            &BindingSpec {
                hub: Some(e.hub_npub()),
                payout_script: &script,
                address: None,
                donation_bps: Some(bps),
                alias: Some(&alias),
                chain: "regtest",
                public: i == 1,
            },
            now_ms() / 1000 + 10,
        );
        e.apply_binding(&ev).unwrap();
    };
    rebind(&mut e, 0, 5_000);
    rebind(&mut e, 1, 0);
    assert_eq!(e.state.federation.snapshots[&seq].leaves, snap.leaves);
    assert_eq!(
        e.payee_list(seq).unwrap(),
        list,
        "a rate change moved a committed snapshot's list"
    );
    e.refresh().unwrap();
    let newest = e.state.federation.next_snapshot_seq - 1;
    let fresh = e.state.federation.snapshots[&newest].leaves.clone();
    assert_eq!(committed(&fresh, &ids[0]), Some(5_000));
    assert_eq!(committed(&fresh, &ids[1]), Some(0));
    assert_eq!(committed(&fresh, &ids[2]), Some(100));

    // The block matures and is split by the rates its snapshot committed.
    chain.advance(MATURITY + 1);
    e.tick();
    let mut got: BTreeMap<(Key32, String), i64> = BTreeMap::new();
    for x in e
        .state
        .ledger_entries
        .iter()
        .filter(|x| x.block_hash == Some(block.block_hash))
    {
        *got.entry((x.npub, format!("{:?}", x.kind))).or_default() += x.sats;
    }
    let mut want: BTreeMap<(Key32, String), i64> = BTreeMap::new();
    let mut add = |npub: Key32, kind: EntryKind, sats: u64, sign: i64| {
        if sats > 0 {
            *want.entry((npub, format!("{kind:?}"))).or_default() += sign * sats as i64;
        }
    };
    let total = snap.header.total_stored;
    for l in &snap.leaves {
        let base = miner_due(block.value, l.stored_score, total, 0, 0, 0).gross;
        let due = miner_due(
            block.value,
            l.stored_score,
            total,
            l.donation_bps.unwrap(),
            0,
            fee_bps,
        );
        add(l.miner_npub, EntryKind::Credit, base, 1);
        add(l.miner_npub, EntryKind::Donation, base - due.gross, -1);
        add(l.miner_npub, EntryKind::HubFee, due.fee, -1);
        add(
            hub_api::engine::PROJECT_ACCOUNT,
            EntryKind::Donation,
            base - due.gross,
            1,
        );
    }
    assert_eq!(got, want, "the block was not split by its snapshot's rates");
    assert!(
        !got.contains_key(&(ids[0], format!("{:?}", EntryKind::Donation))),
        "miner 0 committed 0 bps and was charged its new rate"
    );
    assert!(got.contains_key(&(ids[1], format!("{:?}", EntryKind::Donation))));

    // After a restart the snapshot is served as committed: version 2, with the
    // rate in the leaf its proof starts from.
    drop(e);
    let mut e = Engine::new(c, hub_key(), chain.clone(), None, None).unwrap();
    let led = e.ledger_body(Path::Federation, seq).unwrap();
    let header = hubledger::SnapshotHeader::from_bytes(
        &hex::decode(led["header_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(header, snap.header);
    let proof = e.proof_body(Path::Federation, seq, &ids[0]).unwrap();
    assert_eq!(proof["leaf"]["donation_bps"], 0);
    let leaf = hubledger::LedgerLeaf::from_bytes(
        &hex::decode(proof["leaf_hex"].as_str().unwrap()).unwrap(),
        header.version,
    )
    .unwrap();
    assert_eq!(leaf.donation_bps, Some(0));
    let path: Vec<hubledger::merkle::ProofStep> =
        serde_json::from_value(proof["path"].clone()).unwrap();
    assert!(hubledger::merkle::verify(
        &leaf.hash(),
        &path,
        &header.tree_root.0
    ));
    drop(e);
    cleanup(&db);
}

/// Crash/reload recovery reconstructs exact miner & project balances via `account_balances`
/// (with bounded in-memory `HubState.ledger_entries`) after ancient `pool_shares`,
/// `upstream_outages`, `upstream_pool_periods`, and expired non-block referenced `snapshots`
/// are pruned, while SQLite `ledger_entries` stays intact for reattribution, Rule 9, and
/// `/miner/:npub` `by_block`, and recent rows pass Auditor verification.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pruning_ancient_history_preserves_balances_and_passes_auditor() {
    use hub_api::engine::PROJECT_ACCOUNT;
    use hub_api::state::{HubShareRow, PoolShareRow, PoolVerdict, MAX_IN_MEMORY_LEDGER_ENTRIES};
    use hubledger::util::Clock;
    use std::sync::Mutex;

    const DAY_MS: u64 = 86_400_000;
    let db = temp_db("prune-recover");
    let day0 = 20_000u64;
    let t0 = day0 * DAY_MS + 3_600_000;
    let clock = Clock::starting_at(t0);
    let chain = Arc::new(SimChain::with_clock(
        bits_for(MIN_DIFFICULTY * 8.0),
        MATURITY,
        clock.clone(),
    ));
    let mut miners = Miners::new(2);
    let project = p2wpkh_for(b"prune-project");
    let mut c = cfg(&db);
    c.identity.project_address = Some(script_to_address(&project, "regtest").unwrap());
    c.storage.receipts_days_after_maturity = 30;
    c.storage.hub_share_days = 90;
    // High payout minimum so miners keep non-zero unpaid balances across restarts as well as
    // having a confirmed distribution after the interval passes.
    c.wallet.distribution_interval_days = 365.0;
    c.wallet.distribution_min_sats = u64::MAX / 2;

    let mut e = Engine::with_clock(
        c.clone(),
        hub_key(),
        chain.clone(),
        None,
        None,
        clock.clone(),
    )
    .unwrap();
    miners.bind(&mut e);

    // Phase 1 (Day 0): mine shares & blocks, mature them so ledger_entries are written.
    let blocks = miners.mine(&mut e, 160, 10);
    assert!(blocks > 0, "expected ancient blocks");
    chain.advance(MATURITY + 1);
    e.tick();
    assert!(!e.state.window_payouts.is_empty());

    // Record an ancient non-block hub-share + its referenced snapshot, plus ancient
    // finalized pool_shares, closed outage, and closed pool period on Day 0.
    let old_ref_seq = (1..e.state.federation.newest_seq())
        .find(|&seq| {
            e.store().snapshot(Path::Federation, seq).unwrap().is_some()
                && !e
                    .state
                    .standalone_blocks
                    .iter()
                    .any(|b| b.snapshot_seq == seq)
        })
        .expect("an unreferenced federation snapshot to mark as hub-share referenced");
    let old_hs_hash = Key32([0xee; 32]);
    let entries_day0 = e.store().count("ledger_entries").unwrap();
    assert!(entries_day0 > 0);
    // Use a separate Store handle on the same WAL database (or drop/reopen) to seed
    // ancient non-block hub-share and upstream rows cleanly via Store APIs.
    {
        let mut s = hub_api::store::Store::open(Some(&db), "full", hub_key().pubkey()).unwrap();
        s.set_snapshot_referenced(Path::Federation, old_ref_seq, &old_hs_hash)
            .unwrap();
        s.put_hub_share(&HubShareRow {
            share_hash: old_hs_hash,
            snapshot_seq: old_ref_seq,
            height: 1,
            sent_ms: t0,
            accepted: Some(true),
            reason: None,
            block: false,
        })
        .unwrap();
        s.put_pool_share(&PoolShareRow {
            share_hash: Key32([0xd1; 32]),
            job_id: 1,
            pool_job_id: 1,
            channel_id: 1,
            target: 0x1e00_ffff,
            seq: Some(1),
            verdict: PoolVerdict::Accepted,
            code: None,
            ack_seq: Some(1),
            block: false,
            created_ms: t0,
            updated_ms: t0,
            pool: Some("primary".into()),
        })
        .unwrap();
        let o = s.open_outage(t0, "old outage").unwrap();
        s.close_outage(Some(o), t0 + 60_000).unwrap();
        let p = s.open_pool_period("primary", t0).unwrap();
        s.close_pool_period(Some(p), t0 + 60_000, "old period")
            .unwrap();
    }
    let old_pool_counts = e.store().pool_share_counts(0, t0 + DAY_MS).unwrap();
    assert_eq!(old_pool_counts.len(), 1);

    // Phase 2 (Day 100): advance clock past the 90-day retention window, insert recent
    // upstream rows, mine fresh shares & blocks, mature them, and run retention to end.
    clock.advance_ms((100 * DAY_MS) as i64);
    let t100 = clock.now_ms();
    {
        let mut s = hub_api::store::Store::open(Some(&db), "full", hub_key().pubkey()).unwrap();
        s.put_pool_share(&PoolShareRow {
            share_hash: Key32([0xd2; 32]),
            job_id: 2,
            pool_job_id: 2,
            channel_id: 1,
            target: 0x1e00_ffff,
            seq: Some(2),
            verdict: PoolVerdict::Accepted,
            code: None,
            ack_seq: Some(2),
            block: false,
            created_ms: t100,
            updated_ms: t100,
            pool: Some("primary".into()),
        })
        .unwrap();
        let o = s.open_outage(t100, "recent outage").unwrap();
        s.close_outage(Some(o), t100 + 60_000).unwrap();
        let p = s.open_pool_period("primary", t100).unwrap();
        s.close_pool_period(Some(p), t100 + 60_000, "recent period")
            .unwrap();
    }
    let recent_blocks = miners.mine(&mut e, 160, 10);
    assert!(recent_blocks > 0, "expected recent blocks");
    chain.advance(MATURITY + 1);
    e.tick();
    let by_block_before =
        e.miner_body(Path::Federation, &miners.address_id())["balance"]["by_block"].clone();
    assert!(
        !by_block_before.as_array().unwrap().is_empty(),
        "expected matured blocks credited to address miner before retention"
    );
    e.run_retention_to_end(t100);

    // Verify ancient upstream & expired referenced snapshots were pruned while SQLite
    // ledger_entries (for reattribution, Rule 9, and by_block) and day-0 pool rollups survive.
    assert!(
        e.store().count("ledger_entries").unwrap() > entries_day0,
        "SQLite ledger_entries must remain unpruned on disk"
    );
    assert_eq!(e.metrics.pool_shares_pruned, 1);
    assert_eq!(e.metrics.upstream_outages_pruned, 1);
    assert_eq!(e.metrics.upstream_pool_periods_pruned, 1);
    assert_eq!(e.store().count("pool_shares").unwrap(), 1);
    assert_eq!(e.store().count("upstream_outages").unwrap(), 1);
    assert_eq!(e.store().count("upstream_pool_periods").unwrap(), 1);
    assert!(
        e.store()
            .snapshot(Path::Federation, old_ref_seq)
            .unwrap()
            .is_none(),
        "expired referenced snapshot {old_ref_seq} should be pruned once its hub-share expired"
    );
    assert_eq!(
        e.store().pool_share_counts(0, t0 + DAY_MS).unwrap(),
        old_pool_counts,
        "day-0 pool share counts preserved after pruning raw pool_shares"
    );
    assert_eq!(
        e.store().pool_share_counts(0, u64::MAX).unwrap().len(),
        2,
        "both rolled-up day-0 and live day-100 pool counts visible"
    );
    // All matured blocks credited to the miner remain identical in /miner/:npub by_block.
    let by_block_after =
        e.miner_body(Path::Federation, &miners.address_id())["balance"]["by_block"].clone();
    assert_eq!(
        by_block_after, by_block_before,
        "retention must not drop any matured block from /miner/:npub by_block"
    );

    // Record exact balances for every miner and the project account before simulated crash.
    let mut expected_balances = BTreeMap::new();
    for id in miners.ids().into_iter().chain([PROJECT_ACCOUNT]) {
        expected_balances.insert(
            id,
            (
                e.state.balance(&id),
                e.state.path_balance(&id, Path::Federation),
                e.state.path_balance(&id, Path::Upstream),
            ),
        );
    }
    assert!(
        expected_balances[&PROJECT_ACCOUNT].0 > 0,
        "project account must hold accumulated donations"
    );
    assert!(
        expected_balances[&miners.address_id()].0 > 0,
        "address miner must hold accumulated credits"
    );
    drop(e); // Simulated crash!

    // Phase 3: Reopen from SQLite and verify exact balances + bounded in-memory entries.
    let e = Engine::with_clock(
        c.clone(),
        hub_key(),
        chain.clone(),
        None,
        None,
        clock.clone(),
    )
    .unwrap();
    for (id, want) in &expected_balances {
        let got = (
            e.state.balance(id),
            e.state.path_balance(id, Path::Federation),
            e.state.path_balance(id, Path::Upstream),
        );
        assert_eq!(got, *want, "reloaded balance mismatch for {}", id.short());
    }
    assert!(e.state.ledger_entries.len() <= MAX_IN_MEMORY_LEDGER_ENTRIES);
    assert_eq!(
        e.store().pool_share_counts(0, t0 + DAY_MS).unwrap(),
        old_pool_counts
    );

    // Phase 4: Serve HTTP API and run Auditor against the reloaded post-prune hub.
    let hub_npub = e.hub_npub();
    let shared = Arc::new(Mutex::new(e));
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", api_listener.local_addr().unwrap());
    tokio::spawn(hub_api::api::serve(shared.clone(), api_listener));

    let addr_script = miners.address.clone();
    let addr_id = miners.address_id();
    let chain_bg = chain.clone();
    let clock_bg = clock.clone();
    let report = tokio::task::spawn_blocking(move || {
        let src = auditor::NodeSources::new(api_url, chain_bg, Some(addr_script.clone()), 0);
        auditor::audit(
            &auditor::AuditConfig {
                miner_npub: addr_id,
                miner_key: None,
                hub_npub,
                expected_script: Some(addr_script),
                donation_bps: None,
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
                max_unpaid_sats: Some(u64::MAX),
                max_interval_days: Some(365),
                max_settle_days: None,
                max_outage_secs_per_day: None,
                genesis_share_hash: None,
                ehash_wallet_file: None,
                max_ehash_hold_days: None,
                clock: clock_bg,
            },
            &src,
        )
        .unwrap()
    })
    .await
    .unwrap();
    assert!(
        report.failures.is_empty(),
        "auditor failed after pruning & reload: {:?}",
        report.failures
    );
    assert!(report.blocks_checked > 0, "expected recent blocks audited");

    drop(shared);
    cleanup(&db);
}
