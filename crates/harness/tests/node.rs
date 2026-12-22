//! A hub serves its miners its HashBridge node's work over the node IPC
//! (ADR-006 steps 3 and 4), with P2Poolv2's layout (4-byte extranonce1, 8-byte
//! extranonce2). The node sees the hub as one payee, accepts its forwarded
//! hub-shares and finds blocks with them, while the hub keeps issuing receipts
//! to its own miners. Its coinbases carry the hub's ledger roots, and each
//! hub-share commits the snapshot's payee list (TDR 05), so the coinbase pays
//! the miner directly. When those blocks mature, the hub reads their windows
//! from the node's API and credits what the coinbase did not pay by the
//! snapshots its hub-shares committed (ADR-005 step 3). The miner's auditor,
//! reading only the chain, the node's API and the hub's signed answers, passes
//! every rule, including its place in each list (rule 6). When the node goes
//! away, the hub falls back to standalone jobs.
//!
//! The miner binds an npub, except in one run where it mines as its address
//! (ADR-006 §6) with no key and no binding step, and its auditor runs from the
//! address alone.

use harness::chain::SimChain;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use hub_api::state::EntryKind;
use hub_api::{api, fedwatch, node_link, stratum, Engine};
use hubledger::types::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How the hub's miner names itself.
#[derive(Clone, Copy, PartialEq)]
enum Ident {
    /// `npub.cpu0`, after a kind-38380 binding.
    Npub,
    /// `<address>.cpu0`, nothing else (ADR-006 §6).
    Address,
}

/// The hub's cheat, if any, and the one audit rule that must catch it.
#[derive(Clone, Copy, PartialEq)]
enum Cheat {
    None,
    ShortList,
    PhantomMiner,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_serves_work_from_a_hashbridge_node() {
    run(Cheat::None, Ident::Npub).await;
}

/// ADR-006 §6: a miner that mines as `<address>.cpu0` is receipted under its
/// address id, its leaves carry the address's script, the hub's payee lists
/// pay it in the coinbase, and its auditor passes from the address alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn address_miner_needs_no_binding() {
    run(Cheat::None, Ident::Address).await;
}

/// A hub that lists its miners at half their part is caught by rule 6 (F1),
/// and only by it: rule 5 leaves what the coinbase paid to rule 6.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_short_payee_lists() {
    run(Cheat::ShortList, Ident::Npub).await;
}

/// A hub that credits a miner who does not exist dilutes every real one, and
/// its hub-shares are too few for the work it credited: rule 7 (F2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_phantom_miners() {
    run(Cheat::PhantomMiner, Ident::Npub).await;
}

const TOKEN: &str = "test-token";

async fn run(cheat: Cheat, ident: Ident) {
    let short_list = cheat == Cheat::ShortList;
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 256.0), 2));
    let pool_script = harness::devnet::p2wpkh_for(b"upstream pool");
    let stats = Arc::new(Mutex::new(PoolStats::default()));
    let sharechain = pool_sim::Sharechain::new(pool_script.clone(), 3);
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pl.local_addr().unwrap().to_string();
    let pool = tokio::spawn(pool_sim::serve_ipc(
        pl,
        chain.clone(),
        sharechain.clone(),
        1.0 / 2048.0,
        stats.clone(),
        TOKEN.into(),
    ));
    let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_api = nl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_api(nl, sharechain.clone()));

    let mut cfg = hub_config(None, "normal", 2);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_stratum = sl.local_addr().unwrap().to_string();
    cfg.stratum[0].listen = hub_stratum.clone();
    cfg.stratum[0].start_difficulty = 1.0 / 16384.0;
    cfg.stratum[0].min_difficulty = 1.0 / 16384.0;
    cfg.stratum[0].max_difficulty = 1.0 / 16384.0;
    cfg.sidecar.node_url = Some(pool_addr.clone());
    cfg.sidecar.node_token = Some(TOKEN.into());
    cfg.cheats.short_list = short_list;
    cfg.cheats.phantom_miner = cheat == Cheat::PhantomMiner;
    cfg.validate().unwrap();
    // The sim chain's own maturity, so federated blocks mature within the test.
    cfg.wallet.coinbase_maturity = 2;
    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
    let hub_script = cfg.payout_script().unwrap();
    let hub_user = pool_sim::address_for(&hub_script);
    let engine = Arc::new(Mutex::new(
        Engine::new(cfg.clone(), key, chain.clone(), None, None).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    tokio::spawn(node_link::run(
        engine.clone(),
        tx.clone(),
        node_link::NodeLinkCfg {
            url: pool_addr,
            token: TOKEN.into(),
            payout_address: hub_user.clone(),
        },
    ));
    tokio::spawn(fedwatch::run(
        engine.clone(),
        fedwatch::FedWatchCfg {
            api_url: node_api.clone(),
            api_user: None,
            api_password: None,
            params: pool_sim::SIM_PARAMS,
            poll_ms: 200,
        },
    ));
    tokio::spawn(stratum::run_driver(engine.clone(), tx, 100));
    tokio::spawn(stratum::serve(
        engine.clone(),
        sl,
        cfg.stratum[0].clone(),
        stratum::Feeds::single(Path::Federation, rx),
    ));
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_api_url = format!("http://{}", al.local_addr().unwrap());
    tokio::spawn(api::serve(engine.clone(), al));

    let miner = hubledger::SigningKey::from_seed("upstream-test-miner");
    let (miner_script, miner_id, miner_user) = match ident {
        Ident::Npub => {
            let script = harness::devnet::p2wpkh_for(b"upstream-test-miner");
            let binding = hb_miner::binding_event(
                &miner,
                &hb_miner::BindingSpec {
                    hub: Some(hub_npub),
                    payout_script: &script,
                    address: None,
                    donation_bps: None,
                    alias: None,
                    chain: "regtest",
                    public: false,
                },
                hubledger::util::now_ms() / 1000,
            );
            engine.lock().unwrap().apply_binding(&binding).unwrap();
            (script, miner.pubkey(), miner.npub())
        }
        Ident::Address => {
            // P2TR: the longest script a payee list carries. Its id is not a
            // curve point, so the hub's API must not ask for one.
            let script = [
                &[0x51, 0x20][..],
                &hubledger::sha256(b"upstream-address-miner"),
            ]
            .concat();
            let id = hubledger::keys::address_miner_id(&script);
            assert!(hubledger::keys::parse_pubkey(&id.hex()).is_err());
            let addr = pool_sim::address_for(&script);
            (script, id, addr)
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    let mstats = Arc::new(hb_miner::client::MinerStats::default());
    {
        let mcfg = hb_miner::client::MinerConfig {
            url: hub_stratum,
            user: format!("{miner_user}.cpu0"),
            password: match ident {
                Ident::Npub => "x".into(),
                Ident::Address => "path=federation,split=0,d=1024".into(),
            },
            threads: 2,
        };
        let (stop, mstats) = (stop.clone(), mstats.clone());
        std::thread::spawn(move || hb_miner::client::mine_forever(&mcfg, stop, mstats));
    }

    // The node accepted forwarded hub-shares and found blocks paying the pool.
    // Four of these runs share the machine, each with its own CPU miner.
    // Long enough for CPU miners on a machine running every test: only a failure waits.
    let deadline = std::time::Instant::now() + Duration::from_secs(600);
    loop {
        let (acc, blocks) = {
            let s = stats.lock().unwrap();
            (s.accepted.len(), s.block_signatures.len())
        };
        let acked = engine
            .lock()
            .unwrap()
            .hub_share_rows()
            .iter()
            .filter(|r| r.accepted == Some(true))
            .count();
        // Enough rooted blocks that some predate the hub's live job set, so the
        // retention run below has their snapshots to prune if nothing references them.
        let paid = engine.lock().unwrap().metrics.node_window_payouts;
        // Rule 7 judges only once the credited work implies enough hub-shares
        // (its bound must be positive), so the phantom run waits for more: at
        // 60 its fourfold credit is some 10 σ past the bound, where at 40 a
        // run in a few hundred could count enough to pass.
        let want_acked = if cheat == Cheat::PhantomMiner { 60 } else { 5 };
        if acc >= 5 && blocks >= 6 && acked >= want_acked && paid >= 4 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the node accepted {acc} shares and {blocks} blocks; hub saw {acked} acks, paid {paid} windows; alerts {:?}",
            engine.lock().unwrap().alerts
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    {
        let s = stats.lock().unwrap();
        assert!(s.accepted.iter().all(|(u, _)| u == &hub_user));
        assert_eq!(s.rejected, 0, "the node rejected forwarded shares");
        let mut e = engine.lock().unwrap();
        // Run the retention jobs: snapshots behind accepted hub-shares must survive
        // them, or the hub could not serve the roots its coinbases committed.
        let now = hubledger::util::now_ms();
        for day in 1..=3u64 {
            e.run_retention_to_end(now + day * 86_400_000);
        }
        assert!(
            e.metrics.snapshots_pruned > 0,
            "retention pruned nothing, so the check below proves nothing"
        );
        assert!(e.node_live);
        assert!(e.metrics.node_jobs > 0);
        // Every share the node accepted is one the hub forwarded and recorded.
        for (_, h) in &s.accepted {
            assert!(
                e.hub_share_rows().iter().any(|r| &r.share_hash == h),
                "node share {} unknown to the hub",
                h.short()
            );
        }
        // Blocks were built from the node's coinbase, not the hub's: the
        // window pays the hub, the sim's other payee and, through the hub's
        // payee lists, the hub's miner, with no hub tag.
        let blocks = chain.blocks();
        let other = hubledger::btc::address_to_script(&pool_sim::other_address(), None).unwrap();
        for b in &s.blocks {
            let blk = blocks.iter().find(|x| &x.hash == b).unwrap();
            assert!(blk.coinbase_outputs.iter().all(|o| o.script == hub_script
                || o.script == other
                || o.script == pool_script
                || o.script == miner_script));
        }
        // ADR-005 step 3: every matured block that paid the hub was split across
        // hub-shares it knows, the parts summing to what the coinbase paid
        // through the hub (its output, plus the miner's output its lists paid),
        // and each part credited the miners of the snapshot its hub-share
        // committed that the coinbase did not pay (TDR 05 §4).
        assert_eq!(e.metrics.node_unattributed_sats, 0);
        let mut listed_blocks = 0;
        assert!(e.state.window_payouts.len() >= 3);
        for w in &e.state.window_payouts {
            let shares = e.store().payout_shares(&w.block_hash).unwrap();
            let blk = blocks.iter().find(|x| x.hash == w.block_hash).unwrap();
            let hub_out: u64 = blk
                .coinbase_outputs
                .iter()
                .filter(|o| o.script == hub_script)
                .map(|o| o.value)
                .sum();
            let miner_out: u64 = blk
                .coinbase_outputs
                .iter()
                .filter(|o| o.script == miner_script)
                .map(|o| o.value)
                .sum();
            assert_eq!(w.total_sats, hub_out);
            // The miner is only ever listed by this hub, so all of its output
            // came through the hub's shares.
            assert_eq!(
                shares.iter().map(|p| p.sats).sum::<u64>(),
                hub_out + miner_out
            );
            listed_blocks += (miner_out > 0) as usize;
            // One entry of each kind per account per block, however many snapshots it paid.
            let entries = e
                .state
                .ledger_entries
                .iter()
                .filter(|l| l.block_hash == Some(w.block_hash))
                .count();
            let accounts = e
                .state
                .ledger_entries
                .iter()
                .filter(|l| l.block_hash == Some(w.block_hash))
                .map(|l| l.npub)
                .collect::<std::collections::HashSet<_>>()
                .len();
            assert!(
                entries <= 3 * accounts,
                "block {}: {entries} entries for {accounts} accounts",
                w.block_hash.short()
            );
            for p in &shares {
                let r = e
                    .hub_share_rows()
                    .into_iter()
                    .find(|r| r.share_hash == p.share_hash)
                    .expect("paid share is a hub-share");
                assert_eq!(r.snapshot_seq, p.snapshot_seq);
                assert_eq!(r.accepted, Some(true));
            }
            let credited: i64 = e
                .state
                .ledger_entries
                .iter()
                .filter(|l| l.block_hash == Some(w.block_hash) && l.kind == EntryKind::Credit)
                .map(|l| l.sats)
                .sum();
            if miner_out > 0 {
                // Paid in the coinbase, so not credited again.
                assert!(
                    !e.state
                        .ledger_entries
                        .iter()
                        .any(|l| l.block_hash == Some(w.block_hash)
                            && l.npub == miner_id
                            && l.kind == EntryKind::Credit),
                    "block {}: the miner was paid in the coinbase and credited",
                    w.block_hash.short()
                );
            }
            // A share whose snapshot predates every miner's score (the hub's
            // first) credits no one, so some payouts may credit nothing.
            assert!(
                credited >= 0 && credited as u64 <= hub_out,
                "block {}: credited {credited} of {hub_out}; shares {:?}",
                w.block_hash.short(),
                shares
            );
        }
        // TDR 05: the hub's lists pay its miner in the coinbase.
        assert!(
            listed_blocks >= 2,
            "only {listed_blocks} coinbases paid the miner from a payee list"
        );
        // The hub named its roots with `SetRoot`, and blocks carry "HBR1" ||
        // the hub_ledger_root of a snapshot the hub serves.
        assert!(!s.signatures.is_empty());
        let mut committed = 0;
        for sig in &s.block_signatures {
            assert_eq!(&sig[..4], hub_api::engine::ROOT_TAG);
            let root = &sig[4..];
            let served = (0..e.state.federation.next_snapshot_seq).any(|seq| {
                e.ledger_body(Path::Federation, seq).is_ok_and(|b| {
                    let h = hex::decode(b["header_hex"].as_str().unwrap()).unwrap();
                    hubledger::types::SnapshotHeader::from_bytes(&h)
                        .unwrap()
                        .hub_ledger_root()
                        == root
                })
            });
            assert!(served, "block commits a root the hub never served");
            committed += 1;
        }
        assert!(committed > 0, "no block carried the hub's root");
        // TDR 05 §4: the payee list for the newest snapshot pays the bound
        // miner its score's share net of its donation and the hub fee.
        let seq = *e.state.federation.snapshots.keys().next_back().unwrap();
        let snap = &e.state.federation.snapshots[&seq];
        let list = e.payee_list(seq).unwrap();
        let leaf = snap
            .leaves
            .iter()
            .find(|l| l.payout_script == miner_script)
            .expect("the bound miner has a leaf");
        assert_eq!(leaf.miner_npub, miner_id);
        if ident == Ident::Address {
            // Bound by its first share, by the username alone.
            let b = e.state.bindings[&miner_id].active.clone().unwrap();
            assert!(b.raw_event.is_none() && b.payout_script == miner_script);
        }
        let net = (1u128 << 32) * leaf.stored_score / snap.header.total_stored
            * u128::from(10_000 - cfg.identity.donation_bps)
            * u128::from(10_000 - cfg.identity.fee_bps)
            / 100_000_000;
        let part = list
            .iter()
            .find(|p| p.script == miner_script)
            .map(|p| p.part)
            .expect("the bound miner is listed");
        // The formula's single floor and this test's three differ by at most a
        // few parts in 2^32.
        let net = if short_list { net / 2 } else { net };
        assert!(
            (part as i128 - net as i128).abs() <= 4,
            "part {part}, expected about {net}"
        );
        // The hub's own miner was receipted for its work.
        assert!(e.metrics.receipts_issued >= e.hub_share_rows().len() as u64);
        assert_eq!(e.metrics.receipts_issued, e.metrics.shares_accepted);
    }

    // The miner's auditor, from the chain, the node's API and the hub's signed
    // answers: every hub share in each paid window proves the root of the
    // snapshot that paid it, and the miner was paid what those snapshots owe.
    // Rule 7 judges a span only once its credited work implies more than about 32
    // hub-shares (its lower bound must be positive), and how much of the work mined
    // falls inside the span it can judge varies from run to run: an honest run on a
    // busy machine can reach its blocks with too little. While that is all that is
    // missing, the miner mines on and the audit runs again; a failure ends it at once.
    let audit_end = std::time::Instant::now() + Duration::from_secs(300);
    let report = loop {
        let report = {
            let (chain, node_api, miner, miner_script) = (
                chain.clone(),
                node_api.clone(),
                miner.clone(),
                miner_script.clone(),
            );
            let accepted = mstats.accepted.load(Ordering::Relaxed);
            let miner_user = miner_user.clone();
            let hub_api_url = hub_api_url.clone();
            tokio::task::spawn_blocking(move || {
                if ident == Ident::Address {
                    // The address names the miner in the API too, and its page
                    // needs no NIP-98: the address is public on the chain.
                    let get = |path: String| -> hubledger::canon::Envelope {
                        ureq::get(&format!("{hub_api_url}{path}"))
                            .call()
                            .unwrap()
                            .into_json()
                            .unwrap()
                    };
                    let page = get(format!("/miner/{miner_user}"));
                    assert!(page.verify());
                    assert_eq!(page.body["binding"]["addr"], miner_user.as_str());
                    let by_addr = get(format!("/receipts/{miner_user}?limit=5"));
                    let by_id = get(format!("/receipts/{}?limit=5", miner_id.hex()));
                    assert!(!by_addr.body["receipts"].as_array().unwrap().is_empty());
                    assert_eq!(by_addr.body["receipts"], by_id.body["receipts"]);
                }
                let src =
                    auditor::NodeSources::new(hub_api_url, chain, Some(miner_script.clone()), 0)
                        .with_p2pool(
                            hub_api::p2pool_api::NodeApi::new(&node_api, None, None, "regtest"),
                            pool_sim::SIM_PARAMS,
                        );
                auditor::audit(
                    &auditor::AuditConfig {
                        miner_npub: miner_id,
                        // An address miner has no key, so its evidence is unsigned.
                        miner_key: (ident == Ident::Npub).then_some(miner),
                        hub_npub,
                        expected_script: Some(miner_script),
                        donation_bps: None,
                        accepted_mode: Default::default(),
                        accepted_shares: Some(accepted),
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
            })
            .await
            .unwrap()
            .unwrap()
        };
        let undecided =
            report.failures.is_empty() && report.rules.get(&7) == Some(&auditor::Status::NotJudged);
        if cheat != Cheat::None || !undecided || std::time::Instant::now() >= audit_end {
            break report;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    };
    match cheat {
        Cheat::ShortList => {
            assert_eq!(report.failed_rules(), vec![6], "{:?}", report.failures);
            return;
        }
        Cheat::PhantomMiner => {
            assert_eq!(report.failed_rules(), vec![7], "{:?}", report.failures);
            return;
        }
        Cheat::None => {}
    }
    // Read before the assert: a guard held while it panics would poison the
    // engine for the tasks still running.
    let alerts = engine.lock().unwrap().health_body()["alerts"].clone();
    assert!(
        report.ok(),
        "audit failed: failures={:?} rules={:?} notes={:?} alerts={alerts}",
        report.failures,
        report.rules,
        report.notes
    );
    for rule in [3u8, 5, 6] {
        assert_eq!(report.rules[&rule], auditor::Status::Pass, "rule {rule}");
    }
    assert!(report.blocks_checked > 0 && report.snapshots_checked > 0);

    // The node gone: the hub falls back to standalone jobs and keeps serving.
    pool.abort();
    let before = engine.lock().unwrap().metrics.blocks_found;
    // Long enough for CPU miners to find a block on a machine running every test.
    let deadline = std::time::Instant::now() + Duration::from_secs(240);
    loop {
        let (live, fallback, found) = {
            let e = engine.lock().unwrap();
            (e.node_live, e.standalone_fallback, e.metrics.blocks_found)
        };
        if !live && fallback && found > before {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no standalone fallback (live {live}, fallback {fallback}, blocks {found})"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    stop.store(true, Ordering::SeqCst);
    assert_eq!(mstats.rejected.load(Ordering::Relaxed), 0);
}

/// Z2: When an honest federated hub restarts and refreshes once before its
/// sharechain node delivers the first work, it declares a brief standalone
/// fallback between committed snapshots. If work is credited during that
/// stretch, Rule 7 reports `NotJudged` (`!report.ok()`, `report.failures.is_empty()`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn honest_federated_hub_restart_triggers_rule_7_not_judged() {
    let db = std::env::temp_dir().join(format!(
        "hb-z2-restart-{}-{}.sqlite",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    let db_str = db.to_string_lossy().into_owned();

    let chain = Arc::new(SimChain::new(bits_for(1.0 / 1024.0), 2));
    let pool_script = harness::devnet::p2wpkh_for(b"z2-restart-pool");
    let stats = Arc::new(Mutex::new(PoolStats::default()));
    let sharechain = pool_sim::Sharechain::new(pool_script, 32);
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pl.local_addr().unwrap().to_string();
    let pool_task = tokio::spawn(pool_sim::serve_ipc(
        pl,
        chain.clone(),
        sharechain.clone(),
        1.0 / 2048.0,
        stats.clone(),
        TOKEN.into(),
    ));
    let al_node = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_api = al_node.local_addr().unwrap().to_string();
    let node_api_task = tokio::spawn(pool_sim::serve_api(al_node, sharechain));

    let make_cfg = |stratum_listen: String| {
        let mut cfg = hub_config(Some(db_str.clone()), "normal", 2);
        cfg.stratum[0].listen = stratum_listen;
        cfg.stratum[0].start_difficulty = 1.0 / 16384.0;
        cfg.stratum[0].min_difficulty = 1.0 / 16384.0;
        cfg.stratum[0].max_difficulty = 1.0 / 16384.0;
        cfg.sidecar.node_url = Some(pool_addr.clone());
        cfg.sidecar.node_token = Some(TOKEN.into());
        cfg.wallet.coinbase_maturity = 2;
        cfg.validate().unwrap();
        cfg
    };

    let miner = hubledger::SigningKey::from_seed("z2-restart-miner");
    let miner_script = harness::devnet::p2wpkh_for(b"z2-restart-miner");
    let miner_id = miner.pubkey();
    let miner_user = miner.npub();

    // --- Phase 1: Start hub, bind miner, mine until >= 2 hub-shares accepted ---
    let sl1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stratum1 = sl1.local_addr().unwrap().to_string();
    let cfg1 = make_cfg(stratum1.clone());
    let key1 = cfg1.hub_key().unwrap();
    let hub_npub = key1.pubkey();
    let hub_user = pool_sim::address_for(&cfg1.payout_script().unwrap());
    let engine1 = Arc::new(Mutex::new(
        Engine::new(cfg1.clone(), key1, chain.clone(), None, None).unwrap(),
    ));
    let binding = hb_miner::binding_event(
        &miner,
        &hb_miner::BindingSpec {
            hub: Some(hub_npub),
            payout_script: &miner_script,
            address: None,
            donation_bps: None,
            alias: None,
            chain: "regtest",
            public: false,
        },
        hubledger::util::now_ms() / 1000,
    );
    engine1.lock().unwrap().apply_binding(&binding).unwrap();

    let (tx1, rx1) = tokio::sync::watch::channel(None);
    let t_nl1 = tokio::spawn(node_link::run(
        engine1.clone(),
        tx1.clone(),
        node_link::NodeLinkCfg {
            url: pool_addr.clone(),
            token: TOKEN.into(),
            payout_address: hub_user.clone(),
        },
    ));
    let t_fw1 = tokio::spawn(fedwatch::run(
        engine1.clone(),
        fedwatch::FedWatchCfg {
            api_url: node_api.clone(),
            api_user: None,
            api_password: None,
            params: pool_sim::SIM_PARAMS,
            poll_ms: 200,
        },
    ));
    let t_dr1 = tokio::spawn(stratum::run_driver(engine1.clone(), tx1, 100));
    let t_sv1 = tokio::spawn(stratum::serve(
        engine1.clone(),
        sl1,
        cfg1.stratum[0].clone(),
        stratum::Feeds::single(Path::Federation, rx1),
    ));

    let stop1 = Arc::new(AtomicBool::new(false));
    let mstats1 = Arc::new(hb_miner::client::MinerStats::default());
    {
        let mcfg = hb_miner::client::MinerConfig {
            url: stratum1,
            user: format!("{miner_user}.cpu0"),
            password: "x".into(),
            threads: 2,
        };
        let (stop, mstats) = (stop1.clone(), mstats1.clone());
        std::thread::spawn(move || hb_miner::client::mine_forever(&mcfg, stop, mstats));
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let acked = engine1
            .lock()
            .unwrap()
            .hub_share_rows()
            .iter()
            .filter(|r| r.accepted == Some(true))
            .count();
        if acked >= 2 {
            break;
        }
        if std::time::Instant::now() >= deadline {
            let alerts = engine1.lock().unwrap().health_body()["alerts"].clone();
            panic!("phase 1: expected >= 2 accepted hub-shares, got {acked}; alerts: {alerts}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Stop phase 1 hub cleanly.
    stop1.store(true, Ordering::SeqCst);
    t_nl1.abort();
    t_fw1.abort();
    t_dr1.abort();
    t_sv1.abort();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(engine1);

    // --- Phase 2: Restart hub on same DB; refresh once before node connects (startup fallback) ---
    let sl2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stratum2 = sl2.local_addr().unwrap().to_string();
    let cfg2 = make_cfg(stratum2.clone());
    let key2 = cfg2.hub_key().unwrap();
    let engine2 = Arc::new(Mutex::new(
        Engine::new(cfg2.clone(), key2, chain.clone(), None, None).unwrap(),
    ));
    // Trigger the startup standalone refresh before node_link connects, and credit
    // one share on that fallback job (simulating a miner submitting during startup).
    let fallback_seq = {
        let mut e = engine2.lock().unwrap();
        e.refresh().unwrap();
        assert!(
            !e.store().fallbacks().unwrap().is_empty(),
            "refresh before node connects must declare a standalone fallback"
        );
        let job = e.current_job().cloned().unwrap();
        let target =
            hubledger::target::normalize(hubledger::target::target_from_difficulty(1.0 / 65536.0));
        let params = harness::load::grind(&job, [0, 0, 0, 9], 1, target);
        e.submit(miner_id, "cpu0", &params).unwrap();
        job.snapshot_seq
    };

    let (tx2, rx2) = tokio::sync::watch::channel(None);
    let t_nl2 = tokio::spawn(node_link::run(
        engine2.clone(),
        tx2.clone(),
        node_link::NodeLinkCfg {
            url: pool_addr,
            token: TOKEN.into(),
            payout_address: hub_user,
        },
    ));
    let t_fw2 = tokio::spawn(fedwatch::run(
        engine2.clone(),
        fedwatch::FedWatchCfg {
            api_url: node_api.clone(),
            api_user: None,
            api_password: None,
            params: pool_sim::SIM_PARAMS,
            poll_ms: 200,
        },
    ));
    let t_dr2 = tokio::spawn(stratum::run_driver(engine2.clone(), tx2, 100));
    let t_sv2 = tokio::spawn(stratum::serve(
        engine2.clone(),
        sl2,
        cfg2.stratum[0].clone(),
        stratum::Feeds::single(Path::Federation, rx2),
    ));
    let al2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_api_url = format!("http://{}", al2.local_addr().unwrap());
    let t_api2 = tokio::spawn(api::serve(engine2.clone(), al2));

    let stop2 = Arc::new(AtomicBool::new(false));
    let mstats2 = Arc::new(hb_miner::client::MinerStats::default());
    {
        let mcfg = hb_miner::client::MinerConfig {
            url: stratum2,
            user: format!("{miner_user}.cpu0"),
            password: "x".into(),
            threads: 2,
        };
        let (stop, mstats) = (stop2.clone(), mstats2.clone());
        std::thread::spawn(move || hb_miner::client::mine_forever(&mcfg, stop, mstats));
    }

    // Q5: Wait until Phase 2 has accepted at least one hub-share AFTER `fallback_seq`
    // AND a subsequent block window payout completes, guaranteeing the audited window
    // spans snapshots on both sides of the restart fallback (`< fallback_seq` and `> fallback_seq`).
    let deadline2 = std::time::Instant::now() + Duration::from_secs(180);
    let mut paid_at_resume: Option<u64> = None;
    loop {
        let (acked_before, acked_after, paid) = {
            let e = engine2.lock().unwrap();
            let mut before = 0usize;
            let mut after = 0usize;
            for r in e
                .hub_share_rows()
                .iter()
                .filter(|r| r.accepted == Some(true))
            {
                if r.snapshot_seq < fallback_seq {
                    before += 1;
                } else if r.snapshot_seq > fallback_seq {
                    after += 1;
                }
            }
            (before, after, e.metrics.node_window_payouts)
        };
        if acked_before >= 1 && acked_after >= 1 {
            let baseline = *paid_at_resume.get_or_insert(paid);
            if paid > baseline {
                break;
            }
        }
        assert!(
            std::time::Instant::now() < deadline2,
            "phase 2: expected accepted hub-shares on both sides of fallback_seq={fallback_seq} & a subsequent window payout, got before={acked_before} after={acked_after} paid={paid} baseline={paid_at_resume:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    stop2.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let report = {
        let chain = chain.clone();
        let node_api = node_api.clone();
        tokio::task::spawn_blocking(move || {
            let src = auditor::NodeSources::new(hub_api_url, chain, Some(miner_script.clone()), 0)
                .with_p2pool(
                    hub_api::p2pool_api::NodeApi::new(&node_api, None, None, "regtest"),
                    pool_sim::SIM_PARAMS,
                );
            auditor::audit(
                &auditor::AuditConfig {
                    miner_npub: miner_id,
                    miner_key: Some(miner),
                    hub_npub,
                    expected_script: Some(miner_script),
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
        })
        .await
        .unwrap()
        .unwrap()
    };

    t_nl2.abort();
    t_fw2.abort();
    t_dr2.abort();
    t_sv2.abort();
    t_api2.abort();
    pool_task.abort();
    node_api_task.abort();
    for s in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{db_str}{s}"));
    }

    assert!(
        report.failures.is_empty(),
        "honest restart must not fail any rule: failures={:?} rules={:?} notes={:?}",
        report.failures,
        report.rules,
        report.notes
    );
    assert!(
        !report.ok(),
        "Rule 7 NotJudged makes report.ok() false: rules={:?} notes={:?}",
        report.rules,
        report.notes
    );
    assert_eq!(
        report.rules[&7],
        auditor::Status::NotJudged,
        "honest hub restart fallback between committed snapshots yields Rule 7 NotJudged: rules={:?} notes={:?}",
        report.rules,
        report.notes
    );
}
