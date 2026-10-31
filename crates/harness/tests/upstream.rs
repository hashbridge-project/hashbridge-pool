//! ADR-005: a hub proxies its miners into an upstream pool session with
//! P2Poolv2's layout (4-byte extranonce1, 8-byte extranonce2). The upstream sees
//! the hub as one user, accepts its forwarded hub-shares and finds blocks with
//! them, while the hub keeps issuing receipts to its own miners (step 1). Its
//! coinbases carry the hub's ledger roots (step 2). When those blocks mature,
//! the hub reads their windows from the node's API and pays its miners by the
//! snapshots their hub-shares committed (step 3), and the miner's auditor,
//! reading only the chain, the node's API and the hub's signed answers, passes
//! every rule. When the upstream goes away, the hub falls back to standalone jobs.
//!
//! The same run covers both links to the node: Stratum into a P2Poolv2 node
//! (ADR-005) and the HashBridge node's IPC (ADR-006 steps 3 and 4). Over the
//! IPC each hub-share also commits the snapshot's payee list (TDR 05): the
//! coinbase pays the miner directly, the hub credits only what it did not pay,
//! and the auditor checks the miner's place in each list (rule 6).
//!
//! The miner binds an npub, except in one IPC run where it mines as its
//! address (ADR-006 §6) with no key and no binding step, and its auditor runs
//! from the address alone.

use harness::chain::SimChain;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use hub_api::state::EntryKind;
use hub_api::{api, fedwatch, node_link, stratum, upstream, Engine};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq)]
enum Link {
    Stratum,
    NodeIpc,
}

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
async fn hub_proxies_miners_into_an_upstream_session() {
    run(Link::Stratum, Cheat::None, Ident::Npub).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_serves_work_from_a_hashbridge_node() {
    run(Link::NodeIpc, Cheat::None, Ident::Npub).await;
}

/// ADR-006 §6: a miner that mines as `<address>.cpu0` is receipted under its
/// address id, its leaves carry the address's script, the hub's payee lists
/// pay it in the coinbase, and its auditor passes from the address alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn address_miner_needs_no_binding() {
    run(Link::NodeIpc, Cheat::None, Ident::Address).await;
}

/// A hub that lists its miners at half their part is caught by rule 6 (F1),
/// and only by it: rule 5 leaves what the coinbase paid to rule 6.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_short_payee_lists() {
    run(Link::NodeIpc, Cheat::ShortList, Ident::Npub).await;
}

/// A hub that credits a miner who does not exist dilutes every real one, and
/// its hub-shares are too few for the work it credited: rule 7 (F2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_phantom_miners() {
    run(Link::NodeIpc, Cheat::PhantomMiner, Ident::Npub).await;
}

const TOKEN: &str = "test-token";

async fn run(link: Link, cheat: Cheat, ident: Ident) {
    let short_list = cheat == Cheat::ShortList;
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 256.0), 2));
    let pool_script = harness::devnet::p2wpkh_for(b"upstream pool");
    let stats = Arc::new(Mutex::new(PoolStats::default()));
    let sharechain = pool_sim::Sharechain::new(pool_script.clone(), 3);
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pl.local_addr().unwrap().to_string();
    let pool = match link {
        Link::Stratum => tokio::spawn(pool_sim::serve(
            pl,
            chain.clone(),
            sharechain.clone(),
            1.0 / 2048.0,
            stats.clone(),
        )),
        Link::NodeIpc => tokio::spawn(pool_sim::serve_ipc(
            pl,
            chain.clone(),
            sharechain.clone(),
            1.0 / 2048.0,
            stats.clone(),
            TOKEN.into(),
        )),
    };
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
    match link {
        Link::Stratum => cfg.sidecar.stratum_url = Some(pool_addr.clone()),
        Link::NodeIpc => {
            cfg.sidecar.node_url = Some(pool_addr.clone());
            cfg.sidecar.node_token = Some(TOKEN.into());
        }
    }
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
    match link {
        Link::Stratum => tokio::spawn(upstream::run(
            engine.clone(),
            tx.clone(),
            upstream::UpstreamCfg {
                url: pool_addr,
                user: hub_user.clone(),
                password: "x".into(),
            },
        )),
        Link::NodeIpc => tokio::spawn(node_link::run(
            engine.clone(),
            tx.clone(),
            node_link::NodeLinkCfg {
                url: pool_addr,
                token: TOKEN.into(),
                payout_address: hub_user.clone(),
            },
        )),
    };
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
        rx,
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

    // Upstream accepted forwarded hub-shares and found blocks paying the pool.
    // Four of these runs share the machine, each with its own CPU miner.
    let deadline = std::time::Instant::now() + Duration::from_secs(240);
    loop {
        let (acc, blocks) = {
            let s = stats.lock().unwrap();
            let rooted = s
                .block_signatures
                .iter()
                .filter(|x| x.as_slice() != pool_sim::DEFAULT_SIGNATURE)
                .count();
            (s.accepted.len(), rooted)
        };
        let acked = engine
            .lock()
            .unwrap()
            .state
            .hub_shares
            .iter()
            .filter(|r| r.accepted == Some(true))
            .count();
        // Enough rooted blocks that some predate the hub's live job set, so the
        // retention run below has their snapshots to prune if nothing references them.
        let paid = engine.lock().unwrap().metrics.upstream_window_payouts;
        if acc >= 5 && blocks >= 6 && acked >= 5 && paid >= 4 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "upstream accepted {acc} shares and {blocks} blocks; hub saw {acked} acks, paid {paid} windows; alerts {:?}",
            engine.lock().unwrap().alerts
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    {
        let s = stats.lock().unwrap();
        assert!(s.accepted.iter().all(|(u, _)| u == &hub_user));
        assert_eq!(s.rejected, 0, "upstream rejected forwarded shares");
        let mut e = engine.lock().unwrap();
        // Run the retention jobs: snapshots behind accepted hub-shares must survive
        // them, or the hub could not serve the roots its coinbases committed.
        let now = hubledger::util::now_ms();
        for day in 1..=3u64 {
            e.run_retention(now + day * 86_400_000);
        }
        assert!(
            e.metrics.snapshots_pruned > 0,
            "retention pruned nothing, so the check below proves nothing"
        );
        assert!(e.upstream_live);
        assert!(e.metrics.upstream_jobs > 0);
        if link == Link::NodeIpc {
            // The node sends no work before it has the hub's root, so the hub
            // never holds a job waiting for one.
            assert_eq!(e.metrics.upstream_held_jobs, 0);
            assert_eq!(e.metrics.upstream_uncommitted_jobs, 0);
        }
        // Every share the upstream accepted is one the hub forwarded and recorded.
        for (_, h) in &s.accepted {
            assert!(
                e.state.hub_shares.iter().any(|r| &r.share_hash == h),
                "upstream share {} unknown to the hub",
                h.short()
            );
        }
        // Blocks were built from the upstream's coinbase, not the hub's: the
        // window pays the hub, the sim's other payee and, through the hub's
        // payee lists, the hub's miner, with no hub tag.
        let blocks = chain.blocks();
        let other = hubledger::btc::address_to_script(&pool_sim::other_address(), None).unwrap();
        for b in &s.blocks {
            let blk = blocks.iter().find(|x| &x.hash == b).unwrap();
            assert!(blk.coinbase_outputs.iter().all(|o| o.script == hub_script
                || o.script == other
                || o.script == pool_script
                || (link == Link::NodeIpc && o.script == miner_script)));
        }
        // ADR-005 step 3: every matured block that paid the hub was split across
        // hub-shares it knows, the parts summing to what the coinbase paid
        // through the hub (its output, plus the miner's output its lists paid),
        // and each part credited the miners of the snapshot its hub-share
        // committed that the coinbase did not pay (TDR 05 §4).
        assert_eq!(e.metrics.upstream_unattributed_sats, 0);
        let mut credited_blocks = 0;
        let mut listed_blocks = 0;
        assert!(e.state.window_payouts.len() >= 3);
        for w in &e.state.window_payouts {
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
                w.shares.iter().map(|p| p.sats).sum::<u64>(),
                hub_out + miner_out
            );
            listed_blocks += (miner_out > 0) as usize;
            for p in &w.shares {
                let r = e
                    .state
                    .hub_shares
                    .iter()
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
                w.shares
            );
            credited_blocks += (credited > 0) as usize;
        }
        match link {
            Link::Stratum => assert!(
                credited_blocks >= 2,
                "only {credited_blocks} payouts credited miners"
            ),
            // TDR 05: the hub's lists pay its miner in the coinbase.
            Link::NodeIpc => assert!(
                listed_blocks >= 2,
                "only {listed_blocks} coinbases paid the miner from a payee list"
            ),
        }
        // ADR-005 step 2: the hub set its root as the session's pool signature,
        // and blocks mined after that carry "HBR1" || the hub_ledger_root of a
        // snapshot the hub serves.
        assert_eq!(e.upstream_roots_supported, Some(true));
        assert!(!s.signatures.is_empty());
        let mut committed = 0;
        for sig in &s.block_signatures {
            if sig.as_slice() == pool_sim::DEFAULT_SIGNATURE {
                continue;
            }
            assert_eq!(&sig[..4], hub_api::engine::ROOT_TAG);
            let root = &sig[4..];
            let served = (0..e.state.next_snapshot_seq).any(|seq| {
                e.ledger_body(seq).is_ok_and(|b| {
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
        let seq = *e.state.snapshots.keys().next_back().unwrap();
        let snap = &e.state.snapshots[&seq];
        let list = e.payee_list(seq).unwrap();
        let leaf = snap
            .leaves
            .iter()
            .find(|l| l.payout_script == miner_script)
            .expect("the bound miner has a leaf");
        assert_eq!(leaf.miner_npub, miner_id);
        if ident == Ident::Address {
            // Bound at authorize, by the username alone.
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
        assert!(e.metrics.receipts_issued >= e.state.hub_shares.len() as u64);
        assert_eq!(e.metrics.receipts_issued, e.metrics.shares_accepted);
    }

    // The miner's auditor, from the chain, the node's API and the hub's signed
    // answers: every hub share in each paid window proves the root of the
    // snapshot that paid it, and the miner was paid what those snapshots owe.
    let report = {
        let (chain, node_api, miner, miner_script) = (
            chain.clone(),
            node_api.clone(),
            miner.clone(),
            miner_script.clone(),
        );
        let accepted = mstats.accepted.load(Ordering::Relaxed);
        let miner_user = miner_user.clone();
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
            let src = auditor::NodeSources::new(hub_api_url, chain, Some(miner_script.clone()), 0)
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
                    accepted_shares: Some(accepted),
                    grace_blocks: 0,
                    credit_tolerance_ppm: 0,
                    chain: "regtest".into(),
                },
                &src,
            )
        })
        .await
        .unwrap()
        .unwrap()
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
    assert!(report.ok(), "audit failed: {:?}", report.failures);
    for rule in [3u8, 5] {
        assert_eq!(report.rules[&rule], auditor::Status::Pass, "rule {rule}");
    }
    let listed = match link {
        Link::Stratum => auditor::Status::NotApplicable,
        Link::NodeIpc => auditor::Status::Pass,
    };
    assert_eq!(report.rules[&6], listed, "rule 6");
    assert!(report.blocks_checked > 0 && report.snapshots_checked > 0);

    // Upstream gone: the hub falls back to standalone jobs and keeps serving.
    pool.abort();
    let before = engine.lock().unwrap().metrics.blocks_found;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let (live, fallback, found) = {
            let e = engine.lock().unwrap();
            (
                e.upstream_live,
                e.standalone_fallback,
                e.metrics.blocks_found,
            )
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
