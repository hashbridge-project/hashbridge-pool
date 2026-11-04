//! The hub's link to its node when the node misbehaves in the ways a network or a sync
//! makes it: holding back work, falling silent, or delivering frames in pieces.

use fed_sidecar::p2pool::{window, NodeShare, ShareIndex, WindowParams};
use harness::chain::SimChain;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use hub_api::p2pool_api::{NodeApi, REORG_DEPTH};
use hub_api::{api, fedwatch, node_link, stratum, Engine};
use hubledger::Key32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOKEN: &str = "test-token";

/// A hub on a node that may hold back work or fall silent, with one CPU miner.
struct LinkedHub {
    chain: Arc<SimChain>,
    engine: Arc<Mutex<Engine>>,
    stats: Arc<Mutex<PoolStats>>,
    stop: Arc<AtomicBool>,
    miner: Arc<hb_miner::client::MinerStats>,
}

async fn linked_hub(hold_work: bool, silence_limit: Duration) -> LinkedHub {
    // Easy enough that one CPU thread on a busy machine finds blocks in seconds.
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 4096.0), 2));
    let stats = Arc::new(Mutex::new(PoolStats {
        hold_work,
        ..Default::default()
    }));
    let sharechain = pool_sim::Sharechain::new(harness::devnet::p2wpkh_for(b"join pool"), 3);
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_ipc(
        pl,
        chain.clone(),
        sharechain,
        1.0 / 8192.0,
        stats.clone(),
        TOKEN.into(),
    ));
    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_stratum = sl.local_addr().unwrap().to_string();
    cfg.stratum[0].listen = hub_stratum.clone();
    cfg.stratum[0].start_difficulty = 1.0 / 65536.0;
    cfg.stratum[0].min_difficulty = 1.0 / 65536.0;
    cfg.stratum[0].max_difficulty = 1.0 / 65536.0;
    cfg.sidecar.node_url = Some(pool_addr.clone());
    cfg.sidecar.node_token = Some(TOKEN.into());
    cfg.validate().unwrap();
    let key = cfg.hub_key().unwrap();
    let hub_script = cfg.payout_script().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::new(cfg.clone(), key, chain.clone(), None, None).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    tokio::spawn(node_link::run_with_limit(
        engine.clone(),
        tx.clone(),
        node_link::NodeLinkCfg {
            url: pool_addr,
            token: TOKEN.into(),
            payout_address: pool_sim::address_for(&hub_script),
        },
        silence_limit,
    ));
    tokio::spawn(stratum::run_driver(engine.clone(), tx, 100));
    let (_up_tx, up_rx) = tokio::sync::watch::channel(None);
    let feeds = stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx);
    tokio::spawn(stratum::serve(
        engine.clone(),
        sl,
        cfg.stratum[0].clone(),
        feeds,
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let mcfg = hb_miner::client::MinerConfig {
        url: hub_stratum,
        user: format!(
            "{}.cpu0",
            pool_sim::address_for(&harness::devnet::p2wpkh_for(b"join miner"))
        ),
        password: "x".into(),
        threads: 1,
    };
    let miner = {
        let s = Arc::new(hb_miner::client::MinerStats::default());
        let (stop, stats) = (stop.clone(), s.clone());
        std::thread::spawn(move || hb_miner::client::mine_forever(&mcfg, stop, stats));
        s
    };
    LinkedHub {
        chain,
        engine,
        stats,
        stop,
        miner,
    }
}

async fn until(what: &str, ok: impl Fn() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(60);
    while !ok() {
        assert!(std::time::Instant::now() < end, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A node that is still syncing its share chain sends no work. The hub keeps its
/// miners on real standalone jobs, on the current tip, and moves to the node's
/// work when it comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joining_hub_mines_standalone_until_its_node_has_work() {
    let h = linked_hub(true, Duration::from_secs(60)).await;

    // Linked and held: the node has sent nothing, and the tip keeps moving under
    // standalone jobs, which is the proof that they are not stale.
    until("the node link", || h.engine.lock().unwrap().node_live).await;
    let start = h.chain.height();
    until(
        "blocks on standalone jobs while the node holds work",
        || h.chain.height() >= start + 3,
    )
    .await;
    {
        let e = h.engine.lock().unwrap();
        assert_eq!(e.hub_body()["mode"], "standalone");
        assert!(e.standalone_fallback);
        assert!(e.metrics_text().contains("hb_node_jobs_total 0"));
    }
    assert!(h.miner.accepted.load(Ordering::Relaxed) > 0);

    // The chain has synced: the hub moves to the node's work and says so.
    h.stats.lock().unwrap().hold_work = false;
    until("the node's work", || {
        !h.engine.lock().unwrap().standalone_fallback
    })
    .await;
    assert_eq!(h.engine.lock().unwrap().hub_body()["mode"], "federated");
    h.stop.store(true, Ordering::Relaxed);
}

/// A dead TCP path says nothing to either end, and the kernel takes up to half an hour
/// to notice. The hub must not leave its miners earning receipts for shares that reach
/// no one: a node that stops answering is treated as gone. When it answers again, the
/// new link takes the hub back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_gone_silent_is_treated_as_gone() {
    let h = linked_hub(false, Duration::from_secs(3)).await;
    until("the node's work", || {
        let e = h.engine.lock().unwrap();
        e.node_live && !e.standalone_fallback && e.metrics.node_jobs > 0
    })
    .await;
    assert_eq!(h.engine.lock().unwrap().hub_body()["mode"], "federated");

    h.stats.lock().unwrap().silent = true;
    until("the hub to give up on a silent node", || {
        h.engine.lock().unwrap().standalone_fallback
    })
    .await;
    assert_eq!(h.engine.lock().unwrap().hub_body()["mode"], "standalone");
    // The miner is on real work again: the tip moves under standalone jobs.
    let start = h.chain.height();
    until("blocks after the fallback", || {
        h.chain.height() >= start + 2
    })
    .await;

    h.stats.lock().unwrap().silent = false;
    until("the link to come back", || {
        !h.engine.lock().unwrap().standalone_fallback
    })
    .await;
    assert_eq!(h.engine.lock().unwrap().hub_body()["mode"], "federated");
    h.stop.store(true, Ordering::Relaxed);
}

/// A frame split across packets must arrive whole, however many timer ticks pass in
/// between: the hub lost its place in the stream this way under real latency, and
/// read a frame's text as a length (lab, 2026-11-03).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_split_across_packets_does_not_end_the_link() {
    let h = linked_hub(false, Duration::from_secs(60)).await;
    until("the node's work", || {
        h.engine.lock().unwrap().metrics.node_jobs > 0
    })
    .await;
    h.stats.lock().unwrap().split_frames = true;
    let before = h.engine.lock().unwrap().metrics.node_jobs;
    until("work in pieces", || {
        h.engine.lock().unwrap().metrics.node_jobs >= before + 5
    })
    .await;
    let e = h.engine.lock().unwrap();
    let alerts = e.health_body()["alerts"].to_string();
    assert!(!alerts.contains("node lost"), "{alerts}");
    assert!(e.node_live && !e.standalone_fallback);
    h.stop.store(true, Ordering::Relaxed);
}

/// A partition heals and the share chain reorganises deeper than a hub's sync overlaps.
/// The replacing shares must all be indexed: one hole fails every later window, and the
/// hub stops crediting federated blocks until it restarts (lab, 2026-11-03).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reorg_deeper_than_the_overlap_leaves_no_hole_in_the_index() {
    let sharechain = pool_sim::Sharechain::new(harness::devnet::p2wpkh_for(b"reorg"), 0);
    {
        let mut c = sharechain.lock().unwrap();
        for n in 0..60 {
            c.extend(n);
        }
    }
    let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_api = nl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_api(nl, sharechain.clone()));

    let chain = sharechain.clone();
    tokio::task::spawn_blocking(move || {
        let mut api = NodeApi::new(&node_api, None, None, "regtest");
        let mut index = ShareIndex::default();
        let synced = api.sync(&mut index, None, 0).unwrap();
        assert_eq!(synced, Some(59));

        // Far below the overlap, onto a longer branch.
        let deep = REORG_DEPTH as usize * 4;
        {
            let mut c = chain.lock().unwrap();
            c.rewind(deep);
            for n in 0..(deep as u32 + 5) {
                c.extend(1_000_000 + n);
            }
        }
        let tip = api.sync(&mut index, synced, 0).unwrap().unwrap();
        assert_eq!(tip, 64);

        // The whole window under the new tip, with nothing missing.
        let top = api.confirmed(tip, 1).unwrap().pop().unwrap();
        let paying = NodeShare {
            hash: Key32::default(),
            prev: top.hash,
            height: top.height + 1,
            bits: 0,
            payee: vec![],
            payees: vec![],
            uncles: vec![],
            btc_hash: Key32::default(),
            time: 0,
        };
        let p = WindowParams {
            maturity_skip: 1,
            window_shares: 1_000,
        };
        let walked = window(&index, &paying, "regtest", p).unwrap();
        assert_eq!(walked.len(), 65);
    })
    .await
    .unwrap();
}

/// When hashrate far outruns the share chain the node refuses most hub-shares, and a
/// snapshot may have only refused ones. Their proofs still count for rule 7: its work
/// was done, and a hub that did it must not be accused of crediting work it can't show
/// (lab, 2026-11-03: an S21 on the share floor, nine hub-shares in ten refused).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_hub_shares_on_snapshots_the_chain_never_saw_count_for_rule_7() {
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 4096.0), 2));
    let stats = Arc::new(Mutex::new(PoolStats::default()));
    let sharechain = pool_sim::Sharechain::new(harness::devnet::p2wpkh_for(b"rule 7 pool"), 0);
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_ipc(
        pl,
        chain.clone(),
        sharechain.clone(),
        1.0 / 8192.0,
        stats.clone(),
        TOKEN.into(),
    ));
    let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_api = nl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_api(nl, sharechain.clone()));

    // A short refresh, so that a stretch of refusals spans many snapshots.
    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_stratum = sl.local_addr().unwrap().to_string();
    cfg.stratum[0].listen = hub_stratum.clone();
    cfg.stratum[0].start_difficulty = 1.0 / 65536.0;
    cfg.stratum[0].min_difficulty = 1.0 / 65536.0;
    cfg.stratum[0].max_difficulty = 1.0 / 65536.0;
    cfg.sidecar.node_url = Some(pool_addr.clone());
    cfg.sidecar.node_token = Some(TOKEN.into());
    cfg.validate().unwrap();
    cfg.wallet.coinbase_maturity = 2;
    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
    let hub_script = cfg.payout_script().unwrap();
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
            payout_address: pool_sim::address_for(&hub_script),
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
    let (_up_tx, up_rx) = tokio::sync::watch::channel(None);
    let feeds = stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx);
    tokio::spawn(stratum::serve(
        engine.clone(),
        sl,
        cfg.stratum[0].clone(),
        feeds,
    ));
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_api_url = format!("http://{}", al.local_addr().unwrap());
    tokio::spawn(api::serve(engine.clone(), al));

    let script = harness::devnet::p2wpkh_for(b"rule 7 miner");
    let stop = Arc::new(AtomicBool::new(false));
    let mcfg = hb_miner::client::MinerConfig {
        url: hub_stratum,
        user: format!("{}.cpu0", pool_sim::address_for(&script)),
        password: "x".into(),
        threads: 2,
    };
    {
        let (stop, s) = (
            stop.clone(),
            Arc::new(hb_miner::client::MinerStats::default()),
        );
        std::thread::spawn(move || hb_miner::client::mine_forever(&mcfg, stop, s));
    }

    let acks = |accepted: bool| {
        let e = engine.lock().unwrap();
        e.state
            .hub_shares
            .iter()
            .filter(|r| r.accepted == Some(accepted))
            .count()
    };
    async fn wait_until(what: &str, ok: impl Fn() -> bool) {
        let end = std::time::Instant::now() + Duration::from_secs(240);
        while !ok() {
            assert!(std::time::Instant::now() < end, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    // Some on the chain, a long stretch refused across many snapshots, some on the chain.
    wait_until("shares on the chain", || acks(true) >= 4).await;
    stats.lock().unwrap().refuse_shares = true;
    wait_until("a stretch of refused shares", || acks(false) >= 300).await;
    stats.lock().unwrap().refuse_shares = false;
    let accepted = acks(true);
    // Enough that later blocks' windows, which skip the newest shares, reach past it.
    wait_until("shares on the chain again", || acks(true) >= accepted + 16).await;
    stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;

    let report = tokio::task::spawn_blocking(move || {
        let src = auditor::NodeSources::new(hub_api_url, chain, Some(script.clone()), 0)
            .with_p2pool(
                NodeApi::new(&node_api, None, None, "regtest"),
                pool_sim::SIM_PARAMS,
            );
        auditor::audit(
            &auditor::AuditConfig {
                miner_npub: hubledger::keys::address_miner_id(&script),
                miner_key: None,
                hub_npub,
                expected_script: Some(script),
                donation_bps: None,
                accepted_shares: None,
                grace_blocks: 1_000_000,
                credit_tolerance_ppm: 0,
                chain: "regtest".into(),
                path: hubledger::types::Path::Federation,
                known_terms: vec![],
                split: None,
            },
            &src,
        )
        .unwrap()
    })
    .await
    .unwrap();
    let on_rule_7: Vec<_> = report.failures.iter().filter(|f| f.rule == 7).collect();
    assert!(on_rule_7.is_empty(), "{on_rule_7:?}");
    assert_eq!(
        report.rules.get(&7).map(|s| format!("{s:?}")),
        Some("Pass".to_string()),
        "rule 7 did not judge"
    );
}
