//! The hub's link to its node when the node misbehaves in the ways a network or a sync
//! makes it: holding back work, falling silent, or delivering frames in pieces.

use fed_sidecar::p2pool::{window, NodeShare, ShareIndex, WindowParams};
use harness::chain::SimChain;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use hub_api::config::CheatFlags;
use hub_api::p2pool_api::{NodeApi, REORG_DEPTH};
use hub_api::{api, fedwatch, node_health, node_link, stratum, Engine};
use hubledger::util::Clock;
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
    linked_hub_on(hold_work, silence_limit, None).await
}

async fn linked_hub_on(
    hold_work: bool,
    silence_limit: Duration,
    params_file: Option<String>,
) -> LinkedHub {
    let limits = (silence_limit, Duration::from_secs(90));
    linked_hub_within(hold_work, limits, params_file).await
}

/// A [`linked_hub_on`] with the silence it allows its node, and the time for a share's answer.
async fn linked_hub_within(
    hold_work: bool,
    (silence_limit, answer_limit): (Duration, Duration),
    params_file: Option<String>,
) -> LinkedHub {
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
    cfg.network.params_file = params_file;
    cfg.validate().unwrap();
    let key = cfg.hub_key().unwrap();
    let hub_script = cfg.payout_script().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::new(cfg.clone(), key, chain.clone(), None, None).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    tokio::spawn(node_link::run_with_limits(
        engine.clone(),
        tx.clone(),
        node_link::NodeLinkCfg {
            url: pool_addr,
            token: TOKEN.into(),
            payout_address: pool_sim::address_for(&hub_script),
        },
        silence_limit,
        answer_limit,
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
    // A share on node work takes no ntime before the work's: Bitcoin takes
    // no block before the node's template's mintime, which that is above.
    {
        use hub_api::engine::{SubmitError, SubmitParams};
        let mut e = h.engine.lock().unwrap();
        let job = e.current_job().cloned().unwrap();
        assert!(job.node.is_some());
        let p = SubmitParams {
            extranonce1: vec![0; 4],
            extranonce2: vec![0; 4],
            job_id: job.job_id,
            ntime: job.template.curtime - 1,
            nonce: 0,
            version: job.template.version,
            target: hubledger::target::target_from_difficulty(1.0 / 65536.0),
        };
        assert_eq!(
            e.submit(Key32([7; 32]), "probe", &p).unwrap_err(),
            SubmitError::Invalid("ntime out of range".into())
        );
    }
    h.stop.store(true, Ordering::Relaxed);
}

/// A block can lose a race after its node accepted it. Its coinbase is then gone, and if the
/// hub paid for it at maturity all the same, it would pay from what it owes others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standalone_block_that_left_the_chain_pays_nothing() {
    let h = linked_hub(true, Duration::from_secs(60)).await;
    let rows = || {
        let e = h.engine.lock().unwrap();
        e.state
            .standalone_blocks
            .iter()
            .map(|b| (b.block_hash, b.height))
            .collect::<Vec<_>>()
    };
    until("standalone blocks", || rows().len() >= 3).await;
    h.stop.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let all = rows();
    let (block, height) = *all.last().unwrap();
    let (older, _) = all[0];

    // The rest of the network's chain wins from that block up, and goes past its maturity.
    let maturity = h.engine.lock().unwrap().cfg.wallet.coinbase_maturity;
    let depth = h.chain.height() - height + 1;
    h.chain.reorg(depth);
    h.chain.advance(depth + maturity + 1);

    until("the block before it to be paid", || {
        h.engine.lock().unwrap().window_paid(&older)
    })
    .await;
    until("the lost block to be settled", || {
        let e = h.engine.lock().unwrap();
        e.state
            .standalone_blocks
            .iter()
            .all(|b| b.paid || b.block_hash != block)
    })
    .await;
    let e = h.engine.lock().unwrap();
    assert!(!e.window_paid(&block), "a block off the chain was paid for");
    assert!(
        e.alerts.iter().any(|a| a.contains("left the chain")),
        "{:?}",
        e.alerts
    );
}

/// A pruned node no longer holds a standalone block by the time it matures. Its header, which
/// the node keeps, says whether it is still on the chain, and it is paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standalone_block_is_paid_on_a_pruned_node() {
    let h = linked_hub(true, Duration::from_secs(60)).await;
    let blocks = || blocks_of(&h.engine.lock().unwrap());
    until("standalone blocks", || blocks().len() >= 2).await;
    h.stop.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        blocks().iter().any(|(_, paid)| !paid),
        "every block was paid before the node pruned"
    );
    // From now on the node keeps its newest block only, and the rest mature.
    h.chain.prune_keeping(1);
    let maturity = h.engine.lock().unwrap().cfg.wallet.coinbase_maturity;
    h.chain.advance(maturity + 1);
    until("every standalone block paid", || {
        blocks().iter().all(|(_, paid)| *paid)
    })
    .await;
    let e = h.engine.lock().unwrap();
    for (block, _) in blocks_of(&e) {
        assert!(e.window_paid(&block), "block {} not paid", block.short());
    }
}

fn blocks_of(e: &Engine) -> Vec<(Key32, bool)> {
    e.state
        .standalone_blocks
        .iter()
        .map(|b| (b.block_hash, b.paid))
        .collect()
}

/// A parameter file for this test's chain, whose node reports a genesis of all zeros.
fn params_file(name: &str, genesis: &str) -> (String, fed_sidecar::network::NetworkParams) {
    let text = include_str!("../../../networks/signet.toml")
        .replace("chain = \"signet\"", "chain = \"regtest\"")
        .replacen(
            "genesis_share_hash = \"e8c85565a9e955390bab5a2ce462c4c0a322d821c3ad0e1ade393e9c85896703\"",
            &format!("genesis_share_hash = \"{genesis}\""),
            1,
        );
    let p = fed_sidecar::network::NetworkParams::parse(&text).unwrap();
    let path = std::env::temp_dir().join(format!("hb-{name}-{}.toml", std::process::id()));
    std::fs::write(&path, text).unwrap();
    (path.to_str().unwrap().to_string(), p)
}

/// Its node may be on another network's share chain, built with another start time or
/// floor. Whatever work it offers, hub-shares there would pay this hub's miners nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_on_another_share_chain_is_refused() {
    let (file, _) = params_file("wrong-genesis", &"11".repeat(32));
    let h = linked_hub_on(false, Duration::from_secs(60), Some(file)).await;
    let start = h.chain.height();
    until("blocks on standalone jobs", || {
        h.chain.height() >= start + 3
    })
    .await;
    {
        let e = h.engine.lock().unwrap();
        assert!(!e.node_live, "the link came up on the wrong chain");
        let hub = e.hub_body();
        assert_eq!(hub["mode"], "standalone");
        assert_eq!(hub["genesis_share_hash"], "11".repeat(32));
    }
    h.stop.store(true, Ordering::Relaxed);
}

/// On the right chain the link comes up, and the hub publishes the federation's id. A
/// node on another Bitcoin network is refused whatever the file says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_on_the_federations_share_chain_is_used() {
    let (file, params) = params_file("right-genesis", &"00".repeat(32));
    let h = linked_hub_on(false, Duration::from_secs(60), Some(file)).await;
    until("the node's work", || {
        let e = h.engine.lock().unwrap();
        e.node_live && !e.standalone_fallback
    })
    .await;
    let mut e = h.engine.lock().unwrap();
    let hub = e.hub_body();
    assert_eq!(hub["mode"], "federated");
    assert_eq!(hub["federation_id"], params.federation_id());
    assert_eq!(hub["genesis_share_hash"], "00".repeat(32));
    assert_eq!(
        e.network_body().unwrap()["federation_id"],
        params.federation_id()
    );
    assert!(e
        .check_node_chain("bitcoin", &"00".repeat(32), &Default::default())
        .is_err());
    drop(e);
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

/// Peers name their miners as they like: a legacy address, another network's. The hub
/// reads each to its script, as the node's windows do. A payee it cannot read at all
/// refuses the windows holding that share, and only those: the sync goes on, and so
/// does every other block's attribution (review F-C1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payee_the_hub_cannot_read_refuses_only_its_windows() {
    let sharechain = pool_sim::Sharechain::new(harness::devnet::p2wpkh_for(b"payees"), 0);
    // Mainnet P2PKH and P2SH on a regtest chain, then a payee no node could name.
    let legacy = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    let p2sh_script = [&[0xa9u8, 0x14][..], &[5; 20][..], &[0x87][..]].concat();
    let p2sh = hubledger::btc::script_to_address(&p2sh_script, "mainnet").unwrap();
    {
        let mut c = sharechain.lock().unwrap();
        for n in 0..10 {
            c.extend(n);
        }
        c.extend_paying(10, legacy);
        c.extend_paying(11, &p2sh);
        for n in 12..20 {
            c.extend(n);
        }
        c.extend_paying(20, "not an address");
        for n in 21..30 {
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
        assert_eq!(api.sync(&mut index, None, 0).unwrap(), Some(29));
        let at = |h: u32| chain.lock().unwrap().at(h).cloned().unwrap();
        let read = |h: u32| index.get(&at(h).hash).cloned().unwrap();
        assert_eq!(
            read(10).payee,
            hubledger::btc::any_address_to_script(legacy).unwrap()
        );
        assert_eq!(read(11).payee, p2sh_script);
        assert!(read(20).payee.is_empty(), "unreadable, and marked so");

        let paying_on = |tip: u32| NodeShare {
            hash: Key32::default(),
            prev: at(tip).hash,
            height: tip + 1,
            bits: 0,
            payee: vec![],
            payees: vec![],
            uncles: vec![],
            btc_hash: Key32::default(),
            time: 0,
        };
        let p = WindowParams {
            maturity_skip: 1,
            window_shares: 8,
        };
        // Below the unreadable share, with the legacy payees in it: read, and named
        // by the payout rule.
        let below = window(&index, &paying_on(17), "regtest", p).unwrap();
        assert!(below.iter().any(|w| w.0.script[0] == 0x76));
        assert!(below.iter().any(|w| w.0.script == p2sh_script));
        let shares: Vec<_> = below.into_iter().map(|w| w.0).collect();
        assert!(fed_sidecar::payout::compute(&shares, 312_500_000, None, None, "regtest").is_ok());
        // A window holding it is refused by name; one above it is not.
        let err = window(&index, &paying_on(24), "regtest", p).unwrap_err();
        assert_eq!(
            err,
            fed_sidecar::p2pool::AttributionError::Unreadable(at(20).hash)
        );
        assert!(window(&index, &paying_on(29), "regtest", p).is_ok());
    })
    .await
    .unwrap();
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

/// A hub on a node whose share chain and read API a test can reach, its block watcher
/// running and one CPU miner on it.
struct AuditedHub {
    chain: Arc<SimChain>,
    stats: Arc<Mutex<PoolStats>>,
    sharechain: Arc<Mutex<pool_sim::Sharechain>>,
    engine: Arc<Mutex<Engine>>,
    hub_api_url: String,
    node_api: String,
    hub_npub: Key32,
    script: Vec<u8>,
    stop: Arc<AtomicBool>,
    fedwatch: Mutex<tokio::task::JoinHandle<()>>,
}

fn fedwatch_cfg(node_api: &str) -> fedwatch::FedWatchCfg {
    fedwatch::FedWatchCfg {
        api_url: node_api.to_string(),
        api_user: None,
        api_password: None,
        params: pool_sim::SIM_PARAMS,
        poll_ms: 200,
    }
}

/// `others`: shares another hub mined before this one starts. `maturity`: how long a block
/// waits to be paid.
async fn audited_hub(others: u32, maturity: u32) -> AuditedHub {
    audited_hub_silenced(
        others,
        maturity,
        Duration::from_secs(90),
        CheatFlags::default(),
    )
    .await
}

/// [`audited_hub`], giving up on a silent node after `silence_limit`, with `cheats`. Its
/// health poll runs too.
async fn audited_hub_silenced(
    others: u32,
    maturity: u32,
    silence_limit: Duration,
    cheats: CheatFlags,
) -> AuditedHub {
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 4096.0), 2));
    let stats = Arc::new(Mutex::new(PoolStats::default()));
    let sharechain = pool_sim::Sharechain::new(harness::devnet::p2wpkh_for(b"rule 7 pool"), 0);
    for n in 0..others {
        sharechain.lock().unwrap().extend(n);
    }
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
    cfg.sidecar.api_url = Some(node_api.clone());
    cfg.validate().unwrap();
    cfg.wallet.coinbase_maturity = maturity;
    cfg.cheats = cheats;
    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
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
    let watch = tokio::spawn(fedwatch::run(engine.clone(), fedwatch_cfg(&node_api)));
    tokio::spawn(node_health::run(engine.clone(), fedwatch_cfg(&node_api)));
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
    AuditedHub {
        chain,
        stats,
        sharechain,
        engine,
        hub_api_url,
        node_api,
        hub_npub,
        script,
        stop,
        fedwatch: Mutex::new(watch),
    }
}

impl AuditedHub {
    /// The block watcher stops, as when the hub does, and a new one starts on an index of
    /// its own.
    fn restart_fedwatch(&self) {
        let mut w = self.fedwatch.lock().unwrap();
        w.abort();
        *w = tokio::spawn(fedwatch::run(
            self.engine.clone(),
            fedwatch_cfg(&self.node_api),
        ));
    }
}

/// What the audit read, of a chain that counts its blocks.
#[derive(Default)]
struct AuditReads {
    blocks: u64,
    proof_requests: u64,
}

struct CountingChain {
    chain: Arc<SimChain>,
    block_reads: Arc<std::sync::atomic::AtomicU64>,
}

impl auditor::node::BlockReader for CountingChain {
    fn tip(&self) -> anyhow::Result<u32> {
        auditor::node::BlockReader::tip(&self.chain)
    }
    fn block_hash(&self, height: u32) -> anyhow::Result<Key32> {
        auditor::node::BlockReader::block_hash(&self.chain, height)
    }
    fn block_txs(&self, hash: &Key32) -> anyhow::Result<Vec<hubledger::btc::BlockTx>> {
        self.block_reads.fetch_add(1, Ordering::Relaxed);
        auditor::node::BlockReader::block_txs(&self.chain, hash)
    }
    fn header_facts(&self, height: u32) -> anyhow::Result<hubledger::fpps::BlockFacts> {
        auditor::node::BlockReader::header_facts(&self.chain, height)
    }
}

impl AuditedHub {
    /// Rule 5 waits a million blocks: for a test of the other rules.
    async fn audit(&self) -> auditor::Report {
        self.audit_keeping(None, Clock::default(), 1_000_000)
            .await
            .0
    }

    async fn audit_keeping(
        &self,
        state_file: Option<String>,
        clock: Clock,
        grace_blocks: u32,
    ) -> (auditor::Report, AuditReads) {
        let (hub_api_url, chain, script, node_api, hub_npub) = (
            self.hub_api_url.clone(),
            self.chain.clone(),
            self.script.clone(),
            self.node_api.clone(),
            self.hub_npub,
        );
        tokio::task::spawn_blocking(move || {
            let block_reads = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let reader = CountingChain {
                chain,
                block_reads: block_reads.clone(),
            };
            let src = auditor::NodeSources::new(hub_api_url, reader, Some(script.clone()), 0)
                .with_p2pool(
                    NodeApi::new(&node_api, None, None, "regtest"),
                    pool_sim::SIM_PARAMS,
                )
                .with_state_file(state_file)
                .with_clock(clock);
            let report = auditor::audit(
                &auditor::AuditConfig {
                    miner_npub: hubledger::keys::address_miner_id(&script),
                    miner_key: None,
                    hub_npub,
                    expected_script: Some(script),
                    donation_bps: None,
                    accepted_mode: Default::default(),
                    accepted_shares: None,
                    grace_blocks,
                    credit_tolerance_ppm: 0,
                    chain: "regtest".into(),
                    path: hubledger::types::Path::Federation,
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
            .unwrap();
            auditor::Sources::save_state(&src);
            let reads = AuditReads {
                blocks: block_reads.load(Ordering::Relaxed),
                proof_requests: src.proof_requests(),
            };
            (report, reads)
        })
        .await
        .unwrap()
    }
}

async fn wait_until(what: &str, ok: impl Fn() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(240);
    while !ok() {
        assert!(std::time::Instant::now() < end, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A block found on a branch that then lost: no share on the chain is it, and no tip on
/// the chain pays what its coinbase pays. It still paid the hub, so its miners must be
/// credited, and the auditor must get the same answer from the chain alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_on_a_branch_that_lost_is_still_credited_and_audited() {
    // Another hub's shares under this hub's, in a window too short to fill: each tip pays
    // the hub a larger part than the one before, so no tip's window matches another's.
    // Nothing matures before the branch is lost: a reorganisation that deep, past what a
    // hub has paid, is not what is under test.
    const MATURITY: u32 = 40;
    let h = audited_hub(6, MATURITY).await;
    wait_until("blocks and hub-shares", || {
        h.stats.lock().unwrap().blocks.len() >= 6
    })
    .await;
    h.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;

    let (block, earlier) = {
        let mut c = h.sharechain.lock().unwrap();
        let block = *h.stats.lock().unwrap().blocks.last().unwrap();
        let share = c.by_btc_hash(&block).unwrap().clone();
        let tip = c.len() as u32 - 1;
        assert!(
            (tip as usize) < pool_sim::SIM_PARAMS.window_shares as usize,
            "the window filled: a chain of {tip}"
        );
        // Deeper than the maturity skip under the block's own share: every window with
        // its newest shares goes.
        let keep = share.height - pool_sim::SIM_PARAMS.maturity_skip - 2;
        c.rewind((tip - keep) as usize);
        assert_eq!(c.len() as u32, keep + 1);
        let time = h
            .chain
            .blocks()
            .iter()
            .find(|b| Key32(b.hash.0) == block)
            .unwrap()
            .time;
        // The branch that won, past the block's time.
        for n in 0..12 {
            c.extend_at(2_000_000 + n, time + 100 + n);
        }
        let earlier: Vec<Key32> = (0..=keep)
            .rev()
            .filter_map(|height| c.at(height).map(|s| s.btc_hash))
            .collect();
        (block, earlier)
    };
    h.chain.advance(MATURITY + 1);

    wait_until("the block's payout", || {
        h.engine.lock().unwrap().window_paid(&block)
    })
    .await;
    {
        let e = h.engine.lock().unwrap();
        assert_eq!(e.metrics.node_unattributed_sats, 0);
        // All of it to one hub-share, which the chain still has.
        let shares: Vec<Key32> = e
            .store()
            .payout_shares(&block)
            .unwrap()
            .iter()
            .map(|s| s.share_hash)
            .collect();
        assert!(
            shares.len() == 1 && (shares[0] == block || earlier.contains(&shares[0])),
            "{shares:?}"
        );
    }

    // Paid, and mined in, so that the rule can see it.
    let miner = hubledger::keys::address_miner_id(&h.script);
    wait_until("the miner's payout", || {
        h.engine.lock().unwrap().state.balance(&miner) == 0
    })
    .await;
    h.chain.advance(1);
    let (report, _) = h.audit_keeping(None, Clock::default(), 0).await;
    assert_eq!(report.unexplained_blocks, 0, "{:?}", report.failures);
    for rule in [3, 5] {
        let failures: Vec<_> = report.failures.iter().filter(|f| f.rule == rule).collect();
        assert!(failures.is_empty(), "rule {rule}: {failures:?}");
    }
    assert!(report.blocks_checked > 0, "rule 5 read no block");
}

/// Hub-shares past `hub_share_days` are gone, and with them what the blocks of that time
/// paid can't be checked. The audit starts after them and says so, and the hub, which did
/// what it said it would, is not accused of hiding them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_audit_starts_where_the_hub_still_has_its_hub_shares() {
    const DAY_MS: u64 = 86_400_000;
    let h = audited_hub(0, 2).await;
    let blocks = || h.stats.lock().unwrap().blocks.len();
    // Retention keeps a hub-share that is a block, and here half of them are: waiting
    // for blocks alone left, once in some 256 runs, no other hub-share to prune.
    let not_blocks = || {
        let e = h.engine.lock().unwrap();
        e.hub_share_rows().iter().filter(|r| !r.block).count()
    };
    wait_until("the old blocks", || blocks() >= 8 && not_blocks() >= 4).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let split = hubledger::util::now_ms();
    tokio::time::sleep(Duration::from_secs(2)).await;
    // The hub prunes by when it sent a hub-share, the audit by the share's own time. With
    // blocks coming faster than one a second this chain's clock runs seconds ahead (a block
    // is at least a second after its parent), so a hub-share sent before the split can be
    // stamped after it. The audit's cutoff is therefore past every share the chain has by
    // now, which holds every one sent before the split; only a pruned share can be gone.
    let cutoff = {
        let c = h.sharechain.lock().unwrap();
        (0..c.len() as u32)
            .filter_map(|height| c.at(height))
            .map(|s| (u64::from(s.time) + 1) * 1000)
            .fold(split, u64::max)
    };
    let then = blocks();
    // More than a window of them, so that the last blocks pay only new hub-shares.
    wait_until("the new blocks", || {
        blocks() >= then + 2 * pool_sim::SIM_PARAMS.window_shares as usize
    })
    .await;
    h.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    h.chain.advance(3);
    let paid = |e: &Engine| e.state.window_payouts.len();
    let matured = paid(&h.engine.lock().unwrap());
    wait_until("the last blocks' payouts", || {
        paid(&h.engine.lock().unwrap()) > matured
    })
    .await;

    // 90 days after the split, by the hub's default: what came before it is gone, and
    // with receipts kept 90 days past maturity, so are the receipts from before it.
    {
        let mut e = h.engine.lock().unwrap();
        e.cfg.storage.receipts_days_after_maturity = 90;
        let rows = e.hub_share_rows();
        let before = rows.len() as u64;
        // If no old hub-share is prunable, say why: they were all blocks, or none was old.
        let old = rows.iter().filter(|r| r.sent_ms < split).count();
        let old_blocks = rows.iter().filter(|r| r.sent_ms < split && r.block).count();
        let first_ms = rows.iter().map(|r| r.sent_ms).min().unwrap_or(0) as i64;
        e.run_retention_to_end(split + 90 * DAY_MS);
        let pruned = e.metrics.hub_shares_pruned;
        assert!(
            pruned > 0,
            "{before} hub-shares, none old: {old} sent before the split, {old_blocks} of them \
             blocks, the first sent {} ms after it",
            first_ms - split as i64
        );
        assert_eq!(e.hub_share_rows().len() as u64, before - pruned);
        assert!(e.metrics.receipts_pruned > 0, "no receipt was pruned");
    }

    // An audit that does not know how long the hub keeps them accuses it of hiding them.
    let unaware = h.audit().await;
    assert!(
        unaware.failures.iter().any(|f| f.rule == 3),
        "no failure on rule 3 without the cutoff: the test proves nothing"
    );

    // Told the time, it leaves those blocks out. The hub's window is a day longer than the
    // cutoff's, for the prune's own pace, so the audit's clock is 89 days past the cutoff.
    let clock = Clock::starting_at(cutoff + 89 * DAY_MS);
    h.chain.advance(1);
    let (report, _) = h.audit_keeping(None, clock, 0).await;
    assert!(report.blocks_before_retention > 0);
    // The receipts left start past the pruned ones, more than a credit above nothing,
    // and the hub, which kept them as long as it said, is not accused over it.
    for rule in [1, 2, 3, 5, 7] {
        let failures: Vec<_> = report.failures.iter().filter(|f| f.rule == rule).collect();
        assert!(failures.is_empty(), "rule {rule}: {failures:?}");
    }
    assert_eq!(report.rules[&2], auditor::Status::Pass);
    assert!(report.blocks_checked > 0, "nothing was audited");
}

/// When hashrate far outruns the share chain the node refuses most hub-shares, and a
/// snapshot may have only refused ones. Their proofs still count for rule 7: its work
/// was done, and a hub that did it must not be accused of crediting work it can't show
/// (lab, 2026-11-03: an S21 on the share floor, nine hub-shares in ten refused).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_hub_shares_on_snapshots_the_chain_never_saw_count_for_rule_7() {
    let h = audited_hub(0, 2).await;
    let (engine, stats, stop) = (&h.engine, &h.stats, &h.stop);
    let acks = |accepted: bool| {
        let e = engine.lock().unwrap();
        e.hub_share_rows()
            .iter()
            .filter(|r| r.accepted == Some(accepted))
            .count()
    };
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

    let state = std::env::temp_dir().join(format!("hb-audit-{}.json", std::process::id()));
    let state = state.to_str().unwrap().to_string();
    let (report, reads) = h
        .audit_keeping(Some(state.clone()), Clock::default(), 1_000_000)
        .await;
    // A request for a page of proofs, not one for each of hundreds of hub-shares.
    let refused = acks(false) as u64;
    assert!(
        reads.proof_requests < 20 && refused >= 200,
        "{} requests for {refused} refused hub-shares",
        reads.proof_requests
    );
    // The next run starts from where this one got to, and agrees with it. What it does
    // read is only the last blocks, which a reorganisation might still change.
    let chain_blocks = h.chain.height() as u64;
    assert!(reads.blocks >= chain_blocks, "{} blocks read", reads.blocks);
    let (again, reads) = h
        .audit_keeping(Some(state.clone()), Clock::default(), 1_000_000)
        .await;
    assert!(
        reads.blocks <= 13,
        "{} of {chain_blocks} blocks read again",
        reads.blocks
    );
    assert_eq!(reads.proof_requests, 0, "the proofs were all kept");
    assert_eq!(
        format!("{:?}", again.rules),
        format!("{:?}", report.rules),
        "{:?}",
        again.failures
    );
    let _ = std::fs::remove_file(&state);
    let on_rule_7: Vec<_> = report.failures.iter().filter(|f| f.rule == 7).collect();
    assert!(on_rule_7.is_empty(), "{on_rule_7:?}");
    assert_eq!(
        report.rules.get(&7).map(|s| format!("{s:?}")),
        Some("Pass".to_string()),
        "rule 7 did not judge"
    );
}

/// A hub whose node goes silent mines standalone, crediting federation work that no
/// hub-share can show, since there is no share chain to send one to. Rule 7 must not count
/// that work against it (two-hub lab, 2026-11-05: 48 minutes standalone, an honest hub
/// failed rule 7 with 202 hub-shares for work worth 433).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn work_mined_standalone_while_the_node_is_gone_is_not_counted_by_rule_7() {
    let h = audited_hub_silenced(0, 2, Duration::from_secs(3), CheatFlags::default()).await;
    let acks = |e: &Engine| {
        e.hub_share_rows()
            .iter()
            .filter(|r| r.accepted == Some(true))
            .count()
    };
    let receipts = |e: &Engine| e.metrics.receipts_issued;
    // Enough hub-shares that rule 7's allowance for chance, 5 √λ, no longer covers the
    // standalone stretch: in the lab it was more than half the work.
    wait_until("hub-shares on the chain", || {
        acks(&h.engine.lock().unwrap()) >= 60
    })
    .await;

    h.stats.lock().unwrap().silent = true;
    wait_until("the hub to give up on its node", || {
        h.engine.lock().unwrap().standalone_fallback
    })
    .await;
    // Three times as much work standalone as on the chain until now.
    let fell_back = receipts(&h.engine.lock().unwrap());
    wait_until("a long standalone stretch", || {
        receipts(&h.engine.lock().unwrap()) >= 4 * fell_back
    })
    .await;
    h.stats.lock().unwrap().silent = false;
    wait_until("the link to come back", || {
        !h.engine.lock().unwrap().standalone_fallback
    })
    .await;
    let back = acks(&h.engine.lock().unwrap());
    wait_until("hub-shares on the chain again", || {
        acks(&h.engine.lock().unwrap()) >= back + 40
    })
    .await;
    h.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;

    let report = h.audit().await;
    let on_rule_7: Vec<_> = report.failures.iter().filter(|f| f.rule == 7).collect();
    assert!(on_rule_7.is_empty(), "{on_rule_7:?}");
    assert_eq!(
        report.rules.get(&7).map(|s| format!("{s:?}")),
        Some("NotJudged".to_string()),
        "rule 7 should be NotJudged (not Fail) when a declared fallback excludes standalone work"
    );
    // The hub said so, and the audit says what it left out.
    assert!(
        report
            .fallbacks
            .iter()
            .any(|f| f.reason == "no link to the node" && f.end_ms.is_some()),
        "{:?}",
        report.fallbacks
    );
}

/// A hub-share the node never answered, the link gone or the hub stopped first, may be in
/// the share chain all the same, and a block pay it. Retention must keep the snapshot it
/// committed from when it was sent, not from the node's answer: without it that block's
/// part stays unpaid ("not retained") and rule 5 fails on an honest hub.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_snapshot_of_a_hub_share_never_answered_is_kept() {
    let h = audited_hub_silenced(0, 2, Duration::from_secs(10), CheatFlags::default()).await;
    let rows = |h: &AuditedHub| h.engine.lock().unwrap().hub_share_rows();
    wait_until("hub-shares on the chain", || {
        rows(&h).iter().filter(|r| r.accepted == Some(true)).count() >= 4
    })
    .await;
    h.stats.lock().unwrap().silent = true;
    // Sent while the node says nothing: on disk as unanswered until an answer comes.
    wait_until("a hub-share the node does not answer", || {
        rows(&h).iter().any(|r| {
            r.reason
                .as_deref()
                .is_some_and(|w| w.starts_with("no answer"))
        })
    })
    .await;
    wait_until("the hub to give up on its node", || {
        h.engine.lock().unwrap().standalone_fallback
    })
    .await;
    h.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let unanswered: Vec<_> = rows(&h)
        .into_iter()
        .filter(|r| {
            r.reason
                .as_deref()
                .is_some_and(|w| w.starts_with("node lost") || w.starts_with("no answer"))
        })
        .collect();
    assert!(!unanswered.is_empty(), "no hub-share went unanswered");
    let ids: Vec<Key32> = unanswered.iter().map(|r| r.share_hash).collect();

    let mut e = h.engine.lock().unwrap();
    // Referenced when it was sent: the newest of them names its snapshot.
    let newest = unanswered.last().unwrap();
    let snap = e
        .store()
        .snapshot(hubledger::types::Path::Federation, newest.snapshot_seq)
        .unwrap()
        .expect("its snapshot");
    assert!(
        snap.referenced_by.is_some_and(|by| ids.contains(&by)),
        "snapshot {} is referenced by {:?}, none of the unanswered hub-shares",
        newest.snapshot_seq,
        snap.referenced_by
    );
    // Standalone snapshots past the 8 jobs kept, so that retention has something to prune: it
    // keeps those of the roots the node was sent.
    for _ in 0..10 {
        e.refresh().unwrap();
    }
    // Its job set is stale, standalone jobs since: retention keeps it all the same.
    let now = e.now();
    e.run_retention_to_end(now + 2 * 3_600_000);
    assert!(e.metrics.snapshots_pruned > 0, "retention pruned nothing");
    for r in &unanswered {
        assert!(
            e.store()
                .snapshot(hubledger::types::Path::Federation, r.snapshot_seq)
                .unwrap()
                .is_some(),
            "snapshot {} of an unanswered hub-share was pruned",
            r.snapshot_seq
        );
    }
}

/// A hub that calls its federation work standalone, so that rule 7 leaves out what it
/// credited on it, is caught: the share chain shows hub-shares committing the snapshots it
/// said its standalone jobs paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fallback_the_share_chain_contradicts_fails_rule_7() {
    let cheats = CheatFlags {
        fake_fallback: true,
        ..Default::default()
    };
    let h = audited_hub_silenced(0, 2, Duration::from_secs(90), cheats).await;
    wait_until("hub-shares on the chain", || {
        let e = h.engine.lock().unwrap();
        e.hub_share_rows()
            .iter()
            .filter(|r| r.accepted == Some(true))
            .count()
            >= 10
    })
    .await;
    h.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let report = h.audit().await;
    assert!(
        report
            .failures
            .iter()
            .any(|f| f.rule == 7 && f.detail.contains("standalone")),
        "{:?}",
        report.failures
    );
}

/// A block paid at maturity on a branch that then loses: the hub decides it again on the
/// chain that won, and corrects what it credited, so that an auditor reading that chain later
/// finds what the hub paid (two-hub lab, 2026-11-05: a partition that outlasted maturity
/// left 237 paid blocks decided otherwise, every miner of the losing hub 0.04% short).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_paid_on_a_branch_that_then_lost_is_decided_again() {
    const MATURITY: u32 = 2;
    let h = audited_hub(6, MATURITY).await;
    wait_until("blocks and hub-shares", || {
        h.stats.lock().unwrap().blocks.len() >= 6
    })
    .await;
    h.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let block = *h.stats.lock().unwrap().blocks.last().unwrap();
    h.chain.advance(MATURITY + 1);
    wait_until("the block's payout", || {
        h.engine.lock().unwrap().window_paid(&block)
    })
    .await;
    let paid = |h: &AuditedHub| {
        let mut rows: Vec<Key32> = h
            .engine
            .lock()
            .unwrap()
            .store()
            .payout_shares(&block)
            .unwrap()
            .iter()
            .map(|s| s.share_hash)
            .collect();
        rows.sort();
        rows
    };
    let before = paid(&h);

    // Now the block's branch loses: every window with its newest shares goes.
    let earlier = {
        let mut c = h.sharechain.lock().unwrap();
        let share = c.by_btc_hash(&block).unwrap().clone();
        let tip = c.len() as u32 - 1;
        let keep = share.height - pool_sim::SIM_PARAMS.maturity_skip - 2;
        c.rewind((tip - keep) as usize);
        let time = h
            .chain
            .blocks()
            .iter()
            .find(|b| Key32(b.hash.0) == block)
            .unwrap()
            .time;
        for n in 0..12 {
            c.extend_at(3_000_000 + n, time + 100 + n);
        }
        (0..=keep)
            .rev()
            .filter_map(|height| c.at(height).map(|s| s.btc_hash))
            .collect::<Vec<Key32>>()
    };
    // S1: Wait for *this* block's payout rows to change from `before` (fedwatch re-decides
    // affected blocks in height order, one lock hold each, so `node_reattributed_blocks >= 1`
    // can fire on an earlier block before this last block is re-decided), and for the alert,
    // which fedwatch raises in a later lock hold, once no block is left to decide.
    let alerted = |h: &AuditedHub| {
        let e = h.engine.lock().unwrap();
        e.alerts.iter().any(|a| a.contains("decided again"))
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while paid(&h) == before || !alerted(&h) {
        if std::time::Instant::now() >= deadline {
            let rows = paid(&h);
            let e = h.engine.lock().unwrap();
            let count = e.metrics.node_reattributed_blocks;
            let all_blocks: Vec<_> = h
                .stats
                .lock()
                .unwrap()
                .blocks
                .iter()
                .map(|b| (b.short(), e.store().payout_shares(b).unwrap()))
                .collect();
            panic!(
                "timed out waiting for block {} rows to change from {before:?} (now {rows:?}) \
                 and the \"decided again\" alert; node_reattributed_blocks={count}, \
                 alerts={:?}, all_blocks={all_blocks:?}",
                block.short(),
                e.alerts
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let after = paid(&h);
    assert_ne!(before, after, "it pays what it paid before");
    assert!(
        after.len() == 1 && (after[0] == block || earlier.contains(&after[0])),
        "{after:?}"
    );

    // Paid, mined in, and audited from the chain that won.
    let miner = hubledger::keys::address_miner_id(&h.script);
    wait_until("the miner's payout", || {
        h.engine.lock().unwrap().state.balance(&miner) <= 0
    })
    .await;
    h.chain.advance(1);
    let (report, _) = h.audit_keeping(None, Clock::default(), 0).await;
    for rule in [3, 5] {
        let failures: Vec<_> = report.failures.iter().filter(|f| f.rule == rule).collect();
        assert!(failures.is_empty(), "rule {rule}: {failures:?}");
    }
    assert!(report.blocks_checked > 0, "rule 5 read no block");
}

/// The same, with the hub restarted between the change and its next look at the chain: the
/// new index cannot see a change it was not there for, so a restart decides again the blocks
/// it paid lately.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_restarted_after_its_branch_lost_decides_its_blocks_again() {
    const MATURITY: u32 = 2;
    let h = audited_hub(6, MATURITY).await;
    wait_until("blocks and hub-shares", || {
        h.stats.lock().unwrap().blocks.len() >= 6
    })
    .await;
    h.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let block = *h.stats.lock().unwrap().blocks.last().unwrap();
    h.chain.advance(MATURITY + 1);
    wait_until("the block's payout", || {
        h.engine.lock().unwrap().window_paid(&block)
    })
    .await;
    let paid_for = |h: &AuditedHub| -> Vec<Key32> {
        h.engine
            .lock()
            .unwrap()
            .store()
            .payout_shares(&block)
            .unwrap()
            .into_iter()
            .map(|r| r.share_hash)
            .collect()
    };
    let before = paid_for(&h);

    // The watcher stops; the branch loses; a new watcher starts.
    h.fedwatch.lock().unwrap().abort();
    tokio::time::sleep(Duration::from_millis(500)).await;
    {
        let mut c = h.sharechain.lock().unwrap();
        let share = c.by_btc_hash(&block).unwrap().clone();
        let tip = c.len() as u32 - 1;
        let keep = share.height - pool_sim::SIM_PARAMS.maturity_skip - 2;
        c.rewind((tip - keep) as usize);
        let time = h
            .chain
            .blocks()
            .iter()
            .find(|b| Key32(b.hash.0) == block)
            .unwrap()
            .time;
        for n in 0..12 {
            c.extend_at(4_000_000 + n, time + 100 + n);
        }
    }
    h.restart_fedwatch();
    // S1: Wait for this block's payout rows to change (not just total counter >= 1).
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while paid_for(&h) == before {
        if std::time::Instant::now() >= deadline {
            let e = h.engine.lock().unwrap();
            let count = e.metrics.node_reattributed_blocks;
            let all_blocks: Vec<_> = h
                .stats
                .lock()
                .unwrap()
                .blocks
                .iter()
                .map(|b| (b.short(), e.store().payout_shares(b).unwrap()))
                .collect();
            panic!(
                "timed out waiting for block {} rows to change from {before:?} after restart; \
                 node_reattributed_blocks={count}, all_blocks={all_blocks:?}",
                block.short()
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let miner = hubledger::keys::address_miner_id(&h.script);
    wait_until("the miner's payout", || {
        h.engine.lock().unwrap().state.balance(&miner) <= 0
    })
    .await;
    h.chain.advance(1);
    let (report, _) = h.audit_keeping(None, Clock::default(), 0).await;
    for rule in [3, 5] {
        let failures: Vec<_> = report.failures.iter().filter(|f| f.rule == rule).collect();
        assert!(failures.is_empty(), "rule {rule}: {failures:?}");
    }
}

/// One pass of a block watcher run by hand.
async fn pass(engine: &Arc<Mutex<Engine>>, mut watch: fedwatch::Watch) -> fedwatch::Watch {
    let e = engine.clone();
    tokio::task::spawn_blocking(move || {
        if let Err(err) = watch.step(&e) {
            eprintln!("fedwatch: {err:#}");
        }
        watch
    })
    .await
    .unwrap()
}

/// A Bitcoin reorganisation puts a block that pays the hub at a height where the block
/// watcher read another block, with the watcher running or the hub down. The watcher must
/// read that height again and pay the block: it read each height once, so the block stayed
/// unpaid and rule 5 failed on an honest hub, and a restart resumed above it.
async fn a_block_reorganised_in_where_another_was_read_is_paid(restart: bool) {
    const MATURITY: u32 = 2;
    let h = audited_hub(0, MATURITY).await;
    // The watcher runs here by hand, a pass at a time.
    h.fedwatch.lock().unwrap().abort();
    wait_until("blocks paying the hub", || {
        h.stats.lock().unwrap().blocks.len() >= 2
    })
    .await;
    h.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let block = *h.stats.lock().unwrap().blocks.last().unwrap();
    let height = h.chain.height();
    assert_eq!(h.chain.blocks()[height as usize].hash, block, "not the tip");

    // The rest of the network's block is at its height first, and one on top, past the
    // maturity of every block before it. The watcher reads that chain.
    let taken = h.chain.reorg(1);
    h.chain.advance(2);
    let mut watch = fedwatch::Watch::new(
        fedwatch_cfg(&h.node_api),
        "regtest",
        fed_sidecar::payee::Limits::TEST,
    );
    // Every block before it is matured and settled (a block on the first share pays the
    // share chain's genesis script, not the hub), so a restart would resume above it.
    let end = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        watch = pass(&h.engine, watch).await;
        let (read, settled, alerts) = {
            let e = h.engine.lock().unwrap();
            let read = e.fedwatch_scanned().map(|r| r.0);
            (read, e.fedwatch_scan_from(), e.alerts.clone())
        };
        if read == Some(height + 1) && settled == Some(height + 2) {
            break;
        }
        assert!(
            std::time::Instant::now() < end,
            "the watcher read to {read:?} and settled below {settled:?}, not {} and {}: \
             {alerts:?}",
            height + 1,
            height + 2,
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!h.engine.lock().unwrap().window_paid(&block));

    // Its branch wins after all.
    if restart {
        drop(watch);
        watch = fedwatch::Watch::new(
            fedwatch_cfg(&h.node_api),
            "regtest",
            fed_sidecar::payee::Limits::TEST,
        );
    }
    h.chain.reorg(2);
    h.chain.reconnect(taken);
    h.chain.advance(MATURITY);
    let end = std::time::Instant::now() + Duration::from_secs(60);
    while !h.engine.lock().unwrap().window_paid(&block) {
        assert!(
            std::time::Instant::now() < end,
            "the block reorganised in was never paid (restart: {restart})"
        );
        watch = pass(&h.engine, watch).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Paid out, mined in, and audited from the chain.
    let miner = hubledger::keys::address_miner_id(&h.script);
    wait_until("the miner's payout", || {
        h.engine.lock().unwrap().state.balance(&miner) <= 0
    })
    .await;
    h.chain.advance(1);
    let (report, _) = h.audit_keeping(None, Clock::default(), 0).await;
    for rule in [3, 5] {
        let failures: Vec<_> = report.failures.iter().filter(|f| f.rule == rule).collect();
        assert!(failures.is_empty(), "rule {rule}: {failures:?}");
    }
    assert!(report.blocks_checked > 0, "rule 5 read no block");
}

/// The node prunes blocks the watcher has not read yet, as when the node's API was down longer
/// than the node keeps blocks. A running watcher says so once, skips them, and pays the blocks
/// found since: it asked for the first pruned block on every pass, and paid nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watcher_the_node_prunes_from_under_goes_on_paying() {
    let h = audited_hub(0, 2).await;
    h.fedwatch.lock().unwrap().abort();
    let found = || h.stats.lock().unwrap().blocks.clone();
    wait_until("blocks paying the hub", || found().len() >= 2).await;
    let mut watch = fedwatch::Watch::new(
        fedwatch_cfg(&h.node_api),
        "regtest",
        fed_sidecar::payee::Limits::TEST,
    );
    watch = pass(&h.engine, watch).await;

    // No pass for a while; the node prunes all but its newest block.
    let before = found().len();
    wait_until("blocks while the watcher is away", || {
        found().len() >= before + 2
    })
    .await;
    h.chain.prune_below(h.chain.height());
    let pruned = found().len();
    wait_until("blocks after the prune", || found().len() >= pruned + 2).await;
    h.stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(1)).await;
    h.chain.advance(3);
    let since: Vec<Key32> = found()[pruned..].to_vec();
    let end = std::time::Instant::now() + Duration::from_secs(60);
    while !since
        .iter()
        .all(|b| h.engine.lock().unwrap().window_paid(b))
    {
        assert!(
            std::time::Instant::now() < end,
            "blocks found after the prune were not paid: {:?}",
            h.engine.lock().unwrap().alerts
        );
        watch = pass(&h.engine, watch).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let alerts = h.engine.lock().unwrap().alerts.clone();
    assert_eq!(
        alerts
            .iter()
            .filter(|a| a.contains("pruned from the node"))
            .count(),
        1,
        "{alerts:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_reorganised_in_under_a_running_watcher_is_paid() {
    a_block_reorganised_in_where_another_was_read_is_paid(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_reorganised_in_while_the_hub_was_down_is_paid() {
    a_block_reorganised_in_where_another_was_read_is_paid(true).await;
}

/// A hub's node may be pruned (Build Spec §4). A hub restarted on one resumes its block scan
/// where it had settled everything below, not at its first hub-share, whose block the node no
/// longer holds; a stretch it cannot read is said once and skipped, and blocks found since are
/// paid. It read every block from its first hub-share after a restart, and on a pruned node
/// failed there on each pass, paying nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_restarted_on_a_pruned_node_goes_on_paying() {
    const MATURITY: u32 = 2;
    let h = audited_hub(0, MATURITY).await;
    let paid = |h: &AuditedHub| h.engine.lock().unwrap().state.window_payouts.len();
    wait_until("blocks paid", || paid(&h) >= 3).await;

    // Stopped, as with the hub, and started again with no position saved, as a database from
    // before this build has none, on a node that has pruned all but its newest blocks.
    h.fedwatch.lock().unwrap().abort();
    tokio::time::sleep(Duration::from_millis(500)).await;
    h.engine
        .lock()
        .unwrap()
        .store()
        .conn()
        .execute("DELETE FROM hub_meta WHERE key = 'fedwatch_scan_from'", [])
        .unwrap();
    let first = h.engine.lock().unwrap().first_hub_share_height().unwrap();
    let pruned_to = h.chain.height() - 1;
    assert!(
        first < pruned_to,
        "the first hub-share at {first} is not below {pruned_to}"
    );
    h.chain.prune_below(pruned_to);
    let before = paid(&h);
    h.restart_fedwatch();
    wait_until("blocks found since paid", || paid(&h) >= before + 2).await;
    let alerts = h.engine.lock().unwrap().alerts.clone();
    assert!(
        alerts.iter().any(|a| a.contains("pruned from the node")),
        "{alerts:?}"
    );

    // Stopped and started again: now it resumes where it saved, above what is pruned.
    let saved = h.engine.lock().unwrap().fedwatch_scan_from().unwrap();
    assert!(saved >= pruned_to, "saved {saved}, pruned to {pruned_to}");
    h.fedwatch.lock().unwrap().abort();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = paid(&h);
    h.restart_fedwatch();
    wait_until("blocks paid again", || paid(&h) >= before + 2).await;
    h.stop.store(true, Ordering::SeqCst);
}

/// B6: a node that says over `/health` that it cannot follow a heavier fork is mined on
/// no longer. The hub goes to standalone jobs at once, declares the snapshots they pay and
/// says so in its own `/health` for as long as it lasts; well again, the node gets its
/// miners back, and an auditor finds nothing wrong with any of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_on_a_lost_fork_is_left_for_declared_standalone_work() {
    const FORK: &str = "unresolvable_heavier_fork";
    let h = audited_hub(6, 40).await;
    let mode = || h.engine.lock().unwrap().hub_body()["mode"].clone();
    let blocks = || h.stats.lock().unwrap().blocks.len();
    let standalone = || h.engine.lock().unwrap().state.standalone_blocks.len();
    wait_until("federated blocks", || {
        mode() == "federated" && blocks() >= 2
    })
    .await;

    // Another complaint is not this one: the hub stays on the node's work.
    h.sharechain.lock().unwrap().unwell = Some("still syncing".into());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(mode(), "federated");

    h.sharechain.lock().unwrap().unwell = Some(FORK.into());
    wait_until("the hub to leave the node", || {
        h.engine.lock().unwrap().node_forked()
    })
    .await;
    let before = standalone();
    {
        let e = h.engine.lock().unwrap();
        assert!(
            e.standalone_fallback && e.node_live,
            "the link itself is up"
        );
        assert_eq!(e.hub_body()["mode"], "standalone");
    }
    wait_until("a standalone job", || {
        let e = h.engine.lock().unwrap();
        e.current_job().is_some_and(|j| j.node.is_none())
    })
    .await;
    wait_until("standalone blocks", || standalone() >= before + 2).await;
    // The node goes on offering work, and none of it is served.
    {
        let e = h.engine.lock().unwrap();
        assert!(e.current_job().unwrap().node.is_none());
        let health = e.health_body();
        assert_eq!(health["node_fork"]["reason"], FORK);
        assert!(e.metrics_text().contains("hb_node_unresolvable_fork 1"));
        let body = e.fallbacks_body().unwrap();
        let open = body["fallbacks"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()
            .clone();
        assert!(open["reason"].as_str().unwrap().starts_with(FORK), "{open}");
        assert!(!open["snapshots"].as_array().unwrap().is_empty(), "{open}");
    }
    // A day later, behind a crowd of other alerts, it is still the first thing said.
    {
        let mut e = h.engine.lock().unwrap();
        for n in 0..20 {
            e.alert(format!("something else {n}"));
        }
        e.clock.advance_ms(2 * 86_400_000);
        let alerts = e.health_body()["alerts"].clone();
        assert!(alerts[0].as_str().unwrap().contains(FORK), "{alerts}");
        assert_eq!(alerts.as_array().unwrap().len(), 1, "{alerts}");
        e.clock.advance_ms(-2 * 86_400_000);
        let alerts = e.health_body()["alerts"].clone();
        assert!(alerts[0].as_str().unwrap().contains(FORK), "{alerts}");
        assert_eq!(alerts.as_array().unwrap().len(), 10, "{alerts}");
    }

    h.sharechain.lock().unwrap().unwell = None;
    wait_until("the node's work again", || mode() == "federated").await;
    let after = blocks();
    wait_until("federated blocks again", || blocks() >= after + 2).await;
    h.stop.store(true, Ordering::SeqCst);
    {
        let e = h.engine.lock().unwrap();
        assert!(e.health_body()["node_fork"].is_null());
        assert!(e.metrics_text().contains("hb_node_unresolvable_fork 0"));
        assert!(e.metrics_text().contains("hb_window_dropped_scripts 0"));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    // Rule 7 leaves the declared stretch out, and may be left with too little to judge.
    let r = h.audit().await;
    assert!(r.failures.is_empty(), "{:?}", r.failures);
    assert_eq!(r.rules[&3], auditor::Status::Pass);
}

/// A node of another ruleset can have the federation's genesis, so the link comes up: what
/// it says in `/health` it was built with is what tells them apart. The hub leaves it for
/// declared standalone work, pays no block from its share chain, and is back when the node
/// is built again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_built_with_other_rules_is_not_mined_on() {
    use fed_sidecar::payee::Limits;
    let h = audited_hub(6, 2).await;
    let mode = || h.engine.lock().unwrap().hub_body()["mode"].clone();
    // Blocks paid from the node's share chain. The hub's own standalone ones are paid too,
    // whatever the node is, and are not counted.
    let paid = || {
        let e = h.engine.lock().unwrap();
        let rows = e.state.window_payouts.iter();
        rows.filter(|w| !e.own_block(&w.block_hash)).count()
    };
    let from_node = || h.engine.lock().unwrap().metrics.node_window_payouts;
    let rules = |r: Limits| h.sharechain.lock().unwrap().rules = Some(r);
    // A node that says nothing of its rules is taken as it is, and so is one that agrees.
    wait_until("federated blocks paid", || {
        mode() == "federated" && paid() >= 1
    })
    .await;
    rules(Limits::for_chain("regtest"));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(mode(), "federated");

    rules(Limits::legacy("regtest"));
    wait_until("the hub to leave the node", || {
        h.engine.lock().unwrap().node_refused()
    })
    .await;
    wait_until("a standalone job", || {
        let e = h.engine.lock().unwrap();
        e.current_job().is_some_and(|j| j.node.is_none())
    })
    .await;
    let (before, node_before) = (paid(), from_node());
    let start = h.chain.height();
    wait_until("blocks past maturity", || h.chain.height() >= start + 4).await;
    assert_eq!(paid(), before, "no block is paid from another rule's chain");
    assert_eq!(from_node(), node_before);
    {
        let e = h.engine.lock().unwrap();
        assert!(!e.node_forked());
        assert_eq!(e.hub_body()["mode"], "standalone");
        let health = e.health_body();
        let reason = health["node_rules"]["reason"].as_str().unwrap();
        assert!(reason.contains("ruleset_version is 1"), "{reason}");
        assert!(reason.contains("max_payees is 256"), "{reason}");
        assert!(health["alerts"][0].as_str().unwrap().contains(reason));
        assert!(e.metrics_text().contains("hb_node_other_rules 1"));
        let named = |a: &&String| a.contains("other rules than the federation's");
        assert_eq!(e.alerts.iter().filter(named).count(), 1, "said once");
        let body = e.fallbacks_body().unwrap();
        let open = body["fallbacks"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()
            .clone();
        assert!(
            open["reason"].as_str().unwrap().contains("other rules"),
            "{open}"
        );
    }

    rules(Limits::for_chain("regtest"));
    wait_until("the node's work again", || mode() == "federated").await;
    wait_until("the blocks held are paid", || paid() > before).await;
    assert!(h.engine.lock().unwrap().health_body()["node_rules"].is_null());
    h.stop.store(true, Ordering::SeqCst);
}

/// The same, said by the link: an `Error` that names the fork. Without the node's read API
/// there is no `/health` to ask, so the node is taken back when it delivers work again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_fork_named_on_the_link_is_the_same() {
    let h = linked_hub(false, Duration::from_secs(60)).await;
    let mode = || h.engine.lock().unwrap().hub_body()["mode"].clone();
    until("the node's work", || mode() == "federated").await;

    let said = "unresolvable_heavier_fork: 12 shares behind";
    h.stats.lock().unwrap().fault = Some(said.into());
    until("the hub to leave the node", || {
        h.engine.lock().unwrap().node_forked()
    })
    .await;
    // Refused at each new link, it is one fork and one alert.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let start = h.chain.height();
    until("blocks on standalone jobs", || {
        h.chain.height() >= start + 2
    })
    .await;
    {
        let e = h.engine.lock().unwrap();
        assert_eq!(e.hub_body()["mode"], "standalone");
        let named = |a: &&String| a.contains(said) && a.contains("hub.db");
        assert_eq!(e.alerts.iter().filter(named).count(), 1);
    }

    h.stats.lock().unwrap().fault = None;
    until("the node's work again", || mode() == "federated").await;
    assert!(!h.engine.lock().unwrap().node_forked());
    h.stop.store(true, Ordering::Relaxed);
}

/// [`until`], for what takes a moment once the hub is running: a hub that never gets there
/// fails at once.
async fn soon(what: &str, ok: impl Fn() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(20);
    while !ok() {
        assert!(std::time::Instant::now() < end, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The node takes a hub-share, and the link ends before its answer. The next link sends the
/// share again, with the job of the last; the node has it already, which is no refusal, and
/// the block watcher finds it on the share chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_share_whose_answer_was_lost_is_sent_again_and_found_on_the_chain() {
    let h = audited_hub(0, 2).await;
    let rows = || h.engine.lock().unwrap().hub_share_rows();
    let accepted = || rows().iter().filter(|r| r.accepted == Some(true)).count();
    wait_until("hub-shares on the chain", || accepted() >= 4).await;

    h.stats.lock().unwrap().lose_answer = true;
    soon("the share sent again", || {
        !h.stats.lock().unwrap().duplicates.is_empty()
    })
    .await;
    let twice = h.stats.lock().unwrap().duplicates[0];
    let state = || {
        let found = rows().into_iter().find(|r| r.share_hash == twice);
        found.expect("its row").accepted
    };
    soon("the share chain to decide it", || state() == Some(true)).await;
    // Mined on as before, and nothing was given up.
    let before = accepted();
    soon("hub-shares on the new link", || accepted() >= before + 4).await;
    h.stop.store(true, Ordering::SeqCst);
    assert!(h.stats.lock().unwrap().links >= 2);
    let lost = |r: &hub_api::state::HubShareRow| {
        r.reason
            .as_deref()
            .is_some_and(|w| w.starts_with("node lost"))
    };
    assert!(!rows().iter().any(lost));
}

/// The node takes the first hub-share, the link ends before its answer, and the node comes back
/// knowing no job of the last link, while the block watcher is down: the hub-share is neither sent
/// again nor refused. That share, and a copy of the hub's database, called `name`.
async fn forgotten_hub_share(
    h: &AuditedHub,
    name: &str,
) -> (hub_api::state::HubShareRow, std::path::PathBuf) {
    h.fedwatch.lock().unwrap().abort();
    {
        let mut s = h.stats.lock().unwrap();
        (s.lose_answer, s.forget_jobs) = (true, true);
    }
    let forgotten = || {
        let rows = h.engine.lock().unwrap().hub_share_rows();
        let gone = Some(fed_sidecar::node_ipc::JOB_NOT_FOUND);
        rows.into_iter().find(|r| r.reason.as_deref() == gone)
    };
    soon("the share sent again to a node that forgot its job", || {
        forgotten().is_some()
    })
    .await;
    let share = forgotten().unwrap();
    assert_eq!(share.accepted, None);
    let took = |s: &PoolStats| s.accepted.iter().any(|a| a.1 == share.share_hash);
    assert!(took(&h.stats.lock().unwrap()), "the node had it");

    let copy = std::env::temp_dir().join(format!("hb-{name}-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&copy);
    let path = copy.to_string_lossy().into_owned();
    let e = h.engine.lock().unwrap();
    e.store().conn().execute("VACUUM INTO ?1", [&path]).unwrap();
    (share, copy)
}

/// A hub started on the database `copy`, keeping its hub-shares for 30 days, `days` from now.
fn hub_on(h: &AuditedHub, copy: &std::path::Path, days: i64) -> Engine {
    let e = h.engine.lock().unwrap();
    let mut cfg = e.cfg.clone();
    cfg.storage.db_path = Some(copy.to_string_lossy().into_owned());
    cfg.storage.hub_share_days = 30;
    let clock = Clock::default();
    clock.advance_ms(days * 86_400_000);
    Engine::with_clock(cfg, e.key().clone(), h.chain.clone(), None, None, clock).unwrap()
}

/// The block watcher of `again` finds `share` on the share chain, and pays a block by it.
async fn found_and_paid(h: &AuditedHub, again: Engine, share: &hub_api::state::HubShareRow) {
    let again = Arc::new(Mutex::new(again));
    let watch = tokio::spawn(fedwatch::run(again.clone(), fedwatch_cfg(&h.node_api)));
    soon("the share chain to decide it", || {
        let row = again.lock().unwrap().store().hub_share(&share.share_hash);
        row.unwrap().unwrap().accepted == Some(true)
    })
    .await;
    // Blocks have to be found and mature, which takes longer on a busy machine.
    wait_until("a block that pays it", || {
        let e = again.lock().unwrap();
        let sql = "SELECT COUNT(*) FROM payout_shares WHERE share_hash = ?1";
        let conn = e.store().conn();
        let paid = conn.query_row(sql, [&share.share_hash.0[..]], |r| r.get::<_, i64>(0));
        paid.unwrap() > 0
    })
    .await;
    watch.abort();
}

/// A hub started again on the database of one whose hub-share the node forgot finds it on the
/// share chain, and pays by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_share_a_restarted_node_forgot_is_paid_from_the_share_chain() {
    let h = audited_hub(0, 2).await;
    let (share, copy) = forgotten_hub_share(&h, "forgotten").await;
    let again = hub_on(&h, &copy, 0);
    assert!(again.first_hub_share_height().is_some());
    found_and_paid(&h, again, &share).await;
    h.stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&copy);
}

/// The block watcher is down for longer than hub-shares are kept. Retention takes those that have
/// a verdict, and leaves the one that has none, its proof and snapshot, and with them where the
/// watcher is to read from: after a restart it still pays by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_undecided_hub_share_outlives_its_retention_until_it_is_paid() {
    const DAYS: i64 = 400;
    let h = audited_hub(0, 2).await;
    let (share, copy) = forgotten_hub_share(&h, "undecided").await;
    let finalized = Key32([0xfd; 32]);
    {
        let mut e = hub_on(&h, &copy, DAYS);
        let conn = e.store().conn();
        conn.execute(
            "INSERT INTO hub_shares (share_hash, snapshot_seq, height, sent_ms, accepted)
             VALUES (?1, ?2, 0, ?3, 1)",
            (
                &finalized.0[..],
                share.snapshot_seq,
                share.sent_ms as i64 - 1,
            ),
        )
        .unwrap();
        conn.execute(
            "INSERT INTO hub_share_proofs (share_hash, header, coinbase, branch)
             SELECT ?1, header, coinbase, branch FROM hub_share_proofs WHERE share_hash = ?2",
            (&finalized.0[..], &share.share_hash.0[..]),
        )
        .unwrap();
        assert_eq!(e.store().first_hub_share_height().unwrap(), Some(0));
        let now = e.clock.now_ms();
        e.run_retention_to_end(now);

        let s = e.store();
        assert!(s.hub_share(&finalized).unwrap().is_none());
        assert!(s.hub_share_proof(&finalized).unwrap().is_none());
        let kept = s.hub_share(&share.share_hash).unwrap().unwrap();
        assert_eq!(kept.accepted, None);
        assert!(s.hub_share_proof(&share.share_hash).unwrap().is_some());
        // Others the node was yet to answer for when the copy was made may be there too.
        let state: String = s
            .conn()
            .query_row(
                "SELECT state FROM node_submits WHERE share_hash = ?1",
                [&share.share_hash.0[..]],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, "undecided");
        assert_eq!(s.first_hub_share_height().unwrap(), Some(share.height));
        let said = |a: &&String| a.contains("hub-shares sent over 30 days ago are still undecided");
        assert_eq!(e.alerts.iter().filter(said).count(), 1, "{:?}", e.alerts);
    }
    let again = hub_on(&h, &copy, DAYS);
    assert_eq!(again.first_hub_share_height(), Some(share.height));
    found_and_paid(&h, again, &share).await;
    h.stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&copy);
}

/// A node that sends work and answers for no hub-share is as good as gone: past the time a
/// share's answer may take, the hub links again, and has its answers there. What it leaves in
/// flight meanwhile is bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_sends_work_and_no_answers_is_linked_again() {
    let limits = (Duration::from_secs(60), Duration::from_secs(2));
    let h = linked_hub_within(false, limits, None).await;
    let rows = || h.engine.lock().unwrap().hub_share_rows();
    let accepted = || rows().iter().filter(|r| r.accepted == Some(true)).count();
    soon("a hub-share answered", || accepted() > 0).await;
    let (jobs, links) = {
        let mut s = h.stats.lock().unwrap();
        s.hold_answers = true;
        (h.engine.lock().unwrap().metrics.node_jobs, s.links)
    };
    soon("another link", || h.stats.lock().unwrap().links > links).await;
    let sent = h.engine.lock().unwrap().metrics.node_jobs;
    assert!(sent > jobs, "work came all the while");
    h.stats.lock().unwrap().hold_answers = false;
    let before = accepted();
    soon("answers", || accepted() > before).await;
    h.stop.store(true, Ordering::Relaxed);
}

/// A node whose share chain is slow to answer has the share all the same: the hub-share is
/// undecided, not refused, until the block watcher sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_share_the_node_could_not_decide_is_decided_by_the_share_chain() {
    let h = audited_hub(0, 2).await;
    let rows = || h.engine.lock().unwrap().hub_share_rows();
    wait_until("the node's work", || {
        h.engine.lock().unwrap().metrics.node_jobs > 0
    })
    .await;
    h.fedwatch.lock().unwrap().abort();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let why = "pending: no answer from the share chain";
    h.stats.lock().unwrap().undecided = Some(why.into());
    let undecided = || -> Vec<Key32> {
        let is = |r: &&hub_api::state::HubShareRow| r.reason.as_deref() == Some(why);
        rows().iter().filter(is).map(|r| r.share_hash).collect()
    };
    soon("undecided hub-shares", || undecided().len() >= 3).await;
    h.stats.lock().unwrap().undecided = None;
    let first = undecided();
    assert!(rows()
        .iter()
        .filter(|r| first.contains(&r.share_hash))
        .all(|r| r.accepted.is_none()));

    h.restart_fedwatch();
    soon("the share chain to decide them", || {
        rows()
            .iter()
            .filter(|r| first.contains(&r.share_hash))
            .all(|r| r.accepted == Some(true))
    })
    .await;
    h.stop.store(true, Ordering::SeqCst);
}

/// `root_refused:` ends neither the link nor, the first times, the node's work. The hub names
/// the same root again rather than freeze others, mines standalone after three refusals, says
/// why, and is back with the first root taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_refuses_the_hubs_roots_keeps_its_link() {
    const WHY: &str = "300 entries, more than 256";
    let h = linked_hub(false, Duration::from_secs(60)).await;
    let mode = || h.engine.lock().unwrap().hub_body()["mode"].clone();
    until("the node's work", || mode() == "federated").await;

    let taken = {
        let mut s = h.stats.lock().unwrap();
        s.refuse_roots = Some(WHY.into());
        s.roots_offered.len()
    };
    soon("the fallback", || mode() == "standalone").await;
    let start = h.chain.height();
    until("blocks on standalone jobs", || {
        h.chain.height() >= start + 2
    })
    .await;
    {
        let e = h.engine.lock().unwrap();
        assert!(e.node_live, "the link is up");
        let health = e.health_body();
        assert_eq!(health["node_root_refused"]["reason"], WHY);
        assert_eq!(health["node_root_refused"]["standalone"], true);
        let named = |a: &&String| a.contains(WHY);
        assert_eq!(e.alerts.iter().filter(named).count(), 2, "{:?}", e.alerts);
    }
    {
        let s = h.stats.lock().unwrap();
        assert_eq!(s.links, 1);
        let offered = &s.roots_offered[taken..];
        assert!(offered.len() >= 3, "{offered:?}");
        assert!(offered.iter().all(|s| *s == offered[0]), "{offered:?}");
    }

    h.stats.lock().unwrap().refuse_roots = None;
    until("the node's work again", || mode() == "federated").await;
    assert!(h.engine.lock().unwrap().health_body()["node_root_refused"].is_null());
    assert_eq!(h.stats.lock().unwrap().links, 1);
    h.stop.store(true, Ordering::Relaxed);
}

/// A node that names other rules in its `Welcome` is refused before it is sent a root, said
/// once however often the hub tries, and taken when it names the federation's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_welcomes_with_other_rules_is_sent_no_root() {
    use fed_sidecar::payee::Limits;
    let h = linked_hub(false, Duration::from_secs(60)).await;
    let mode = || h.engine.lock().unwrap().hub_body()["mode"].clone();
    until("the node's work", || mode() == "federated").await;
    let rules = |l: Limits| Some((l.ruleset_version, l.max_payees));

    // Restarted as another build.
    {
        let mut s = h.stats.lock().unwrap();
        s.welcome_rules = rules(Limits::legacy("regtest"));
        s.fault = Some("shutting down".into());
    }
    soon("the link to end", || !h.engine.lock().unwrap().node_live).await;
    let (links, roots) = {
        let mut s = h.stats.lock().unwrap();
        s.fault = None;
        (s.links, s.roots_offered.len())
    };
    soon("links refused", || {
        h.stats.lock().unwrap().links >= links + 2
    })
    .await;
    let start = h.chain.height();
    until("blocks on standalone jobs", || {
        h.chain.height() >= start + 2
    })
    .await;
    assert_eq!(h.stats.lock().unwrap().roots_offered.len(), roots);
    {
        let e = h.engine.lock().unwrap();
        assert!(e.node_refused() && e.standalone_fallback);
        let health = e.health_body();
        let reason = health["node_rules"]["reason"].as_str().unwrap();
        assert!(reason.contains("max_payees is 256"), "{reason}");
        let named = |a: &&String| a.contains("other rules than the federation's");
        assert_eq!(e.alerts.iter().filter(named).count(), 1, "{:?}", e.alerts);
    }

    h.stats.lock().unwrap().welcome_rules = rules(Limits::for_chain("regtest"));
    until("the node's work again", || mode() == "federated").await;
    h.stop.store(true, Ordering::Relaxed);
}
