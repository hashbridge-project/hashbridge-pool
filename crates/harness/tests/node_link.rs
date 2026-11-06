//! The hub's link to its node when the node misbehaves in the ways a network or a sync
//! makes it: holding back work, falling silent, or delivering frames in pieces.

use fed_sidecar::p2pool::{window, NodeShare, ShareIndex, WindowParams};
use harness::chain::SimChain;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use hub_api::config::CheatFlags;
use hub_api::p2pool_api::{NodeApi, REORG_DEPTH};
use hub_api::{api, fedwatch, node_link, stratum, Engine};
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
    assert!(e.check_node_chain("bitcoin", &"00".repeat(32)).is_err());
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

/// [`audited_hub`], giving up on a silent node after `silence_limit`, with `cheats`.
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
                    accepted_shares: None,
                    grace_blocks,
                    credit_tolerance_ppm: 0,
                    chain: "regtest".into(),
                    path: hubledger::types::Path::Federation,
                    known_terms: vec![],
                    federation_id: None,
                    split: None,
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

    // 90 days after the split, by the hub's default: what came before it is gone.
    {
        let mut e = h.engine.lock().unwrap();
        e.cfg.storage.receipts_days_after_maturity = 100_000;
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
    for rule in [3, 5, 7] {
        let failures: Vec<_> = report.failures.iter().filter(|f| f.rule == rule).collect();
        assert!(failures.is_empty(), "rule {rule}: {failures:?}");
    }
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
        Some("Pass".to_string()),
        "rule 7 did not judge"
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
    wait_until("the block decided again", || {
        h.engine.lock().unwrap().metrics.node_reattributed_blocks >= 1
    })
    .await;
    let after = paid(&h);
    assert_ne!(before, after, "it pays what it paid before");
    assert!(
        after.len() == 1 && (after[0] == block || earlier.contains(&after[0])),
        "{after:?}"
    );
    assert!(
        h.engine
            .lock()
            .unwrap()
            .alerts
            .iter()
            .any(|a| a.contains("decided again")),
        "{:?}",
        h.engine.lock().unwrap().alerts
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
    wait_until("the block decided again", || {
        h.engine.lock().unwrap().metrics.node_reattributed_blocks >= 1
    })
    .await;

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
