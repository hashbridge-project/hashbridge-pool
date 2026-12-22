//! Two hubs on one share chain, whose target is harder than Bitcoin's so that most
//! blocks are no shares at all. Such a block still pays the federation's window: each
//! hub's miners are owed from blocks the other hub found, which neither hub's node
//! has a share for. Each hub must credit them and every miner's audit must pass, with
//! the coinbase naming the tip it paid (`fed_sidecar::p2pool::attribute_by_tip`).

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use hub_api::{api, fedwatch, node_link, stratum, Engine};
use hubledger::keys::address_miner_id;
use hubledger::types::Path;
use hubledger::SigningKey;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TOKEN: &str = "test-token";
/// Session difficulty: one share in 16 is a block, one in 64 a hub-share.
const DIFF: f64 = 1.0 / 65536.0;

struct Hub {
    engine: Arc<Mutex<Engine>>,
    api_url: String,
    npub: hubledger::Key32,
    stats: Arc<hb_miner::client::MinerStats>,
    miner_script: Vec<u8>,
}

async fn hub(
    name: &str,
    chain: &Arc<SimChain>,
    pool_addr: String,
    node_api: &str,
    stop: &Arc<AtomicBool>,
) -> Hub {
    let mut cfg = hub_config(None, "normal", 1);
    let key = SigningKey::from_seed(&format!("two-hubs-{name}"));
    cfg.identity.hub_nsec = Some(key.nsec());
    cfg.identity.payout_script = Some(hex::encode(p2wpkh_for(
        format!("two-hubs-payout-{name}").as_bytes(),
    )));
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stratum_addr = sl.local_addr().unwrap().to_string();
    cfg.stratum[0].listen = stratum_addr.clone();
    cfg.stratum[0].start_difficulty = DIFF;
    cfg.stratum[0].min_difficulty = DIFF;
    cfg.stratum[0].max_difficulty = DIFF;
    cfg.sidecar.node_url = Some(pool_addr.clone());
    cfg.sidecar.node_token = Some(TOKEN.into());
    cfg.validate().unwrap();
    cfg.wallet.coinbase_maturity = 2;
    let hub_script = cfg.payout_script().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::new(cfg.clone(), key.clone(), chain.clone(), None, None).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (_up_tx, up_rx) = tokio::sync::watch::channel(None);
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
            api_url: node_api.to_string(),
            api_user: None,
            api_password: None,
            params: pool_sim::SIM_PARAMS,
            poll_ms: 200,
        },
    ));
    tokio::spawn(stratum::run_driver(engine.clone(), tx, 100));
    let feeds = stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx);
    tokio::spawn(stratum::serve(
        engine.clone(),
        sl,
        cfg.stratum[0].clone(),
        feeds,
    ));
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", al.local_addr().unwrap());
    tokio::spawn(api::serve(engine.clone(), al));

    let miner_script = p2wpkh_for(format!("two-hubs-miner-{name}").as_bytes());
    let stats = Arc::new(hb_miner::client::MinerStats::default());
    let mcfg = hb_miner::client::MinerConfig {
        url: stratum_addr,
        user: format!("{}.cpu0", pool_sim::address_for(&miner_script)),
        password: "x".into(),
        threads: 2,
    };
    {
        let (stop, stats) = (stop.clone(), stats.clone());
        std::thread::spawn(move || hb_miner::client::mine_forever(&mcfg, stop, stats));
    }
    Hub {
        engine,
        api_url,
        npub: key.pubkey(),
        stats,
        miner_script,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn two_hubs_credit_blocks_either_found_without_a_share() {
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 4096.0), 2));
    let stats = Arc::new(Mutex::new(PoolStats::default()));
    let sharechain = pool_sim::Sharechain::new(p2wpkh_for(b"two-hubs genesis"), 1_000_000);
    let serve = |sharechain: Arc<Mutex<pool_sim::Sharechain>>,
                 chain: Arc<SimChain>,
                 stats: Arc<Mutex<PoolStats>>| async move {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        // The share chain at a quarter of Bitcoin's target: most blocks are no shares.
        tokio::spawn(pool_sim::serve_ipc(
            l,
            chain,
            sharechain,
            1.0 / 1024.0,
            stats,
            TOKEN.into(),
        ));
        addr
    };
    let addr_a = serve(sharechain.clone(), chain.clone(), stats.clone()).await;
    let addr_b = serve(sharechain.clone(), chain.clone(), stats.clone()).await;
    let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_api = nl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_api(nl, sharechain.clone()));

    let stop = Arc::new(AtomicBool::new(false));
    let a = hub("a", &chain, addr_a, &node_api, &stop).await;
    let b = hub("b", &chain, addr_b, &node_api, &stop).await;

    // Until both hubs have shares in the chain and have been paid by blocks that are no
    // shares, each from a window holding the other hub's shares too.
    let not_shares = |stats: &Arc<Mutex<PoolStats>>| {
        let s = stats.lock().unwrap();
        let chain_ = sharechain.lock().unwrap();
        s.blocks
            .iter()
            .filter(|h| chain_.by_btc_hash(h).is_none())
            .count()
    };
    let payouts = |h: &Hub| h.engine.lock().unwrap().metrics.node_window_payouts;
    let end = Instant::now() + Duration::from_secs(420);
    while not_shares(&stats) < 10 || payouts(&a) < 4 || payouts(&b) < 4 {
        assert!(
            Instant::now() < end,
            "not there in time: {} blocks without a share, payouts {} and {}",
            not_shares(&stats),
            payouts(&a),
            payouts(&b),
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    stop.store(true, Ordering::SeqCst);

    // Every miner, against its own hub, with no grace: every matured block is judged.
    // The chain and share chain are the only other witnesses, so a block neither hub's
    // shares explain fails rule 3 here, and an unpaid due rule 5. The hubs get time to
    // see the last blocks and to pay.
    for (who, h) in [("a", &a), ("b", &b)] {
        assert!(h.stats.accepted.load(Ordering::Relaxed) > 0, "hub {who}");
        let end = Instant::now() + Duration::from_secs(90);
        loop {
            let (chain, api_url, node_api, npub, script) = (
                chain.clone(),
                h.api_url.clone(),
                node_api.clone(),
                h.npub,
                h.miner_script.clone(),
            );
            let r = tokio::task::spawn_blocking(move || {
                let src = auditor::NodeSources::new(api_url, chain, Some(script.clone()), 0)
                    .with_p2pool(
                        hub_api::p2pool_api::NodeApi::new(&node_api, None, None, "regtest"),
                        pool_sim::SIM_PARAMS,
                    );
                auditor::audit(
                    &auditor::AuditConfig {
                        miner_npub: address_miner_id(&script),
                        miner_key: None,
                        hub_npub: npub,
                        expected_script: Some(script),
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
                .unwrap()
            })
            .await
            .unwrap();
            if r.failures.is_empty() {
                // Payee lists pay these miners in the coinbase, so nothing is left
                // owing: what is checked is that each block paid as its window says.
                assert!(r.blocks_checked > 0, "miner on hub {who} judged no blocks");
                break;
            }
            assert!(Instant::now() < end, "miner on hub {who}: {:?}", r.failures);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(
            h.engine.lock().unwrap().metrics.node_unattributed_sats,
            0,
            "hub {who} has sats it cannot attribute"
        );
    }
}
