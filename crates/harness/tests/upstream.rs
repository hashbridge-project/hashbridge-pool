//! ADR-005 step 1: a hub proxies its miners into an upstream pool session with
//! P2Poolv2's layout (4-byte extranonce1, 8-byte extranonce2). The upstream sees
//! the hub as one user, accepts its forwarded hub-shares and finds blocks with
//! them, while the hub keeps issuing receipts to its own miners. When the
//! upstream goes away, the hub falls back to standalone jobs.

use harness::chain::SimChain;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use hub_api::{api, stratum, upstream, Engine};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_proxies_miners_into_an_upstream_session() {
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 256.0), 2));
    let pool_script = harness::devnet::p2wpkh_for(b"upstream pool");
    let stats = Arc::new(Mutex::new(PoolStats::default()));
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pl.local_addr().unwrap().to_string();
    let pool = tokio::spawn(pool_sim::serve(
        pl,
        chain.clone(),
        pool_script.clone(),
        1.0 / 2048.0,
        stats.clone(),
    ));

    let mut cfg = hub_config(None, "normal", 2);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_stratum = sl.local_addr().unwrap().to_string();
    cfg.stratum[0].listen = hub_stratum.clone();
    cfg.stratum[0].start_difficulty = 1.0 / 16384.0;
    cfg.stratum[0].min_difficulty = 1.0 / 16384.0;
    cfg.stratum[0].max_difficulty = 1.0 / 16384.0;
    cfg.sidecar.stratum_url = Some(pool_addr.clone());
    let key = cfg.hub_key().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::new(cfg.clone(), key, chain.clone(), None, None).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    tokio::spawn(upstream::run(
        engine.clone(),
        tx.clone(),
        upstream::UpstreamCfg {
            url: pool_addr,
            user: "hub-under-test".into(),
            password: "x".into(),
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
    tokio::spawn(api::serve(engine.clone(), al));

    let miner = hubledger::SigningKey::from_seed("upstream-test-miner");
    let stop = Arc::new(AtomicBool::new(false));
    let mstats = Arc::new(hb_miner::client::MinerStats::default());
    {
        let mcfg = hb_miner::client::MinerConfig {
            url: hub_stratum,
            user: format!("{}.cpu0", miner.npub()),
            password: "x".into(),
            threads: 2,
        };
        let (stop, mstats) = (stop.clone(), mstats.clone());
        std::thread::spawn(move || hb_miner::client::mine_forever(&mcfg, stop, mstats));
    }

    // Upstream accepted forwarded hub-shares and found blocks paying the pool.
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let (acc, blocks) = {
            let s = stats.lock().unwrap();
            (s.accepted.len(), s.blocks.len())
        };
        let acked = engine
            .lock()
            .unwrap()
            .state
            .hub_shares
            .iter()
            .filter(|r| r.accepted == Some(true))
            .count();
        if acc >= 5 && blocks >= 2 && acked >= 5 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "upstream accepted {acc} shares and {blocks} blocks; hub saw {acked} acks"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    {
        let s = stats.lock().unwrap();
        assert!(s.accepted.iter().all(|(u, _)| u == "hub-under-test"));
        assert_eq!(s.rejected, 0, "upstream rejected forwarded shares");
        let e = engine.lock().unwrap();
        assert!(e.upstream_live);
        assert!(e.metrics.upstream_jobs > 0);
        // Every share the upstream accepted is one the hub forwarded and recorded.
        for (_, h) in &s.accepted {
            assert!(
                e.state.hub_shares.iter().any(|r| &r.share_hash == h),
                "upstream share {} unknown to the hub",
                h.short()
            );
        }
        // Blocks were built from the upstream's coinbase, not the hub's.
        let blocks = chain.blocks();
        for b in &s.blocks {
            let blk = blocks.iter().find(|x| &x.hash == b).unwrap();
            assert_eq!(blk.coinbase_outputs[0].script, pool_script);
        }
        // The hub's own miner was receipted for its work.
        assert!(e.metrics.receipts_issued >= e.state.hub_shares.len() as u64);
        assert_eq!(e.metrics.receipts_issued, e.metrics.shares_accepted);
    }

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
