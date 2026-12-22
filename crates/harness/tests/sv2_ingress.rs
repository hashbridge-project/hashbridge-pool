//! B#7: Native downstream Stratum V2 Noise ingress listener (`[[stratum]] protocol = "sv2"`).
//!
//! 1. `sv2_ingress_standard_and_extended_pass_audits_beside_sv1`:
//!    A hub running SV1 and SV2 listeners simultaneously (SV1 `split`, SV2 `split`,
//!    SV2 `federation`, SV2 `upstream`) backed by the node simulator (`pool_sim`)
//!    and mock SV2 upstream pool (`sv2_sim`). Verifies:
//!    - `GET /hub` publishes `stratum.sv2` (`listen`, `path`, `authority_pubkey`)
//!      without breaking existing `stratum` fields.
//!    - Nostr kind-`38382` announcement includes `["sv2", "<authority_pubkey>"]`.
//!    - SV2 Standard (`OpenStandardMiningChannel`) and SV2 Extended
//!      (`OpenExtendedMiningChannel`, with BIP-320 version rolling) miners mine
//!      on `federation`, `upstream`, and `split` (`?split=50`, `?split=auto`)
//!      alongside an SV1 miner.
//!    - `auditor` passes Rules 1–7 (federation) and Rules 1–5, 8–10 (upstream + split).
//!
//! 2. `sv2_ingress_over_sv1_btcagent_upstream`:
//!    An SV2 ingress `upstream` port backed by an SV1 `btcagent` upstream pool
//!    (`harness::sv1_sim`), verifying both Standard and Extended channels mine
//!    shares and cleanly register/deregister `btcagent` sessions on `CloseChannel`.
//!
//! 3. `sv2_ingress_hostile_and_edge_cases`:
//!    Verifies wrong authority pubkey fails Noise handshake, `> 64 KiB` frame
//!    header rejected immediately before payload allocation, `REQUIRES_WORK_SELECTION`
//!    refused, `min_extranonce_size = 16` refused, malformed `user_identity`
//!    refused, `max_workers_per_session` channel cap enforced, `UpdateChannel`
//!    answered with `SetTarget`, shares on closed/unknown channels rejected,
//!    out-of-mask version bits rejected, wrong extranonce size rejected, and
//!    disconnect after 16 unhandled messages.

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use harness::sv1_sim;
use harness::sv2_sim::{self, SimConfig};
use hub_api::config::{SplitSetting, StratumCfg, Sv2AuthorityKey};
use hub_api::split::Split;
use hub_api::{api, fedwatch, node_link, stratum, sv2_ingress, sv2_upstream, Engine};
use hubledger::canon::Envelope;
use hubledger::keys::address_miner_id;
use hubledger::target::share_weight;
use hubledger::types::Path;
use hubledger::util::Clock;
use hubledger::Key32;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sv2_link::miner::{spawn_cpu_miner, ChannelKind, CpuMinerCfg, MinerConn};
use sv2_link::mining_sv2::{
    CloseChannelOwned, SubmitSharesExtendedOwned, SubmitSharesStandardOwned, UpdateChannelOwned,
};
use sv2_link::msg;
use sv2_link::parsers_sv2::{AnyMessageOwned, MiningOwned};

const TOKEN: &str = "sv2-ingress-token";
const DIFF: f64 = 1.0 / 65536.0;
const POOL_DIFF: f64 = 1.0 / 8192.0;
const DAY_MS: u64 = 86_400_000;

fn write_temp_sv2_key(tag: &str) -> (PathBuf, Sv2AuthorityKey) {
    let kp = Sv2AuthorityKey::generate();
    let dir = std::env::temp_dir().join(format!(
        "hb-sv2-ingress-{tag}-{}-{}",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sv2-authority.key");
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&path)
            .unwrap()
            .write_all(format!("{}\n", kp.encode_secret()).as_bytes())
            .unwrap();
    }
    (path, kp)
}

fn sv_port(listen: String, protocol: &str, path: &str) -> StratumCfg {
    StratumCfg {
        listen,
        protocol: protocol.into(),
        path: path.into(),
        start_difficulty: DIFF,
        min_difficulty: DIFF,
        max_difficulty: DIFF,
        ..Default::default()
    }
}

async fn wait_until(secs: u64, what: &str, mut f: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out after {secs} s waiting for: {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn count_receipts(engine: &hub_api::SharedEngine, miner: &Key32, path: Path) -> i64 {
    engine
        .lock()
        .unwrap()
        .store()
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM receipts WHERE npub = ?1 AND path = ?2",
            (&miner.0[..], path.as_str()),
            |r| r.get(0),
        )
        .unwrap()
}

fn work_by_path(engine: &hub_api::SharedEngine, miner: &Key32) -> ([u128; 2], i64) {
    let e = engine.lock().unwrap();
    let mut q = e
        .store()
        .conn()
        .prepare("SELECT path, local_target FROM receipts WHERE npub = ?1")
        .unwrap();
    let rows = q
        .query_map([&miner.0[..]], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
        })
        .unwrap();
    let (mut w, mut n) = ([0u128; 2], 0);
    for row in rows {
        let (path, target) = row.unwrap();
        w[Path::parse(&path).unwrap().byte() as usize] += share_weight(target) as u128;
        n += 1;
    }
    (w, n)
}

async fn http_get_verified(api_url: &str, path: &str, hub_npub: Key32) -> Envelope {
    let url = format!("{api_url}{path}");
    tokio::task::spawn_blocking(move || {
        let env: Envelope = ureq::get(&url)
            .call()
            .unwrap_or_else(|e| panic!("{url}: {e}"))
            .into_json()
            .unwrap();
        assert!(env.verify() && env.hub_npub == hub_npub, "{url}");
        env
    })
    .await
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn run_audit(
    api_url: String,
    node_api: String,
    chain: Arc<SimChain>,
    hub_npub: Key32,
    id: Key32,
    script: Vec<u8>,
    path: Path,
    split: Option<Split>,
    accepted: u64,
    clock: Clock,
) -> auditor::Report {
    tokio::task::spawn_blocking(move || {
        let mut src = auditor::NodeSources::new(api_url, chain, Some(script.clone()), 0);
        if path == Path::Federation {
            src = src.with_p2pool(
                hub_api::p2pool_api::NodeApi::new(&node_api, None, None, "regtest"),
                pool_sim::SIM_PARAMS,
            );
        }
        auditor::audit(
            &auditor::AuditConfig {
                miner_npub: id,
                miner_key: None,
                hub_npub,
                expected_script: Some(script),
                donation_bps: None,
                accepted_mode: Default::default(),
                accepted_shares: Some(accepted),
                grace_blocks: 0,
                credit_tolerance_ppm: 0,
                chain: "regtest".into(),
                path,
                known_terms: vec![],
                federation_id: None,
                limits: None,
                split,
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
                clock,
            },
            &src,
        )
        .unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sv2_ingress_standard_and_extended_pass_audits_beside_sv1() {
    let d0 = hubledger::util::now_ms() / DAY_MS + 1;
    let clock = Clock::starting_at(d0 * DAY_MS + 60_000);
    let chain = Arc::new(SimChain::with_clock(
        bits_for(1.0 / 256.0),
        2,
        clock.clone(),
    ));
    let sim = sv2_sim::start(
        &chain,
        SimConfig {
            channel_target: Some(sv2_sim::target_for(POOL_DIFF)),
            share_batch_size: 5,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let node_stats = Arc::new(Mutex::new(PoolStats::default()));
    let sharechain = pool_sim::Sharechain::new(p2wpkh_for(b"sv2-ingress-node"), 3);
    // The t-2 source is empty but final. Give it the required depth before
    // midnight so the audit can positively judge routing at the floor.
    {
        let mut sc = sharechain.lock().unwrap();
        let midnight = (d0 * 86_400) as u32;
        for n in 0..24 {
            sc.extend_with_targets(n, midnight - 300 + n * 10, 0x1f00_ffff, 0x1e1f_ffe0);
        }
    }
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_addr = pl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_ipc(
        pl,
        chain.clone(),
        sharechain.clone(),
        1.0 / 2048.0,
        node_stats.clone(),
        TOKEN.into(),
    ));
    let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_api = nl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_api(nl, sharechain));

    let (key_path, authority) = write_temp_sv2_key("full");
    let authority_pk_str = authority.encode_pubkey();

    let l_sv1_split = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l_sv2_split = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l_sv2_fed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l_sv2_up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();

    let sv1_split_addr = l_sv1_split.local_addr().unwrap().to_string();
    let sv2_split_addr = l_sv2_split.local_addr().unwrap().to_string();
    let sv2_fed_addr = l_sv2_fed.local_addr().unwrap().to_string();
    let sv2_up_addr = l_sv2_up.local_addr().unwrap().to_string();

    let mut cfg = hub_config(None, "normal", 1);
    cfg.identity.sv2_authority_key_file = Some(key_path.clone());
    cfg.stratum = vec![
        sv_port(sv1_split_addr.clone(), "sv1", "split"),
        sv_port(sv2_split_addr.clone(), "sv2", "split"),
        sv_port(sv2_fed_addr.clone(), "sv2", "federation"),
        sv_port(sv2_up_addr.clone(), "sv2", "upstream"),
    ];
    cfg.wallet.coinbase_maturity = 2;
    cfg.sidecar.node_url = Some(node_addr.clone());
    cfg.sidecar.node_token = Some(TOKEN.into());
    cfg.sidecar.api_url = Some(node_api.clone());
    cfg.split.auto_target_blocks_per_month = 81_000;
    cfg.split.auto_floor_bps = 1_000;
    cfg.split.auto_share_interval_secs = 10;
    let mut u = sv2_sim::upstream_cfg(&sim, "hub1");
    u.pool_fee_bps = 200;
    u.settle_days = 0;
    cfg.upstream = Some(u);
    cfg.validate().unwrap();

    let hub_key = cfg.hub_key().unwrap();
    let hub_npub = hub_key.pubkey();
    let hub_script = cfg.payout_script().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(
            cfg.clone(),
            hub_key,
            chain.clone(),
            None,
            None,
            clock.clone(),
        )
        .unwrap(),
    ));

    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(node_link::run(
        engine.clone(),
        tx.clone(),
        node_link::NodeLinkCfg {
            url: node_addr,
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
    tokio::spawn(stratum::run_upstream_driver(
        engine.clone(),
        up_tx.clone(),
        100,
    ));
    tokio::spawn(sv2_upstream::run(engine.clone(), up_tx));
    tokio::spawn(hub_api::engine::fpps::run(engine.clone(), 100));
    tokio::spawn(hub_api::engine::split_auto::run(engine.clone(), 100));

    // Spawn SV1 and SV2 listeners simultaneously.
    tokio::spawn(stratum::serve(
        engine.clone(),
        l_sv1_split,
        cfg.stratum[0].clone(),
        stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx),
    ));
    for (listener, scfg) in [
        (l_sv2_split, &cfg.stratum[1]),
        (l_sv2_fed, &cfg.stratum[2]),
        (l_sv2_up, &cfg.stratum[3]),
    ] {
        tokio::spawn(sv2_ingress::serve(
            engine.clone(),
            listener,
            scfg.clone(),
            stratum::Feeds::for_listener(scfg, &rx, &up_rx),
            authority.clone(),
        ));
    }

    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", al.local_addr().unwrap());
    tokio::spawn(api::serve(engine.clone(), al));

    // Verify GET /hub publishes stratum.sv2 without advertising SV2 ports as SV1.
    let hubv = http_get_verified(&api_url, "/hub", hub_npub).await;
    assert_eq!(hubv.body["stratum"]["split"], sv1_split_addr);
    assert!(
        hubv.body["stratum"]["federation"].is_null(),
        "SV2 federation port must not appear under SV1 stratum.federation: {}",
        hubv.body["stratum"]
    );
    assert!(
        hubv.body["stratum"]["upstream"].is_null(),
        "SV2 upstream port must not appear under SV1 stratum.upstream: {}",
        hubv.body["stratum"]
    );
    let sv2_list = hubv.body["stratum"]["sv2"].as_array().unwrap();
    assert_eq!(sv2_list.len(), 3, "{}", hubv.body);
    for (entry, expected_addr, expected_path) in [
        (&sv2_list[0], &sv2_split_addr, "split"),
        (&sv2_list[1], &sv2_fed_addr, "federation"),
        (&sv2_list[2], &sv2_up_addr, "upstream"),
    ] {
        assert_eq!(entry["listen"], expected_addr.as_str());
        assert_eq!(entry["path"], expected_path);
        assert_eq!(entry["authority_pubkey"], authority_pk_str);
    }

    // Verify kind-38382 announcement carries strictly 2-element ["sv2", pubkey] and
    // ["sv2_listen", path, listen, pubkey] endpoint tags, never advertising SV2 ports
    // under ["stratum", ...].
    let batch = engine.lock().unwrap().relay_batch("wss://test.example", 10);
    let announce = batch
        .events
        .iter()
        .find(|ev| ev.kind == hubledger::nostr::kinds::HUB_ANNOUNCEMENT)
        .expect("kind 38382 announcement");
    let sv2_tags: Vec<&Vec<String>> = announce
        .tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("sv2"))
        .collect();
    assert_eq!(
        sv2_tags.len(),
        1,
        "expected exactly one 2-element sv2 tag in {:?}",
        announce.tags
    );
    assert_eq!(
        sv2_tags[0].as_slice(),
        &["sv2".to_string(), authority_pk_str.clone()]
    );
    for (expected_path, expected_addr) in [
        ("split", &sv2_split_addr),
        ("federation", &sv2_fed_addr),
        ("upstream", &sv2_up_addr),
    ] {
        assert!(
            announce.tags.iter().any(|t| t.len() == 4
                && t[0] == "sv2_listen"
                && t[1] == expected_path
                && t[2] == *expected_addr
                && t[3] == authority_pk_str),
            "missing sv2_listen endpoint tag for {expected_path} in {:?}",
            announce.tags
        );
    }
    assert!(
        !announce.tags.iter().any(|t| t.len() >= 2
            && t[0] == "stratum"
            && (t[1] == "federation" || t[1] == "upstream")),
        "SV2 ports must not be advertised as SV1 stratum tags: {:?}",
        announce.tags
    );

    // Wait for both paths to have live jobs before connecting miners.
    wait_until(20, "federation + upstream jobs", || {
        let e = engine.lock().unwrap();
        e.current_job_on(Path::Federation).is_some() && e.current_job_on(Path::Upstream).is_some()
    })
    .await;

    let stop = Arc::new(AtomicBool::new(false));

    // 1. SV2 Standard miner on federation port.
    let s_std_fed = p2wpkh_for(b"sv2-std-fed");
    let id_std_fed = address_miner_id(&s_std_fed);
    let (st_std_fed, h_std_fed) = spawn_cpu_miner(
        CpuMinerCfg {
            addr: sv2_fed_addr.clone(),
            authority: authority.public,
            user_identity: format!("{}.std_fed", pool_sim::address_for(&s_std_fed)),
            kind: ChannelKind::Standard,
            roll_version_bits: 0x0000_4000,
            share_delay: Duration::from_millis(25),
        },
        stop.clone(),
    );

    // 2. SV2 Extended miner (with BIP-320 version rolling) on upstream port.
    let s_ext_up = p2wpkh_for(b"sv2-ext-up");
    let id_ext_up = address_miner_id(&s_ext_up);
    let (st_ext_up, h_ext_up) = spawn_cpu_miner(
        CpuMinerCfg {
            addr: sv2_up_addr.clone(),
            authority: authority.public,
            user_identity: format!("{}.ext_up", pool_sim::address_for(&s_ext_up)),
            kind: ChannelKind::Extended,
            roll_version_bits: 0x0000_8000,
            share_delay: Duration::from_millis(25),
        },
        stop.clone(),
    );

    // 3. SV2 Standard miner on split port (?split=50).
    let s_std_split = p2wpkh_for(b"sv2-std-split50");
    let id_std_split = address_miner_id(&s_std_split);
    let (st_std_split, h_std_split) = spawn_cpu_miner(
        CpuMinerCfg {
            addr: sv2_split_addr.clone(),
            authority: authority.public,
            user_identity: format!("{}.s50?split=50", pool_sim::address_for(&s_std_split)),
            kind: ChannelKind::Standard,
            roll_version_bits: 0,
            share_delay: Duration::ZERO,
        },
        stop.clone(),
    );

    // 4. SV2 Extended miner on split port (?split=auto).
    let s_ext_auto = p2wpkh_for(b"sv2-ext-auto");
    let id_ext_auto = address_miner_id(&s_ext_auto);
    let (st_ext_auto, h_ext_auto) = spawn_cpu_miner(
        CpuMinerCfg {
            addr: sv2_split_addr.clone(),
            authority: authority.public,
            user_identity: format!("{}.auto?split=auto", pool_sim::address_for(&s_ext_auto)),
            kind: ChannelKind::Extended,
            roll_version_bits: 0x0000_2000,
            share_delay: Duration::ZERO,
        },
        stop.clone(),
    );

    // 5. SV1 miner simultaneously on SV1 split port (split=50).
    let s_sv1 = p2wpkh_for(b"sv1-alongside-sv2");
    let id_sv1 = address_miner_id(&s_sv1);
    let st_sv1 = Arc::new(hb_miner::client::MinerStats::default());
    {
        let mcfg = hb_miner::client::MinerConfig {
            url: sv1_split_addr.clone(),
            user: format!("{}.sv1", pool_sim::address_for(&s_sv1)),
            password: "split=50".into(),
            threads: 1,
        };
        let (st, st_flag) = (st_sv1.clone(), stop.clone());
        std::thread::spawn(move || hb_miner::client::mine_forever(&mcfg, st_flag, st));
    }

    // Wait until all 5 miners accumulate shares on their expected paths.
    // Miners find blocks naturally on the 1/256 chain (no artificial tip loop
    // that would constantly stale upstream SV2 declarations).
    let deadline = std::time::Instant::now() + Duration::from_secs(300);
    loop {
        let std_fed = (
            count_receipts(&engine, &id_std_fed, Path::Federation),
            count_receipts(&engine, &id_std_fed, Path::Upstream),
        );
        let ext_up = (
            count_receipts(&engine, &id_ext_up, Path::Federation),
            count_receipts(&engine, &id_ext_up, Path::Upstream),
        );
        let std_split = (
            count_receipts(&engine, &id_std_split, Path::Federation),
            count_receipts(&engine, &id_std_split, Path::Upstream),
        );
        let ext_auto = (
            count_receipts(&engine, &id_ext_auto, Path::Federation),
            count_receipts(&engine, &id_ext_auto, Path::Upstream),
        );
        let sv1 = (
            count_receipts(&engine, &id_sv1, Path::Federation),
            count_receipts(&engine, &id_sv1, Path::Upstream),
        );
        // Wait for >= 2 federation blocks so even if the node's very first share
        // (which pays genesis alone) was a block, a later block still pays a
        // hub-share and exercises Rules 1-6; and wait until every split miner's
        // realized split is within 1.0% of its target (inside Rule 10's 2% band).
        let fed_blocks = engine.lock().unwrap().metrics.path_blocks[0];
        let in_band = |id: &Key32, target: f64| {
            let (w, _) = work_by_path(&engine, id);
            let tot = w[0] + w[1];
            tot > 0 && ((w[1] as f64 * 100.0 / tot as f64) - target).abs() <= 1.0
        };
        // Leave enough federation work between commitments for Rule 7 to
        // judge at least 32 expected shares at difficulty 1/2048.
        if fed_blocks >= 2
            && std_fed.0 + std_split.0 + ext_auto.0 + sv1.0 >= 1_600
            && std_fed.0 >= 40
            && std_fed.1 == 0
            && ext_up.1 >= 40
            && ext_up.0 == 0
            && (std_split.0 + std_split.1) >= 520
            && std_split.0 >= 220
            && std_split.1 >= 220
            && (ext_auto.0 + ext_auto.1) >= 520
            && ext_auto.0 >= 35
            && ext_auto.1 >= 440
            && (sv1.0 + sv1.1) >= 520
            && sv1.0 >= 220
            && sv1.1 >= 220
            && in_band(&id_std_split, 50.0)
            && in_band(&id_ext_auto, 90.0)
            && in_band(&id_sv1, 50.0)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for shares: std_fed={std_fed:?} ext_up={ext_up:?} std_split={std_split:?} ext_auto={ext_auto:?} sv1={sv1:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Stop miners and wait briefly for in-flight acks to flush.
    stop.store(true, Ordering::SeqCst);
    for h in [h_std_fed, h_ext_up, h_std_split, h_ext_auto] {
        h.await.unwrap().unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Verify realized splits on the split port (held to Rule 10's 2% band).
    let (w_s50, n_s50) = work_by_path(&engine, &id_std_split);
    let pct_s50 = w_s50[1] as f64 * 100.0 / (w_s50[0] + w_s50[1]) as f64;
    assert!(
        (pct_s50 - 50.0).abs() <= 2.0,
        "SV2 ?split=50 drifted: {pct_s50:.2}% across {n_s50} receipts"
    );
    let (w_auto, n_auto) = work_by_path(&engine, &id_ext_auto);
    let pct_auto = w_auto[1] as f64 * 100.0 / (w_auto[0] + w_auto[1]) as f64;
    assert!(
        (pct_auto - 90.0).abs() <= 2.0,
        "SV2 ?split=auto (floor 10%) drifted: {pct_auto:.2}% across {n_auto} receipts"
    );

    // Move clock past UTC midnight, settle FPPS day, pay the hub as the pool,
    // and let the hub distribute all balances.
    clock.advance_ms(DAY_MS as i64);
    chain.advance_with_fees(12, 25_000);
    wait_until(40, "FPPS day settled", || {
        engine.lock().unwrap().store().last_settled_day().unwrap() == Some(d0)
    })
    .await;

    let st = http_get_verified(&api_url, "/upstream/statements", hub_npub).await;
    let owed: u64 = st.body["days"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["settled"] == true)
        .map(|d| d["obligation"]["value_sats"].as_u64().unwrap())
        .sum();
    assert!(owed > 0, "expected non-zero upstream FPPS obligation");
    chain.pay_external(&hub_script, owed);
    chain.advance(1);

    wait_until(40, "pool payment read and all miner balances paid", || {
        let e = engine.lock().unwrap();
        let paid: u64 = e
            .store()
            .upstream_payments(0, u64::MAX / 2)
            .unwrap()
            .iter()
            .map(|p| p.sats)
            .sum();
        paid == owed
            && [id_std_fed, id_ext_up, id_std_split, id_ext_auto, id_sv1]
                .iter()
                .all(|m| e.state.balance(m) == 0)
    })
    .await;

    // Federation audits (Rules 1-7 + Rule 10 for split miners).
    for (name, id, script, split, accepted) in [
        (
            "sv2-std-fed",
            id_std_fed,
            s_std_fed.clone(),
            Some(Split::FEDERATION),
            st_std_fed.accepted.load(Ordering::Relaxed),
        ),
        (
            "sv2-std-split50",
            id_std_split,
            s_std_split.clone(),
            Some(Split::Fixed(5_000)),
            st_std_split.accepted.load(Ordering::Relaxed),
        ),
        (
            "sv2-ext-auto",
            id_ext_auto,
            s_ext_auto.clone(),
            Some(Split::Auto),
            st_ext_auto.accepted.load(Ordering::Relaxed),
        ),
        (
            "sv1-split50",
            id_sv1,
            s_sv1.clone(),
            Some(Split::Fixed(5_000)),
            st_sv1.accepted.load(Ordering::Relaxed),
        ),
    ] {
        let r = run_audit(
            api_url.clone(),
            node_api.clone(),
            chain.clone(),
            hub_npub,
            id,
            script,
            Path::Federation,
            split,
            accepted,
            clock.clone(),
        )
        .await;
        assert!(
            r.ok(),
            "{name} federation audit failed: failures={:?} rules={:?} notes={:?}",
            r.failures,
            r.rules,
            r.notes
        );
        for rule in [1u8, 2, 3, 4, 5, 6] {
            assert_eq!(r.rules[&rule], auditor::Status::Pass, "{name}: rule {rule}");
        }
        assert_ne!(r.rules[&7], auditor::Status::Fail, "{name}: rule 7");
        if split != Some(Split::FEDERATION) {
            assert_eq!(r.rules[&10], auditor::Status::Pass, "{name}: rule 10");
        }
    }

    // Upstream audits (Rules 1-5, 8-10).
    for (name, id, script, split, accepted) in [
        (
            "sv2-ext-up",
            id_ext_up,
            s_ext_up.clone(),
            Some(Split::UPSTREAM),
            st_ext_up.accepted.load(Ordering::Relaxed),
        ),
        (
            "sv2-std-split50",
            id_std_split,
            s_std_split.clone(),
            Some(Split::Fixed(5_000)),
            st_std_split.accepted.load(Ordering::Relaxed),
        ),
        (
            "sv2-ext-auto",
            id_ext_auto,
            s_ext_auto.clone(),
            Some(Split::Auto),
            st_ext_auto.accepted.load(Ordering::Relaxed),
        ),
        (
            "sv1-split50",
            id_sv1,
            s_sv1.clone(),
            Some(Split::Fixed(5_000)),
            st_sv1.accepted.load(Ordering::Relaxed),
        ),
    ] {
        let r = run_audit(
            api_url.clone(),
            node_api.clone(),
            chain.clone(),
            hub_npub,
            id,
            script,
            Path::Upstream,
            split,
            accepted,
            clock.clone(),
        )
        .await;
        assert!(
            r.ok(),
            "{name} upstream audit failed: failures={:?} rules={:?} notes={:?}",
            r.failures,
            r.rules,
            r.notes
        );
        for rule in [1u8, 2, 3, 4, 5, 8, 9] {
            assert_eq!(r.rules[&rule], auditor::Status::Pass, "{name}: rule {rule}");
        }
        assert_ne!(r.rules[&10], auditor::Status::Fail, "{name}: rule 10");
    }

    let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sv2_ingress_over_sv1_btcagent_upstream() {
    let clock = Clock::default();
    let chain = Arc::new(SimChain::with_clock(bits_for(1.0 / 64.0), 2, clock.clone()));
    let mut scfg = sv1_sim::SimConfig::btc_agent();
    scfg.initial_difficulty = POOL_DIFF;
    let sv1_pool = sv1_sim::start(&chain, clock.clone(), scfg).await.unwrap();

    let (key_path, authority) = write_temp_sv2_key("btcagent");
    let l_sv2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sv2_addr = l_sv2.local_addr().unwrap().to_string();

    let mut cfg = hub_config(None, "normal", 1);
    cfg.identity.sv2_authority_key_file = Some(key_path.clone());
    cfg.stratum = vec![sv_port(sv2_addr.clone(), "sv2", "upstream")];
    let mut up = sv1_sim::upstream_cfg(&sv1_pool, "acct.hub", "x");
    up.agent = "btcagent".into();
    cfg.upstream = Some(up);
    cfg.validate().unwrap();

    let hub_key = cfg.hub_key().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(
            cfg.clone(),
            hub_key,
            chain.clone(),
            None,
            None,
            clock.clone(),
        )
        .unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(stratum::run_driver(engine.clone(), tx, 100));
    tokio::spawn(stratum::run_upstream_driver(
        engine.clone(),
        up_tx.clone(),
        100,
    ));
    tokio::spawn(sv2_upstream::run(engine.clone(), up_tx));
    tokio::spawn(sv2_ingress::serve(
        engine.clone(),
        l_sv2,
        cfg.stratum[0].clone(),
        stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx),
        authority.clone(),
    ));

    wait_until(15, "SV1 btcagent upstream job active", || {
        engine
            .lock()
            .unwrap()
            .current_job_on(Path::Upstream)
            .is_some()
            && sv1_pool.pool.stats().connections > 0
    })
    .await;

    let stop = Arc::new(AtomicBool::new(false));
    let s1 = p2wpkh_for(b"btcagent-sv2-std");
    let id1 = address_miner_id(&s1);
    let (_st1, h1) = spawn_cpu_miner(
        CpuMinerCfg {
            addr: sv2_addr.clone(),
            authority: authority.public,
            user_identity: format!("{}.std", pool_sim::address_for(&s1)),
            kind: ChannelKind::Standard,
            roll_version_bits: 0,
            share_delay: Duration::from_millis(10),
        },
        stop.clone(),
    );
    let s2 = p2wpkh_for(b"btcagent-sv2-ext");
    let id2 = address_miner_id(&s2);
    let (_st2, h2) = spawn_cpu_miner(
        CpuMinerCfg {
            addr: sv2_addr.clone(),
            authority: authority.public,
            user_identity: format!("{}.ext", pool_sim::address_for(&s2)),
            kind: ChannelKind::Extended,
            roll_version_bits: 0x0000_2000,
            share_delay: Duration::from_millis(10),
        },
        stop.clone(),
    );

    wait_until(
        20,
        "both SV2 channels registered and accepted via btcagent",
        || {
            count_receipts(&engine, &id1, Path::Upstream) >= 15
                && count_receipts(&engine, &id2, Path::Upstream) >= 15
                && sv1_pool.pool.stats().registered_workers.len() >= 2
        },
    )
    .await;

    stop.store(true, Ordering::SeqCst);
    h1.await.unwrap().unwrap();
    h2.await.unwrap().unwrap();

    // Verify deregistration occurs cleanly on disconnect.
    wait_until(10, "btcagent workers unregistered on SV2 close", || {
        sv1_pool.pool.stats().unregistered_workers.len() >= 2
    })
    .await;

    let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sv2_ingress_hostile_and_edge_cases() {
    let clock = Clock::default();
    let chain = Arc::new(SimChain::with_clock(bits_for(1.0 / 64.0), 2, clock.clone()));
    let (key_path, authority) = write_temp_sv2_key("hostile");
    let l_sv2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sv2_addr = l_sv2.local_addr().unwrap().to_string();

    let mut cfg = hub_config(None, "normal", 1);
    cfg.identity.sv2_authority_key_file = Some(key_path.clone());
    let mut scfg = sv_port(sv2_addr.clone(), "sv2", "federation");
    scfg.max_workers_per_session = 4;
    scfg.start_difficulty = DIFF * 4.0;
    scfg.min_difficulty = DIFF;
    scfg.max_difficulty = DIFF * 16.0;
    cfg.stratum = vec![scfg];
    cfg.split.default = SplitSetting::Percent(0);
    cfg.validate().unwrap();

    let hub_key = cfg.hub_key().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(cfg.clone(), hub_key, chain.clone(), None, None, clock).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (_up_tx, up_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(stratum::run_driver(engine.clone(), tx, 100));
    tokio::spawn(sv2_ingress::serve(
        engine.clone(),
        l_sv2,
        cfg.stratum[0].clone(),
        stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx),
        authority.clone(),
    ));

    wait_until(10, "federation job ready", || {
        engine.lock().unwrap().current_job().is_some()
    })
    .await;

    let timeout = Duration::from_secs(3);
    let miner_addr = pool_sim::address_for(&p2wpkh_for(b"hostile-miner"));

    // 1. Wrong authority pubkey rejected at Noise handshake.
    let wrong_kp = Sv2AuthorityKey::generate();
    let hs_err = sv2_link::noise::connect(&sv2_addr, wrong_kp.public, timeout)
        .await
        .err()
        .expect("wrong authority pubkey must fail handshake");
    assert!(
        matches!(hs_err, sv2_link::Error::Handshake(_)),
        "expected Handshake error, got {hs_err:?}"
    );

    // 2. Oversize frame headers (> 2 KiB downstream cap, and > 64 KiB) rejected
    //    immediately before payload allocation / body.
    for declared_len in [sv2_ingress::MAX_DOWNSTREAM_PAYLOAD + 1, 70_000] {
        let (mut r, mut w) = sv2_link::noise::connect(&sv2_addr, authority.public, timeout)
            .await
            .unwrap();
        w.send_oversize_header_only(0x00, declared_len)
            .await
            .unwrap();
        let closed = tokio::time::timeout(timeout, r.read_message())
            .await
            .expect("hub must close immediately without waiting for body");
        assert!(
            matches!(
                closed,
                Err(sv2_link::Error::Closed | sv2_link::Error::Io(_))
            ),
            "expected close after oversize header ({declared_len}), got {closed:?}"
        );
    }

    // 2b. Non-client-to-server message type (e.g. SetupConnectionSuccess) rejected
    //     immediately in the reader before queueing.
    {
        let mut conn = MinerConn::connect(&sv2_addr, authority.public, 0, timeout)
            .await
            .unwrap();
        conn.send(msg::common(
            sv2_link::common_messages_sv2::SetupConnectionSuccess {
                used_version: 2,
                flags: 0,
            },
        ))
        .await
        .unwrap();
        let closed = conn.recv(timeout).await;
        assert!(
            matches!(
                closed,
                Err(sv2_link::Error::Closed | sv2_link::Error::Io(_))
            ),
            "expected close on disallowed server-to-client message type, got {closed:?}"
        );
    }

    // 3. REQUIRES_WORK_SELECTION refused with unsupported-feature-flags.
    {
        let err = MinerConn::connect(
            &sv2_addr,
            authority.public,
            msg::MINING_FLAG_REQUIRES_WORK_SELECTION,
            timeout,
        )
        .await
        .err()
        .expect("REQUIRES_WORK_SELECTION must be refused");
        assert!(
            matches!(err, sv2_link::Error::SetupRefused { ref code, .. } if code == "unsupported-feature-flags"),
            "got {err:?}"
        );
    }

    // 4-10. Channel limits, min_extranonce_size, UpdateChannel, CloseChannel, bad shares.
    {
        let mut conn = MinerConn::connect(
            &sv2_addr,
            authority.public,
            msg::MINING_FLAG_REQUIRES_VERSION_ROLLING,
            timeout,
        )
        .await
        .unwrap();

        // min_extranonce_size = 16 refused.
        let err = conn
            .open_extended(
                1,
                &format!("{miner_addr}.rig"),
                0.0,
                [0xff; 32],
                16,
                timeout,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, sv2_link::Error::ChannelRefused(ref c) if c == "min-extranonce-size-too-large"),
            "got {err:?}"
        );

        // Malformed user_identity (two '?') refused.
        let err = conn
            .open_standard(
                2,
                &format!("{miner_addr}.rig?split=0?extra"),
                0.0,
                [0xff; 32],
                timeout,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, sv2_link::Error::ChannelRefused(ref c) if c == "invalid-user-identity"),
            "got {err:?}"
        );

        // Open 4 channels up to max_workers_per_session = 4.
        let ch1 = conn
            .open_extended(10, &format!("{miner_addr}.c1"), 0.0, [0xff; 32], 4, timeout)
            .await
            .unwrap();
        assert_eq!(ch1.extranonce_size, 4);
        assert_eq!(ch1.extranonce_prefix.as_ref().len(), 4);
        // Drain initial job + SetNewPrevHash for ch1, capturing job_id.
        let job1_id = loop {
            match conn.recv(timeout).await.unwrap() {
                AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(j))
                    if j.channel_id == ch1.channel_id =>
                {
                    break j.job_id;
                }
                _ => continue,
            }
        };
        let _ = conn.recv(timeout).await.unwrap(); // SetNewPrevHash

        let ch2 = conn
            .open_standard(11, &format!("{miner_addr}.c2"), 0.0, [0xff; 32], timeout)
            .await
            .unwrap();
        assert_eq!(ch2.extranonce_prefix.as_ref().len(), 8);
        let _ = conn
            .open_standard(12, &format!("{miner_addr}.c3"), 0.0, [0xff; 32], timeout)
            .await
            .unwrap();
        let _ = conn
            .open_standard(13, &format!("{miner_addr}.c4"), 0.0, [0xff; 32], timeout)
            .await
            .unwrap();

        // 5th channel refused (channel-capacity-exhausted).
        let err = conn
            .open_standard(14, &format!("{miner_addr}.c5"), 0.0, [0xff; 32], timeout)
            .await
            .unwrap_err();
        assert!(
            matches!(err, sv2_link::Error::ChannelRefused(ref c) if c == "channel-capacity-exhausted"),
            "got {err:?}"
        );

        // UpdateChannel lowering difficulty emits SetTarget + fresh job immediately.
        conn.send(msg::mining(MiningOwned::UpdateChannel(
            UpdateChannelOwned {
                channel_id: ch1.channel_id,
                nominal_hash_rate: 1.0,
                maximum_target: msg::u256(&[0xff; 32]),
            },
        )))
        .await
        .unwrap();
        let got_set_target = loop {
            match conn.recv(timeout).await.unwrap() {
                AnyMessageOwned::Mining(MiningOwned::SetTarget(t))
                    if t.channel_id == ch1.channel_id =>
                {
                    break true;
                }
                _ => continue,
            }
        };
        assert!(got_set_target);

        // Bad extranonce length (3 bytes instead of 4) -> bad-extranonce-size.
        conn.send(msg::mining(MiningOwned::SubmitSharesExtended(
            SubmitSharesExtendedOwned {
                channel_id: ch1.channel_id,
                sequence_number: 1,
                job_id: job1_id,
                nonce: 0,
                ntime: 1_760_000_000,
                version: 0x2000_0000,
                extranonce: msg::b032(vec![1, 2, 3]).unwrap(),
            },
        )))
        .await
        .unwrap();
        loop {
            match conn.recv(timeout).await.unwrap() {
                AnyMessageOwned::Mining(MiningOwned::SubmitSharesError(e))
                    if e.channel_id == ch1.channel_id && e.sequence_number == 1 =>
                {
                    assert_eq!(msg::text(&e.error_code), "bad-extranonce-size");
                    break;
                }
                _ => continue,
            }
        }

        // Version bits outside BIP-320 mask -> version-rolling-not-allowed.
        conn.send(msg::mining(MiningOwned::SubmitSharesExtended(
            SubmitSharesExtendedOwned {
                channel_id: ch1.channel_id,
                sequence_number: 2,
                job_id: job1_id,
                nonce: 0,
                ntime: 1_760_000_000,
                version: 0x0000_0001,
                extranonce: msg::b032(vec![0, 0, 0, 1]).unwrap(),
            },
        )))
        .await
        .unwrap();
        loop {
            match conn.recv(timeout).await.unwrap() {
                AnyMessageOwned::Mining(MiningOwned::SubmitSharesError(e))
                    if e.channel_id == ch1.channel_id && e.sequence_number == 2 =>
                {
                    assert_eq!(msg::text(&e.error_code), "version-rolling-not-allowed");
                    break;
                }
                _ => continue,
            }
        }

        // CloseChannel on ch2, then submit on closed ch2 and unknown 9999 -> invalid-channel-id.
        conn.send(msg::mining(MiningOwned::CloseChannel(CloseChannelOwned {
            channel_id: ch2.channel_id,
            reason_code: msg::str0255("done").unwrap(),
        })))
        .await
        .unwrap();
        for (cid, seq) in [(ch2.channel_id, 10u32), (9999, 11u32)] {
            conn.send(msg::mining(MiningOwned::SubmitSharesStandard(
                SubmitSharesStandardOwned {
                    channel_id: cid,
                    sequence_number: seq,
                    job_id: 1,
                    nonce: 0,
                    ntime: 1_760_000_000,
                    version: 0x2000_0000,
                },
            )))
            .await
            .unwrap();
            loop {
                match conn.recv(timeout).await.unwrap() {
                    AnyMessageOwned::Mining(MiningOwned::SubmitSharesError(e))
                        if e.channel_id == cid && e.sequence_number == seq =>
                    {
                        assert_eq!(msg::text(&e.error_code), "invalid-channel-id");
                        break;
                    }
                    _ => continue,
                }
            }
        }
    }

    // 11. 16 unhandled messages disconnect cleanly.
    {
        let mut conn = MinerConn::connect(&sv2_addr, authority.public, 0, timeout)
            .await
            .unwrap();
        for _ in 0..16 {
            let _ = conn
                .send(msg::mining(MiningOwned::CloseChannel(CloseChannelOwned {
                    channel_id: 4242,
                    reason_code: msg::str0255("spam").unwrap(),
                })))
                .await;
        }
        let closed = conn.recv(timeout).await;
        assert!(
            matches!(
                closed,
                Err(sv2_link::Error::Closed | sv2_link::Error::Io(_))
            ),
            "expected disconnect after 16 unhandled messages, got {closed:?}"
        );
    }

    let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sv2_ingress_channel_budget_and_update_channel_raise() {
    let clock = Clock::default();
    let chain = Arc::new(SimChain::with_clock(bits_for(1.0 / 64.0), 2, clock.clone()));
    let (key_path, authority) = write_temp_sv2_key("budget");
    let l_sv2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sv2_addr = l_sv2.local_addr().unwrap().to_string();

    let mut cfg = hub_config(None, "normal", 1);
    cfg.identity.sv2_authority_key_file = Some(key_path.clone());
    let mut scfg = sv_port(sv2_addr.clone(), "sv2", "federation");
    scfg.max_sessions = 3;
    scfg.max_sessions_per_ip = 2;
    scfg.max_workers_per_session = 4;
    scfg.start_difficulty = DIFF;
    scfg.min_difficulty = DIFF;
    scfg.max_difficulty = DIFF * 8.0;
    scfg.vardiff_target_secs = 15;
    cfg.stratum = vec![scfg];
    cfg.split.default = SplitSetting::Percent(0);
    cfg.validate().unwrap();

    let hub_key = cfg.hub_key().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(cfg.clone(), hub_key, chain.clone(), None, None, clock).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (_up_tx, up_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(stratum::run_driver(engine.clone(), tx.clone(), 100));
    tokio::spawn(sv2_ingress::serve(
        engine.clone(),
        l_sv2,
        cfg.stratum[0].clone(),
        stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx),
        authority.clone(),
    ));

    wait_until(10, "federation job ready", || {
        engine.lock().unwrap().current_job().is_some()
    })
    .await;

    let timeout = Duration::from_secs(3);
    let miner_script = p2wpkh_for(b"budget-miner");
    let miner_id = address_miner_id(&miner_script);
    let miner_addr = pool_sim::address_for(&miner_script);

    // 1. Extra-channel listener budget + first-channel exemption:
    //    max_sessions = 3 => 3 extra channels across the listener, while each
    //    connection's first open channel is exempt.
    let mut c1 = MinerConn::connect(&sv2_addr, authority.public, 0, timeout)
        .await
        .unwrap();
    let mut c2 = MinerConn::connect(&sv2_addr, authority.public, 0, timeout)
        .await
        .unwrap();
    let ch1 = c1
        .open_standard(1, &format!("{miner_addr}.c1"), 0.0, [0xff; 32], timeout)
        .await
        .unwrap();
    let ch2 = c1
        .open_standard(2, &format!("{miner_addr}.c2"), 0.0, [0xff; 32], timeout)
        .await
        .unwrap();
    let _ch3 = c1
        .open_standard(3, &format!("{miner_addr}.c3"), 0.0, [0xff; 32], timeout)
        .await
        .unwrap();
    let _ch4 = c1
        .open_standard(4, &format!("{miner_addr}.c4"), 0.0, [0xff; 32], timeout)
        .await
        .unwrap();
    // c1 now holds 1 exempt + 3 extra channels (listener extra budget = 3 is full).
    // c2's first channel is exempt and STILL succeeds!
    let _c2_first = c2
        .open_standard(5, &format!("{miner_addr}.c2_1"), 0.0, [0xff; 32], timeout)
        .await
        .unwrap();
    // c2's 2nd channel (extra) is refused while extra-channel budget is full.
    let err = c2
        .open_standard(6, &format!("{miner_addr}.c2_2"), 0.0, [0xff; 32], timeout)
        .await
        .unwrap_err();
    assert!(
        matches!(err, sv2_link::Error::ChannelRefused(ref code) if code == "channel-capacity-exhausted"),
        "expected extra-channel budget refusal, got {err:?}"
    );
    // Closing ch2 frees an extra-channel slot so c2's 2nd channel now succeeds.
    c1.send(msg::mining(MiningOwned::CloseChannel(CloseChannelOwned {
        channel_id: ch2.channel_id,
        reason_code: msg::str0255("done").unwrap(),
    })))
    .await
    .unwrap();
    // Small yield for server to process CloseChannel, then c2 succeeds.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _c2_second = c2
        .open_standard(7, &format!("{miner_addr}.c2_2"), 0.0, [0xff; 32], timeout)
        .await
        .unwrap();
    drop(c2);

    // 2. UpdateChannel raise: raise ch1 from DIFF to DIFF * 4, advance tip to create a new
    //    header space, verify SetTarget(raised) + NewMiningJob arrive together, grind & submit
    //    a share on that job, and verify receipt local_target credits at DIFF * 4!
    let raised_diff = DIFF * 4.0;
    let raised_hr = (raised_diff * 4_294_967_296.0 / 15.0) as f32;
    c1.send(msg::mining(MiningOwned::UpdateChannel(
        UpdateChannelOwned {
            channel_id: ch1.channel_id,
            nominal_hash_rate: raised_hr,
            maximum_target: msg::u256(&[0xff; 32]),
        },
    )))
    .await
    .unwrap();
    // Advance tip so the hub issues a new-space job carrying SetTarget(raised) + NewMiningJob.
    chain.advance(1);
    let mut raised_target: Option<[u8; 32]> = None;
    let mut raised_job = None;
    let mut raised_prev = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        match c1.recv(Duration::from_secs(2)).await.unwrap() {
            AnyMessageOwned::Mining(MiningOwned::SetTarget(t))
                if t.channel_id == ch1.channel_id =>
            {
                raised_target = Some(msg::hash(&t.maximum_target));
            }
            AnyMessageOwned::Mining(MiningOwned::NewMiningJob(j))
                if j.channel_id == ch1.channel_id && raised_target.is_some() =>
            {
                raised_job = Some(j);
            }
            AnyMessageOwned::Mining(MiningOwned::SetNewPrevHash(p))
                if p.channel_id == ch1.channel_id && raised_job.is_some() =>
            {
                raised_prev = Some(p);
                break;
            }
            _ => continue,
        }
    }
    let tgt = raised_target.expect("expected SetTarget for raised difficulty on new space");
    let job = raised_job.expect("expected NewMiningJob after SetTarget");
    let prev = raised_prev.expect("expected SetNewPrevHash for new tip");
    let (nonce, version) = sv2_link::miner::grind_standard(
        &msg::hash(&job.merkle_root),
        &msg::hash(&prev.prev_hash),
        job.version,
        prev.nbits,
        prev.min_ntime,
        &tgt,
        1,
        0,
    )
    .expect("grind share at raised target");
    c1.send(msg::mining(MiningOwned::SubmitSharesStandard(
        SubmitSharesStandardOwned {
            channel_id: ch1.channel_id,
            sequence_number: 1,
            job_id: job.job_id,
            nonce,
            ntime: prev.min_ntime,
            version,
        },
    )))
    .await
    .unwrap();
    // Wait for SubmitSharesSuccess.
    loop {
        match c1.recv(timeout).await.unwrap() {
            AnyMessageOwned::Mining(MiningOwned::SubmitSharesSuccess(ok))
                if ok.channel_id == ch1.channel_id =>
            {
                assert_eq!(ok.new_submits_accepted_count, 1);
                break;
            }
            AnyMessageOwned::Mining(MiningOwned::SubmitSharesError(e)) => {
                panic!("unexpected share error: {}", msg::text(&e.error_code));
            }
            _ => continue,
        }
    }
    // Verify receipt weight matches raised_diff (4 * DIFF), not initial DIFF!
    let expected_weight = share_weight(hubledger::target::to_compact(
        hubledger::target::target_from_difficulty(raised_diff),
    )) as u128;
    let (work, n) = work_by_path(&engine, &miner_id);
    assert_eq!(n, 1);
    assert_eq!(
        work[Path::Federation.byte() as usize],
        expected_weight,
        "share after UpdateChannel raise must be credited at raised difficulty"
    );

    let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
}
