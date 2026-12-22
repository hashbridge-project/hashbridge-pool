//! B#6 Slice 2: Arrangement 2 (`allow_miner_accounts`, TDR 06 step 7, amendment 53).
//!
//! 1. `sv2_primary_accounts_split_auto_sv2_ingress_and_rules_1_to_11`:
//!    SV2 primary (`harness::sv2_sim`) + HashBridge node (`harness::pool_sim`) +
//!    SV1 `split`, SV1 `upstream`, and SV2 `split` (`protocol = "sv2"`) listeners
//!    across a UTC midnight:
//!    - `split=50,upstream=alice.s19` (SV1 `split`)
//!    - `split=auto,upstream=Bob.S21` (SV1 `split`, exact case preserved, 1 - f_t = 60% on day 2)
//!    - `path=upstream,upstream=carol.rig1` (SV1 `upstream`, 100% Arrangement 2)
//!    - `?split=50,upstream=dave.sv2` (SV2 ingress `split`, Extended channel)
//!    - `split=50` control Arrangement 1 miner (coexistence)
//!    - Privacy: raw `pool_user`s never appear in `/hub`, `/metrics`, or `/upstream/statements`
//!    - Auditor Rules 1–11 pass (including Rule 11a exact check + Rule 11b `pool_days_file`)
//!
//! 2. `sv1_primary_accounts_and_rules_1_to_11`:
//!    SV1 `btcagent` primary (`harness::sv1_sim`) where the hub runs `btcagent` for
//!    Arrangement 1 while Arrangement 2 accounts open isolated plain SV1 (`AgentMode::Off`)
//!    sessions with password `"x"`. Verifies per-identity pool accounting and Rules 1–11.
//!
//! 3. `refused_capacity_eviction_idle_outage_and_strict_isolation`:
//!    - Refused `pool_user` -> immediate error 24 naming the pool's error code, cached
//!      so a 2nd authorize does not hit the pool.
//!    - `max_miner_accounts = 2` -> 3rd concurrent account refused; disconnecting one
//!      evicts the longest-idle 0-session link for the newcomer; `miner_account_idle_secs`
//!      timeout sweeps idle links on `Engine::tick()`.
//!    - Account outage -> immediate federation routing -> recovery with `account_outages`.
//!    - Strict Isolation: simultaneous refused account, disconnected account, and rejected-share
//!      flood on a third account leave the hub's Arrangement 1 `sv2` state, `upstream_outages`,
//!      and `upstream_pool_periods` 100% untouched.
//!    - Hub Arrangement 1 failover to backup pool `b1` leaves Arrangement 2 accounts mining on
//!      primary!
//!
//! 4. `cheats_skim_account_and_skew_split_caught_alone`:
//!    - `CheatFlags::skim_account` (1-in-4 pool shares withheld, reported accepted) ->
//!      caught by **Rule 11 alone** with `pool_days_file` from the mock pool!
//!    - `CheatFlags::skew_split` on an `upstream=` miner -> caught by **Rule 10 alone**!

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use harness::sv1_sim;
use harness::sv2_sim::{self, SimConfig as Sv2SimConfig};
use hub_api::config::{CheatFlags, SplitSetting, StratumCfg, Sv2AuthorityKey};
use hub_api::split::Split;
use hub_api::{api, fedwatch, node_link, stratum, sv2_ingress, sv2_upstream, Engine, SharedEngine};
use hubledger::account::pool_account_id;
use hubledger::canon::Envelope;
use hubledger::keys::address_miner_id;
use hubledger::target::share_weight;
use hubledger::types::Path;
use hubledger::util::Clock;
use hubledger::Key32;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sv2_link::miner::{spawn_cpu_miner, ChannelKind, CpuMinerCfg};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const TOKEN: &str = "b6-test-token";
const DIFF: f64 = 1.0 / 65536.0;
const POOL_DIFF: f64 = 1.0 / 8192.0;
const DAY_MS: u64 = 86_400_000;
const HUB_USER: &str = "hub.arr1";
const DAY_RECEIPTS: i64 = 650;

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

fn write_temp_sv2_key(tag: &str) -> (PathBuf, Sv2AuthorityKey) {
    let kp = Sv2AuthorityKey::generate();
    let dir = std::env::temp_dir().join(format!(
        "hb-b6-sv2-{tag}-{}-{}",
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

fn write_pool_days_json(tag: &str, entries: &[(u64, u128, u64)]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hb-b6-days-{tag}-{}-{}",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pool-days.json");
    let mut map = serde_json::Map::new();
    for &(day, work, shares) in entries {
        map.insert(
            auditor::day_label(day),
            serde_json::json!({ "work": work.to_string(), "shares": shares }),
        );
    }
    std::fs::write(&path, serde_json::Value::Object(map).to_string()).unwrap();
    path
}

async fn wait_until_info(
    secs: u64,
    what: &str,
    mut f: impl FnMut() -> bool,
    mut info: impl FnMut() -> String,
) {
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out after {secs} s waiting for: {what} (state: {})",
            info()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_until(secs: u64, what: &str, f: impl FnMut() -> bool) {
    wait_until_info(secs, what, f, String::new).await;
}

async fn http_get_text(url: &str) -> String {
    let u = url.to_string();
    tokio::task::spawn_blocking(move || ureq::get(&u).call().unwrap().into_string().unwrap())
        .await
        .unwrap()
}

async fn http_get_verified(api_url: &str, path: &str, hub_npub: Key32) -> Value {
    let url = format!("{api_url}{path}");
    tokio::task::spawn_blocking(move || {
        let env: Envelope = ureq::get(&url)
            .call()
            .unwrap_or_else(|e| panic!("{url}: {e}"))
            .into_json()
            .unwrap();
        assert!(env.verify() && env.hub_npub == hub_npub, "{url}");
        env.body
    })
    .await
    .unwrap()
}

/// Raw SV1 subscribe + authorize helper returning the JSON-RPC response to `mining.authorize`
/// and keeping the TCP stream alive while returned.
struct RawSv1Conn {
    _reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    _writer: tokio::net::tcp::OwnedWriteHalf,
}

impl RawSv1Conn {
    async fn connect_and_authorize(addr: &str, user: &str, pass: &str) -> (Self, Value) {
        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (rh, mut wh) = sock.into_split();
        let mut reader = BufReader::new(rh);
        let sub = "{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"b6-test/1\"]}\n";
        wh.write_all(sub.as_bytes()).await.unwrap();
        let mut line = String::new();
        loop {
            line.clear();
            let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
                .await
                .expect("subscribe reply timeout")
                .unwrap();
            assert!(n > 0, "EOF before subscribe reply");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["id"] == serde_json::json!(1) {
                break;
            }
        }
        let auth = serde_json::json!({
            "id": 2,
            "method": "mining.authorize",
            "params": [user, pass],
        });
        wh.write_all(format!("{auth}\n").as_bytes()).await.unwrap();
        let resp = loop {
            line.clear();
            let n = tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut line))
                .await
                .expect("authorize reply timeout")
                .unwrap();
            assert!(n > 0, "EOF before authorize reply");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["id"] == serde_json::json!(2) {
                break v;
            }
        };
        (
            Self {
                _reader: reader,
                _writer: wh,
            },
            resp,
        )
    }
}

/// Count `(fed_receipts, arr1_up_receipts, account_receipts)` for `miner` in `[from_ms, to_ms)`.
fn count_all_receipts(
    engine: &SharedEngine,
    miner: &Key32,
    from_ms: u64,
    to_ms: u64,
) -> (i64, i64, i64) {
    let from = from_ms.min(i64::MAX as u64) as i64;
    let to = to_ms.min(i64::MAX as u64) as i64;
    let e = engine.lock().unwrap();
    let conn = e.store().conn();
    let fed: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM receipts WHERE npub = ?1 AND path = 'federation' AND unix_ms >= ?2 AND unix_ms < ?3",
            (&miner.0[..], from, to),
            |r| r.get(0),
        )
        .unwrap();
    let up1: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM receipts WHERE npub = ?1 AND path = 'upstream' AND unix_ms >= ?2 AND unix_ms < ?3",
            (&miner.0[..], from, to),
            |r| r.get(0),
        )
        .unwrap();
    let acct: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM account_receipts WHERE npub = ?1 AND unix_ms >= ?2 AND unix_ms < ?3",
            (&miner.0[..], from, to),
            |r| r.get(0),
        )
        .unwrap();
    (fed, up1, acct)
}

/// Receipted work `[fed_work, up_total_work]` in `[from_ms, to_ms)` (including AccountReceipts).
fn work_in_window(
    engine: &SharedEngine,
    miner: &Key32,
    from_ms: u64,
    to_ms: u64,
) -> ([u128; 2], i64) {
    let from = from_ms.min(i64::MAX as u64) as i64;
    let to = to_ms.min(i64::MAX as u64) as i64;
    let e = engine.lock().unwrap();
    let conn = e.store().conn();
    let mut w = [0u128; 2];
    let mut n = 0i64;
    {
        let mut q = conn
            .prepare(
                "SELECT path, local_target FROM receipts WHERE npub = ?1 AND unix_ms >= ?2 AND unix_ms < ?3",
            )
            .unwrap();
        let rows = q
            .query_map((&miner.0[..], from, to), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
            })
            .unwrap();
        for row in rows {
            let (p, t) = row.unwrap();
            w[Path::parse(&p).unwrap().byte() as usize] += share_weight(t) as u128;
            n += 1;
        }
    }
    {
        let mut q = conn
            .prepare(
                "SELECT local_target FROM account_receipts WHERE npub = ?1 AND unix_ms >= ?2 AND unix_ms < ?3",
            )
            .unwrap();
        let rows = q
            .query_map((&miner.0[..], from, to), |r| r.get::<_, u32>(0))
            .unwrap();
        for row in rows {
            w[1] += share_weight(row.unwrap()) as u128;
            n += 1;
        }
    }
    (w, n)
}

fn account_accepted_pool_shares(engine: &SharedEngine, miner: &Key32) -> i64 {
    engine
        .lock()
        .unwrap()
        .store()
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM account_pool_shares WHERE npub = ?1 AND verdict = 'accepted'",
            [&miner.0[..]],
            |r| r.get(0),
        )
        .unwrap()
}

fn upstream_pct(w: [u128; 2]) -> f64 {
    let tot = w[0] + w[1];
    if tot == 0 {
        0.0
    } else {
        w[1] as f64 / tot as f64 * 100.0
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_audit(
    api_url: String,
    node_api: Option<String>,
    chain: Arc<SimChain>,
    hub_npub: Key32,
    id: Key32,
    script: Vec<u8>,
    path: Path,
    split: Option<Split>,
    account: Option<String>,
    pool_days_file: Option<PathBuf>,
    accepted: Option<u64>,
    grace_blocks: u32,
    clock: Clock,
) -> auditor::Report {
    tokio::task::spawn_blocking(move || {
        let mut src = auditor::NodeSources::new(api_url, chain, Some(script.clone()), 0);
        if let Some(node) = node_api.as_deref().filter(|_| path == Path::Federation) {
            src = src.with_p2pool(
                hub_api::p2pool_api::NodeApi::new(node, None, None, "regtest"),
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
                accepted_shares: accepted,
                grace_blocks,
                credit_tolerance_ppm: 0,
                chain: "regtest".into(),
                path,
                known_terms: vec![],
                federation_id: None,
                limits: None,
                split,
                account,
                pool_days_file,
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

fn spawn_sv1_miner(
    port: &str,
    seed: &[u8],
    password: &str,
    stop: Arc<AtomicBool>,
) -> (Key32, Vec<u8>, Arc<hb_miner::client::MinerStats>) {
    let script = p2wpkh_for(seed);
    let stats = Arc::new(hb_miner::client::MinerStats::default());
    let cfg = hb_miner::client::MinerConfig {
        url: port.to_string(),
        user: format!("{}.cpu0", pool_sim::address_for(&script)),
        password: password.into(),
        threads: 2,
    };
    let s = stats.clone();
    std::thread::spawn(move || hb_miner::client::mine_forever(&cfg, stop, s));
    (address_miner_id(&script), script, stats)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn sv2_primary_accounts_split_auto_sv2_ingress_and_rules_1_to_11() {
    let day2: u64 = hubledger::util::now_ms() / DAY_MS + 1;
    let day1: u64 = day2 - 1;
    let start_ms = day2 * DAY_MS - 150_000;
    let clock = Clock::starting_at(start_ms);

    let chain = Arc::new(SimChain::with_clock(
        bits_for(1.0 / 256.0),
        2,
        clock.clone(),
    ));
    let sim = sv2_sim::start(
        &chain,
        Sv2SimConfig {
            channel_target: Some(sv2_sim::target_for(POOL_DIFF)),
            share_batch_size: 4,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let node_stats = Arc::new(Mutex::new(PoolStats::default()));
    let sharechain = pool_sim::Sharechain::new(p2wpkh_for(b"b6 sv2 node"), 3);
    // Give the next UTC day a finalized t-2 source at the normal 1:8 ratio.
    {
        let mut sc = sharechain.lock().unwrap();
        let midnight = day1 as u32 * 86_400;
        for n in 0..40 {
            sc.extend_with_targets(n, midnight - 200 + n * 10, 0x1f00_ffff, 0x1e1f_ffe0);
        }
    }
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_addr = pl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_ipc(
        pl,
        chain.clone(),
        sharechain.clone(),
        // Sample enough hub-shares to judge Rule 7 on the short account trace.
        1.0 / 8192.0,
        node_stats.clone(),
        TOKEN.into(),
    ));
    let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_api = nl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_api(nl, sharechain));

    let (sv2_key_path, sv2_key) = write_temp_sv2_key("sv2-primary");
    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sv2l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let split_port = sl.local_addr().unwrap().to_string();
    let up_port = ul.local_addr().unwrap().to_string();
    let sv2_port = sv2l.local_addr().unwrap().to_string();
    cfg.identity.sv2_authority_key_file = Some(sv2_key_path);
    cfg.stratum = vec![
        sv_port(split_port.clone(), "sv1", "split"),
        sv_port(up_port.clone(), "sv1", "upstream"),
        sv_port(sv2_port.clone(), "sv2", "split"),
    ];
    cfg.wallet.coinbase_maturity = 2;
    cfg.sidecar.node_url = Some(node_addr.clone());
    cfg.sidecar.node_token = Some(TOKEN.into());
    cfg.sidecar.api_url = Some(node_api.clone());
    // Auto target: f = 32,400 / 81,000 = 40% federation -> 60% upstream.
    cfg.split.auto_target_blocks_per_month = 81_000;
    cfg.split.auto_floor_bps = 1_000;
    cfg.split.auto_share_interval_secs = 10;
    let mut u = sv2_sim::upstream_cfg(&sim, HUB_USER);
    u.pool_fee_bps = 200;
    u.settle_days = 0;
    u.allow_miner_accounts = true;
    u.max_miner_accounts = 16;
    let pool_name = u.pools()[0].name.clone();
    cfg.upstream = Some(u);
    cfg.validate().unwrap();

    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
    let hub_script = cfg.payout_script().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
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

    tokio::spawn(stratum::serve(
        engine.clone(),
        sl,
        cfg.stratum[0].clone(),
        stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx),
    ));
    tokio::spawn(stratum::serve(
        engine.clone(),
        ul,
        cfg.stratum[1].clone(),
        stratum::Feeds::for_listener(&cfg.stratum[1], &rx, &up_rx),
    ));
    tokio::spawn(sv2_ingress::serve(
        engine.clone(),
        sv2l,
        cfg.stratum[2].clone(),
        stratum::Feeds::for_listener(&cfg.stratum[2], &rx, &up_rx),
        sv2_key.clone(),
    ));
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", al.local_addr().unwrap());
    tokio::spawn(api::serve(engine.clone(), al));

    // Background block producer (every 2 s).
    let block_stop = Arc::new(AtomicBool::new(false));
    {
        let chain = chain.clone();
        let stop = block_stop.clone();
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_secs(2)).await;
                chain.advance_with_fees(1, 25_000);
            }
        });
    }

    // Wait for both paths + terms in force (arrangements = [1, 2]).
    wait_until(20, "hub upstream + federation + terms ready", || {
        let e = engine.lock().unwrap();
        e.current_job_on(Path::Federation).is_some()
            && e.current_job_on(Path::Upstream).is_some()
            && e.upstream_session_up()
            && e.miner_accounts_in_force()
    })
    .await;

    // Verify /hub reports arrangements [1, 2] and allow_miner_accounts = true.
    let hub_info = http_get_verified(&api_url, "/hub", hub_npub).await;
    assert_eq!(
        hub_info["upstream"]["allow_miner_accounts"],
        serde_json::json!(true)
    );
    assert_eq!(
        hub_info["upstream"]["arrangements"],
        serde_json::json!([1, 2])
    );

    let stop = Arc::new(AtomicBool::new(false));
    // 1. SV1 split=50,upstream=alice.s19
    let (alice_id, alice_script, alice_stats) = spawn_sv1_miner(
        &split_port,
        b"b6-alice",
        "split=50,upstream=alice.s19",
        stop.clone(),
    );
    // 2. SV1 split=auto,upstream=Bob.S21 (mixed ASCII case preserved!)
    let (bob_id, bob_script, bob_stats) = spawn_sv1_miner(
        &split_port,
        b"b6-bob",
        "split=auto,upstream=Bob.S21",
        stop.clone(),
    );
    // 3. SV1 path=upstream,upstream=carol.rig1 (100% Arrangement 2 on upstream port)
    let (carol_id, carol_script, carol_stats) = spawn_sv1_miner(
        &up_port,
        b"b6-carol",
        "path=upstream,upstream=carol.rig1",
        stop.clone(),
    );
    // 4. Control Arrangement 1 miner on SV1 split=50
    let (ctrl_id, ctrl_script, ctrl_stats) =
        spawn_sv1_miner(&split_port, b"b6-ctrl", "split=50", stop.clone());
    // Wait for SV1 account links (alice, Bob, carol) to open before spawning dave
    // so simultaneous localhost opens do not trip the MAX_PENDING_PER_IP = 2 cap
    // (`spawn_cpu_miner` does not retry after OpenMiningChannelError).
    wait_until(15, "alice, Bob, carol account links active", || {
        let e = engine.lock().unwrap();
        ["alice.s19", "Bob.S21", "carol.rig1"].iter().all(|u| {
            e.accounts
                .links
                .get(*u)
                .is_some_and(|l| l.state == hub_api::accounts::AccountStatus::Active)
        })
    })
    .await;
    // 5. SV2 ingress Extended channel with `?split=50,upstream=dave.sv2`
    let dave_script = p2wpkh_for(b"b6-dave");
    let dave_id = address_miner_id(&dave_script);
    let dave_user = format!(
        "{}.sv2rig?split=50,upstream=dave.sv2",
        pool_sim::address_for(&dave_script)
    );
    let (dave_stats, _dave_task) = spawn_cpu_miner(
        CpuMinerCfg {
            addr: sv2_port.clone(),
            authority: sv2_key.public,
            user_identity: dave_user,
            kind: ChannelKind::Extended,
            roll_version_bits: 0x0000_8000,
            share_delay: Duration::from_millis(1),
        },
        stop.clone(),
    );

    // Day 1: wait for hub-shares on node + all accounts producing pool shares.
    // R1: Lower hub-share threshold from 15 to 8 (still covers split=auto & Rules 6/7)
    // and print elapsed wait so loaded-CPU margin is visible.
    let day1_wait_t0 = std::time::Instant::now();
    wait_until_info(
        180,
        "day 1 activity across all 5 miners",
        || {
            node_stats.lock().unwrap().accepted.len() >= 8
                && account_accepted_pool_shares(&engine, &alice_id) >= 5
                && account_accepted_pool_shares(&engine, &bob_id) >= 5
                && account_accepted_pool_shares(&engine, &carol_id) >= 5
                && account_accepted_pool_shares(&engine, &dave_id) >= 5
                && count_all_receipts(&engine, &ctrl_id, 0, u64::MAX).1 >= 20
        },
        || {
            format!(
                "node={} alice_aps={} bob_aps={} carol_aps={} dave_aps={} dave_acc={} dave_rej={} dave_rcpts={:?} ctrl_rcpts={:?}",
                node_stats.lock().unwrap().accepted.len(),
                account_accepted_pool_shares(&engine, &alice_id),
                account_accepted_pool_shares(&engine, &bob_id),
                account_accepted_pool_shares(&engine, &carol_id),
                account_accepted_pool_shares(&engine, &dave_id),
                dave_stats.accepted.load(Ordering::Relaxed),
                dave_stats.rejected.load(Ordering::Relaxed),
                count_all_receipts(&engine, &dave_id, 0, u64::MAX),
                count_all_receipts(&engine, &ctrl_id, 0, u64::MAX),
            )
        },
    )
    .await;
    eprintln!(
        "accounts day-1 wait completed in {:.2}s (node={})",
        day1_wait_t0.elapsed().as_secs_f64(),
        node_stats.lock().unwrap().accepted.len()
    );

    // Privacy invariant: raw `pool_user`s must NEVER appear on /hub, /metrics, or /upstream/statements.
    let hub_text = http_get_text(&format!("{api_url}/hub")).await;
    let metrics_text = http_get_text(&format!("{api_url}/metrics")).await;
    let stmt_text = http_get_text(&format!("{api_url}/upstream/statements?from=0")).await;
    for raw_user in ["alice.s19", "Bob.S21", "carol.rig1", "dave.sv2"] {
        assert!(!hub_text.contains(raw_user), "/hub leaked {raw_user}");
        assert!(
            !metrics_text.contains(raw_user),
            "/metrics leaked {raw_user}"
        );
        assert!(
            !stmt_text.contains(raw_user),
            "/upstream/statements leaked {raw_user}"
        );
    }
    assert!(metrics_text.contains("hb_account_links_active 4"));

    // Snapshot Day 1 pool (shares, work) per identity before crossing midnight into Day 2.
    // Advance clock to Day 2 + 5 minutes so node shares cross midnight and split=auto updates.
    let (alice_d1_shares, alice_d1_work) = sim.identity_accounting("alice.s19");
    let (carol_d1_shares, carol_d1_work) = sim.identity_accounting("carol.rig1");
    let (dave_d1_shares, dave_d1_work) = sim.identity_accounting("dave.sv2");

    // Wait briefly for in-flight Day 1 shares to settle, then move clock past Day 2 midnight.
    clock.advance_ms(300_000);
    chain.advance_with_fees(1, 25_000);

    // Wait for `split=auto` to compute Day 2's fraction (`f = 40%` -> `upstream = 60%`).
    wait_until_info(
        120,
        "split=auto computed for day 2",
        || {
            let e = engine.lock().unwrap();
            e.store()
                .split_auto_latest()
                .unwrap()
                .is_some_and(|r| r.auto.day == day2)
                && e.split_bps(Split::Auto) == 6_000
        },
        || {
            let e = engine.lock().unwrap();
            format!(
                "latest={:?} bps={} node_acc={} now_day={}",
                e.store().split_auto_latest().unwrap().map(|r| (
                    r.auto.day,
                    r.auto.f_bps,
                    r.auto.shares
                )),
                e.split_bps(Split::Auto),
                node_stats.lock().unwrap().accepted.len(),
                clock.now_ms() / DAY_MS,
            )
        },
    )
    .await;

    // Wait for enough receipts on Day 2 after `split=auto` updates so full-day
    // work balances tightly to 60% and Rule 10 has >= 500 receipts/day.
    let d2_start = day2 * DAY_MS;
    let d2_end = (day2 + 1) * DAY_MS;
    let since_d2_auto = clock.now_ms();
    wait_until(
        300,
        "day 2 receipts for split=50 and split=auto miners",
        || {
            work_in_window(&engine, &alice_id, d2_start, d2_end).1 >= DAY_RECEIPTS
                && work_in_window(&engine, &bob_id, d2_start, d2_end).1 >= DAY_RECEIPTS
                && work_in_window(&engine, &bob_id, since_d2_auto, d2_end).1 >= 500
                && work_in_window(&engine, &ctrl_id, d2_start, d2_end).1 >= DAY_RECEIPTS
                && work_in_window(&engine, &dave_id, d2_start, d2_end).1 >= 600
        },
    )
    .await;

    // Stop miners cleanly and drain remaining pool acks.
    stop.store(true, Ordering::SeqCst);
    block_stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(600)).await;

    // Verify Carol (100% upstream account) has ZERO Arrangement 1 receipts and >0 AccountReceipts.
    let (c_fed, c_up1, c_acct) = count_all_receipts(&engine, &carol_id, 0, u64::MAX);
    assert_eq!(c_fed, 0, "carol on upstream port had federation receipts");
    assert_eq!(c_up1, 0, "carol had arrangement-1 receipts");
    assert!(c_acct > 0, "carol must have account receipts");

    // Verify exact case preservation on Bob.S21: sim saw shares under "Bob.S21", NOT "bob.s21".
    let (bob_sim_n, _) = sim.identity_accounting("Bob.S21");
    assert!(
        bob_sim_n > 0,
        "sim must see shares under exact-case Bob.S21"
    );
    assert_eq!(sim.identity_accounting("bob.s21").0, 0);

    // Verify Day 2 splits land within 2% of targets.
    let alice_w = work_in_window(&engine, &alice_id, d2_start, d2_end);
    let bob_w = work_in_window(&engine, &bob_id, d2_start, d2_end);
    let dave_w = work_in_window(&engine, &dave_id, d2_start, d2_end);
    let alice_pct = upstream_pct(alice_w.0);
    let bob_pct = upstream_pct(bob_w.0);
    let dave_pct = upstream_pct(dave_w.0);
    let bob_aid = pool_account_id(&pool_name, "Bob.S21");
    let bob_outages = engine
        .lock()
        .unwrap()
        .store()
        .account_outages_for_ids(&[bob_aid], 0, u64::MAX)
        .unwrap();
    let bob_aps_all: Vec<(String, String, i64)> = {
        let e = engine.lock().unwrap();
        let mut q = e
            .store()
            .conn()
            .prepare("SELECT verdict, COALESCE(code,''), COUNT(*) FROM account_pool_shares WHERE npub = ?1 GROUP BY 1,2")
            .unwrap();
        q.query_map([&bob_id.0[..]], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert!(
        (alice_pct - 50.0).abs() <= 2.0,
        "alice split=50 day2 upstream {alice_pct:.2}% (w={alice_w:?})"
    );
    assert!(
        (bob_pct - 60.0).abs() <= 2.0,
        "bob split=auto day2 upstream {bob_pct:.2}% (expected 60%, w={bob_w:?}, outages={bob_outages:?}, aps={bob_aps_all:?})"
    );
    assert!(
        (dave_pct - 50.0).abs() <= 2.0,
        "dave sv2 split=50 day2 upstream {dave_pct:.2}% (w={dave_w:?})"
    );

    // Capture exact per-day pool (work, shares) from sim for Rule 11(b) pool_days_file!
    // Use per-day accepted totals from sim (total minus day1 snapshot for day2).
    let (alice_tot_shares, alice_tot_work) = sim.identity_accounting("alice.s19");
    let (carol_tot_shares, carol_tot_work) = sim.identity_accounting("carol.rig1");
    let (dave_tot_shares, dave_tot_work) = sim.identity_accounting("dave.sv2");
    let alice_days_file = write_pool_days_json(
        "alice",
        &[
            (day1, alice_d1_work, alice_d1_shares),
            (
                day2,
                alice_tot_work.saturating_sub(alice_d1_work),
                alice_tot_shares.saturating_sub(alice_d1_shares),
            ),
        ],
    );
    let carol_days_file = write_pool_days_json(
        "carol",
        &[
            (day1, carol_d1_work, carol_d1_shares),
            (
                day2,
                carol_tot_work.saturating_sub(carol_d1_work),
                carol_tot_shares.saturating_sub(carol_d1_shares),
            ),
        ],
    );
    let dave_days_file = write_pool_days_json(
        "dave",
        &[
            (day1, dave_d1_work, dave_d1_shares),
            (
                day2,
                dave_tot_work.saturating_sub(dave_d1_work),
                dave_tot_shares.saturating_sub(dave_d1_shares),
            ),
        ],
    );

    // Verify /upstream/accounts/:miner returns expected account_id, no raw pool_user,
    // and lightweight per-day aggregates (no unbounded inline `shares` array, M1),
    // while /upstream/accounts/:miner/pool_shares paginates individual shares.
    let alice_summary = http_get_verified(
        &api_url,
        &format!("/upstream/accounts/{}?from=0", alice_id.hex()),
        hub_npub,
    )
    .await;
    let expected_alice_aid = pool_account_id(&pool_name, "alice.s19");
    assert_eq!(
        alice_summary["accounts"][0]["account_id"],
        serde_json::json!(expected_alice_aid)
    );
    assert!(!alice_summary.to_string().contains("alice.s19"));
    for d in alice_summary["days"].as_array().unwrap() {
        assert!(
            d.get("shares").is_none(),
            "M1: /upstream/accounts/:miner must not inline unbounded shares: {d}"
        );
    }
    let alice_ps_page = http_get_verified(
        &api_url,
        &format!(
            "/upstream/accounts/{}/pool_shares?after=0&limit=3",
            alice_id.hex()
        ),
        hub_npub,
    )
    .await;
    assert_eq!(alice_ps_page["shares"].as_array().unwrap().len(), 3);
    assert!(
        alice_ps_page["next"].as_u64().is_some(),
        "M1: /pool_shares?limit=3 must return next cursor"
    );

    // Move clock past Day 2 midnight so Day 1 and Day 2 are finished for Rules 10 & 11(b),
    // and mature any pending federation/upstream payouts.
    clock.advance_ms(DAY_MS as i64);
    for _ in 0..12 {
        chain.advance_with_fees(1, 25_000);
    }
    wait_until(20, "upstream day 2 settled for control miner", || {
        engine.lock().unwrap().store().last_settled_day().unwrap() >= Some(day2)
    })
    .await;
    // Pay the hub as the FPPS pool for Arrangement 1 obligations so Rule 5 passes on ctrl.
    let owed: u64 = engine
        .lock()
        .unwrap()
        .state
        .balances
        .values()
        .filter(|&&v| v > 0)
        .map(|&v| v as u64)
        .sum();
    if owed > 0 {
        chain.pay_external(&hub_script, owed.saturating_add(500_000));
        chain.advance(4);
    }
    wait_until(15, "distributions confirmed", || {
        let mut e = engine.lock().unwrap();
        e.tick();
        e.state.balance(&ctrl_id) < 50_000
            && e.state.balance(&alice_id) < 50_000
            && e.state.balance(&bob_id) < 50_000
            && e.state.balance(&dave_id) < 50_000
    })
    .await;
    chain.advance(4);

    // ---- Run Auditor Rules 1–11 for every miner ----
    // 1. Alice (SV1 split=50, upstream=alice.s19, with pool_days_file -> Rules 1..7, 10, 11 pass!)
    let r_alice = run_audit(
        api_url.clone(),
        Some(node_api.clone()),
        chain.clone(),
        hub_npub,
        alice_id,
        alice_script,
        Path::Federation,
        Some(Split::Fixed(5_000)),
        Some("alice.s19".into()),
        Some(alice_days_file),
        Some(alice_stats.accepted.load(Ordering::Relaxed)),
        2,
        clock.clone(),
    )
    .await;
    assert!(
        r_alice.ok(),
        "alice federation audit failed: failures={:?} rules={:?} notes={:?}",
        r_alice.failures,
        r_alice.rules,
        r_alice.notes
    );
    assert_eq!(r_alice.rules[&2], auditor::Status::Pass);
    assert_eq!(r_alice.rules[&10], auditor::Status::Pass);
    assert_eq!(r_alice.rules[&11], auditor::Status::Pass);
    assert!(r_alice.account.as_ref().unwrap().pool_statement_checked);

    // 2. Bob (SV1 split=auto, upstream=Bob.S21 -> Rules 1..7, 10, 11 pass!)
    let r_bob = run_audit(
        api_url.clone(),
        Some(node_api.clone()),
        chain.clone(),
        hub_npub,
        bob_id,
        bob_script,
        Path::Federation,
        Some(Split::Auto),
        Some("Bob.S21".into()),
        None,
        Some(bob_stats.accepted.load(Ordering::Relaxed)),
        2,
        clock.clone(),
    )
    .await;
    assert!(
        r_bob.ok(),
        "bob federation audit failed: failures={:?} rules={:?} notes={:?}",
        r_bob.failures,
        r_bob.rules,
        r_bob.notes
    );
    assert_eq!(r_bob.rules[&10], auditor::Status::Pass);
    assert_eq!(r_bob.rules[&11], auditor::Status::Pass);

    // 3. Carol (SV1 upstream-only, upstream=carol.rig1 -> Upstream audit Rules 2, 8, 11 pass!)
    let r_carol = run_audit(
        api_url.clone(),
        None,
        chain.clone(),
        hub_npub,
        carol_id,
        carol_script,
        Path::Upstream,
        None,
        Some("carol.rig1".into()),
        Some(carol_days_file),
        Some(carol_stats.accepted.load(Ordering::Relaxed)),
        2,
        clock.clone(),
    )
    .await;
    assert!(
        r_carol.ok(),
        "carol upstream audit failed: failures={:?} rules={:?} notes={:?}",
        r_carol.failures,
        r_carol.rules,
        r_carol.notes
    );
    assert_eq!(r_carol.rules[&2], auditor::Status::Pass);
    assert_eq!(r_carol.rules[&11], auditor::Status::Pass);

    // 4. Dave (SV2 ingress ?split=50,upstream=dave.sv2 -> Rules 1..7, 10, 11 pass!)
    let r_dave = run_audit(
        api_url.clone(),
        Some(node_api.clone()),
        chain.clone(),
        hub_npub,
        dave_id,
        dave_script,
        Path::Federation,
        Some(Split::Fixed(5_000)),
        Some("dave.sv2".into()),
        Some(dave_days_file),
        Some(dave_stats.accepted.load(Ordering::Relaxed)),
        2,
        clock.clone(),
    )
    .await;
    assert!(
        r_dave.ok(),
        "dave sv2 audit failed: failures={:?} rules={:?} notes={:?}",
        r_dave.failures,
        r_dave.rules,
        r_dave.notes
    );
    assert_eq!(r_dave.rules[&10], auditor::Status::Pass);
    assert_eq!(r_dave.rules[&11], auditor::Status::Pass);

    // 5. Control Arrangement 1 miner (split=50, no account -> Rules 1..10 pass, Rule 11 N/A)
    let r_ctrl_fed = run_audit(
        api_url.clone(),
        Some(node_api.clone()),
        chain.clone(),
        hub_npub,
        ctrl_id,
        ctrl_script.clone(),
        Path::Federation,
        Some(Split::Fixed(5_000)),
        None,
        None,
        Some(ctrl_stats.accepted.load(Ordering::Relaxed)),
        2,
        clock.clone(),
    )
    .await;
    assert!(
        r_ctrl_fed.ok(),
        "ctrl fed audit failed: failures={:?} rules={:?} notes={:?}",
        r_ctrl_fed.failures,
        r_ctrl_fed.rules,
        r_ctrl_fed.notes
    );
    assert_eq!(r_ctrl_fed.rules[&10], auditor::Status::Pass);
    assert_eq!(r_ctrl_fed.rules[&11], auditor::Status::NotApplicable);

    let r_ctrl_up = run_audit(
        api_url.clone(),
        None,
        chain.clone(),
        hub_npub,
        ctrl_id,
        ctrl_script,
        Path::Upstream,
        None,
        None,
        None,
        Some(ctrl_stats.accepted.load(Ordering::Relaxed)),
        2,
        clock.clone(),
    )
    .await;
    assert!(
        r_ctrl_up.ok(),
        "ctrl up audit failed: failures={:?} rules={:?} notes={:?}",
        r_ctrl_up.failures,
        r_ctrl_up.rules,
        r_ctrl_up.notes
    );
    assert_eq!(r_ctrl_up.rules[&8], auditor::Status::Pass);
    assert_eq!(r_ctrl_up.rules[&9], auditor::Status::Pass);
    assert_eq!(r_ctrl_up.rules[&11], auditor::Status::NotApplicable);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn sv1_primary_accounts_and_rules_1_to_11() {
    const HUB_SHARE_DIFF: f64 = 1.0 / 16384.0;
    let day1: u64 = hubledger::util::now_ms() / DAY_MS + 1;
    let start_ms = day1 * DAY_MS + 60_000;
    let clock = Clock::starting_at(start_ms);

    let chain = Arc::new(SimChain::with_clock(
        bits_for(1.0 / 256.0),
        2,
        clock.clone(),
    ));
    let mut sv1_cfg = sv1_sim::SimConfig::btc_agent();
    sv1_cfg.initial_difficulty = POOL_DIFF;
    let sim = sv1_sim::start(&chain, clock.clone(), sv1_cfg)
        .await
        .unwrap();

    let node_stats = Arc::new(Mutex::new(PoolStats::default()));
    let sharechain = pool_sim::Sharechain::new(p2wpkh_for(b"b6 sv1 node"), 3);
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_addr = pl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_ipc(
        pl,
        chain.clone(),
        sharechain.clone(),
        // Sample enough hub-shares to judge Rule 7 on the short account trace.
        HUB_SHARE_DIFF,
        node_stats.clone(),
        TOKEN.into(),
    ));
    let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node_api = nl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_api(nl, sharechain));

    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let split_port = sl.local_addr().unwrap().to_string();
    cfg.stratum = vec![sv_port(split_port.clone(), "sv1", "split")];
    cfg.wallet.coinbase_maturity = 2;
    cfg.sidecar.node_url = Some(node_addr.clone());
    cfg.sidecar.node_token = Some(TOKEN.into());
    cfg.sidecar.api_url = Some(node_api.clone());
    let mut u = sv1_sim::upstream_cfg(&sim, HUB_USER, "hub-secret");
    u.pool_fee_bps = 200;
    u.settle_days = 0;
    u.allow_miner_accounts = true;
    cfg.upstream = Some(u);
    cfg.validate().unwrap();

    let key = cfg.hub_key().unwrap();
    let hub_npub = key.pubkey();
    let hub_script = cfg.payout_script().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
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
    tokio::spawn(stratum::serve(
        engine.clone(),
        sl,
        cfg.stratum[0].clone(),
        stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx),
    ));
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", al.local_addr().unwrap());
    tokio::spawn(api::serve(engine.clone(), al));

    wait_until(20, "SV1 hub ready", || {
        let e = engine.lock().unwrap();
        e.current_job_on(Path::Federation).is_some()
            && e.current_job_on(Path::Upstream).is_some()
            && e.upstream_session_up()
            && e.miner_accounts_in_force()
    })
    .await;

    let stop = Arc::new(AtomicBool::new(false));
    // Periodic chain advance so both node_link and sv1_sim issue fresh jobs and
    // split=50 routers switch evenly between Federation and Upstream.
    {
        let chain = chain.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_secs(2)).await;
                chain.advance_with_fees(1, 25_000);
            }
        });
    }
    let (eve_id, eve_script, eve_stats) = spawn_sv1_miner(
        &split_port,
        b"b6-eve",
        "split=50,upstream=eve.s19",
        stop.clone(),
    );
    let (ctrl_id, ctrl_script, ctrl_stats) =
        spawn_sv1_miner(&split_port, b"b6-sv1-ctrl", "split=50", stop.clone());

    let d1_start = day1 * DAY_MS;
    let d1_end = (day1 + 1) * DAY_MS;
    wait_until_info(
        300,
        "SV1 primary day 1 receipts",
        || {
            work_in_window(&engine, &eve_id, d1_start, d1_end).1 >= 600
                && account_accepted_pool_shares(&engine, &eve_id) >= 20
                && work_in_window(&engine, &ctrl_id, d1_start, d1_end).1 >= 600
                && sim.pool.identity_accounting(HUB_USER).0 >= 10
                && pool_sim::enough_work_for_rule7(&engine.lock().unwrap(), HUB_SHARE_DIFF)
        },
        || {
            format!(
                "eve_w={} eve_aps={} eve_rcpts={:?} ctrl_w={} ctrl_rcpts={:?} hub_sim={:?} eve_sim={:?}",
                work_in_window(&engine, &eve_id, d1_start, d1_end).1,
                account_accepted_pool_shares(&engine, &eve_id),
                count_all_receipts(&engine, &eve_id, 0, u64::MAX),
                work_in_window(&engine, &ctrl_id, d1_start, d1_end).1,
                count_all_receipts(&engine, &ctrl_id, 0, u64::MAX),
                sim.pool.identity_accounting(HUB_USER),
                sim.pool.identity_accounting("eve.s19"),
            )
        },
    )
    .await;

    stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;

    let (_, eve_up1, eve_acct) = count_all_receipts(&engine, &eve_id, 0, u64::MAX);
    assert_eq!(
        eve_up1, 0,
        "eve must have 0 arrangement-1 upstream receipts"
    );
    assert!(eve_acct > 0);
    let (eve_sim_n, eve_sim_work) = sim.pool.identity_accounting("eve.s19");
    assert!(
        eve_sim_n >= 20,
        "SV1 mock pool saw {eve_sim_n} shares for eve.s19"
    );
    let eve_days_file = write_pool_days_json("eve-sv1", &[(day1, eve_sim_work, eve_sim_n)]);

    // Move past Day 1 midnight so Day 1 is finished.
    clock.advance_ms(DAY_MS as i64);
    for _ in 0..8 {
        chain.advance_with_fees(1, 25_000);
    }

    let r_eve = run_audit(
        api_url.clone(),
        Some(node_api.clone()),
        chain.clone(),
        hub_npub,
        eve_id,
        eve_script,
        Path::Federation,
        Some(Split::Fixed(5_000)),
        Some("eve.s19".into()),
        Some(eve_days_file),
        Some(eve_stats.accepted.load(Ordering::Relaxed)),
        20,
        clock.clone(),
    )
    .await;
    assert!(
        r_eve.ok(),
        "eve SV1 primary audit failed: failures={:?} rules={:?} notes={:?}",
        r_eve.failures,
        r_eve.rules,
        r_eve.notes
    );
    assert_eq!(r_eve.rules[&2], auditor::Status::Pass);
    assert_eq!(r_eve.rules[&10], auditor::Status::Pass);
    assert_eq!(r_eve.rules[&11], auditor::Status::Pass);

    let r_ctrl = run_audit(
        api_url.clone(),
        Some(node_api.clone()),
        chain.clone(),
        hub_npub,
        ctrl_id,
        ctrl_script,
        Path::Federation,
        Some(Split::Fixed(5_000)),
        None,
        None,
        Some(ctrl_stats.accepted.load(Ordering::Relaxed)),
        20,
        clock.clone(),
    )
    .await;
    assert!(
        r_ctrl.ok(),
        "ctrl SV1 primary audit failed: failures={:?} rules={:?} notes={:?}",
        r_ctrl.failures,
        r_ctrl.rules,
        r_ctrl.notes
    );
    assert_eq!(r_ctrl.rules[&10], auditor::Status::Pass);
    assert_eq!(r_ctrl.rules[&11], auditor::Status::NotApplicable);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn refused_capacity_eviction_idle_outage_and_strict_isolation() {
    let clock = Clock::starting_at((hubledger::util::now_ms() / DAY_MS + 1) * DAY_MS + 60_000);
    let chain = Arc::new(SimChain::with_clock(
        bits_for(1.0 / 256.0),
        2,
        clock.clone(),
    ));
    let primary = sv2_sim::start(
        &chain,
        Sv2SimConfig {
            channel_target: Some(sv2_sim::target_for(DIFF)),
            share_batch_size: 2,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let backup = sv2_sim::start(
        &chain,
        Sv2SimConfig {
            channel_target: Some(sv2_sim::target_for(DIFF)),
            share_batch_size: 2,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let split_port = sl.local_addr().unwrap().to_string();
    cfg.stratum = vec![sv_port(split_port.clone(), "sv1", "split")];
    cfg.split.default = SplitSetting::Percent(50);
    let mut u = sv2_sim::upstream_cfg(&primary, HUB_USER);
    u.allow_miner_accounts = true;
    u.max_miner_accounts = 2;
    u.miner_account_idle_secs = 60;
    u.miner_account_open_secs = 5;
    u.failover_secs = 2;
    u.retry_secs = 1;
    u.backup.push(sv2_sim::backup_cfg(&backup, "b1", HUB_USER));
    let primary_name = u.pools()[0].name.clone();
    cfg.upstream = Some(u);
    cfg.validate().unwrap();

    let key = cfg.hub_key().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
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
    tokio::spawn(hub_api::engine::fpps::run(engine.clone(), 100));
    tokio::spawn(stratum::serve(
        engine.clone(),
        sl,
        cfg.stratum[0].clone(),
        stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx),
    ));

    wait_until(20, "hub primary ready", || {
        let e = engine.lock().unwrap();
        e.current_job_on(Path::Federation).is_some()
            && e.current_job_on(Path::Upstream).is_some()
            && e.upstream_session_up()
            && e.miner_accounts_in_force()
    })
    .await;

    let miner_addr = |seed: &[u8]| format!("{}.r0", pool_sim::address_for(&p2wpkh_for(seed)));

    // 1. Refused pool_user -> error 24 naming pool's code, cached so 2nd attempt never hits pool.
    primary.update_faults(|f| {
        f.refuse_identities
            .insert("bad.user".into(), "invalid-user-identity".into());
    });
    let (_, resp1) =
        RawSv1Conn::connect_and_authorize(&split_port, &miner_addr(b"bad1"), "upstream=bad.user")
            .await;
    assert_eq!(resp1["error"][0], serde_json::json!(24), "{resp1}");
    assert!(
        resp1["error"][1]
            .as_str()
            .unwrap_or("")
            .contains("invalid-user-identity"),
        "error must name pool's refusal code: {resp1}"
    );
    let attempts_1 = primary
        .log()
        .open_attempts
        .get("bad.user")
        .copied()
        .unwrap_or(0);
    assert_eq!(attempts_1, 1, "first authorize must hit pool once");

    let (_, resp2) =
        RawSv1Conn::connect_and_authorize(&split_port, &miner_addr(b"bad2"), "upstream=bad.user")
            .await;
    assert_eq!(resp2["error"][0], serde_json::json!(24), "{resp2}");
    let attempts_2 = primary
        .log()
        .open_attempts
        .get("bad.user")
        .copied()
        .unwrap_or(0);
    assert_eq!(
        attempts_2, 1,
        "cached refusal must NOT contact the pool a second time"
    );

    // 2. Capacity (max_miner_accounts = 2) + eviction of longest-idle 0-session link + idle sweep.
    let (conn_a, ra) =
        RawSv1Conn::connect_and_authorize(&split_port, &miner_addr(b"capA"), "upstream=acct.a")
            .await;
    assert_eq!(ra["result"], serde_json::json!(true), "{ra}");
    let (conn_b, rb) =
        RawSv1Conn::connect_and_authorize(&split_port, &miner_addr(b"capB"), "upstream=acct.b")
            .await;
    assert_eq!(rb["result"], serde_json::json!(true), "{rb}");

    // Both slots in use -> 3rd account refused.
    let (_, rc_fail) =
        RawSv1Conn::connect_and_authorize(&split_port, &miner_addr(b"capC"), "upstream=acct.c")
            .await;
    assert!(
        rc_fail["error"].is_array(),
        "3rd concurrent account must be refused when max_miner_accounts=2: {rc_fail}"
    );

    // Drop conn_a so acct.a becomes idle (0 sessions), then acct.c evicts acct.a!
    drop(conn_a);
    wait_until(5, "acct.a session released", || {
        engine.lock().unwrap().accounts.active_count() == 2
            && engine
                .lock()
                .unwrap()
                .accounts
                .links
                .get("acct.a")
                .is_some_and(|e| e.sessions == 0)
    })
    .await;
    let (conn_c, rc_ok) =
        RawSv1Conn::connect_and_authorize(&split_port, &miner_addr(b"capC"), "upstream=acct.c")
            .await;
    assert_eq!(rc_ok["result"], serde_json::json!(true), "{rc_ok}");
    assert!(
        !engine.lock().unwrap().accounts.links.contains_key("acct.a"),
        "acct.a should have been evicted"
    );

    // Drop conn_b and conn_c, advance clock past miner_account_idle_secs (60s), tick -> swept!
    drop(conn_b);
    drop(conn_c);
    wait_until(5, "acct.b and acct.c sessions released", || {
        let e = engine.lock().unwrap();
        e.accounts.links.values().all(|l| l.sessions == 0)
    })
    .await;
    clock.advance_ms(65_000);
    {
        let mut e = engine.lock().unwrap();
        e.tick();
    }
    assert_eq!(
        engine.lock().unwrap().accounts.links.len(),
        0,
        "idle accounts must be swept after miner_account_idle_secs"
    );

    // 3. Strict isolation + account outage -> federation routing -> recovery!
    let stop_iso = Arc::new(AtomicBool::new(false));
    let (iso_d_id, _, _) = spawn_sv1_miner(
        &split_port,
        b"isoD",
        "split=50,upstream=acct.d",
        stop_iso.clone(),
    );
    let (iso_bad_id, _, _) = spawn_sv1_miner(
        &split_port,
        b"isoBad",
        "split=50,upstream=acct.badshares",
        stop_iso.clone(),
    );
    wait_until(20, "acct.d and acct.badshares active", || {
        account_accepted_pool_shares(&engine, &iso_d_id) >= 3
            && account_accepted_pool_shares(&engine, &iso_bad_id) >= 3
    })
    .await;

    // Snapshot hub's Arrangement 1 state before hostile account events.
    let (outages_before, periods_before) = {
        let e = engine.lock().unwrap();
        assert!(e.upstream_session_up());
        assert_eq!(e.upstream_active_pool().0, 0);
        (
            e.store().outages(0, u64::MAX).unwrap().len(),
            e.store().pool_periods(0, u64::MAX).unwrap().len(),
        )
    };

    // Hostile account events:
    // (a) Refuse a new account,
    // (b) Flood rejected shares on acct.badshares,
    // (c) Disconnect acct.d (triggers account outage -> immediate federation routing -> recovery).
    primary.update_faults(|f| {
        f.refuse_identities
            .insert("refused.iso".into(), "invalid-user-identity".into());
        f.reject_identity_shares
            .insert("acct.badshares".into(), "low-difficulty".into());
    });
    let (_, r_ref) = RawSv1Conn::connect_and_authorize(
        &split_port,
        &miner_addr(b"isoRef"),
        "upstream=refused.iso",
    )
    .await;
    assert_eq!(r_ref["error"][0], serde_json::json!(24));

    let fed_before_outage = count_all_receipts(&engine, &iso_d_id, 0, u64::MAX).0;
    primary.disconnect_identity("acct.d");
    let acct_d_aid = pool_account_id(&primary_name, "acct.d");

    // Wait for account outage recorded, rejected shares accumulated on acct.badshares,
    // federation shares continuing for acct.d, and acct.d recovering!
    wait_until(
        20,
        "account outage recorded & recovered + badshares rejected",
        || {
            let e = engine.lock().unwrap();
            let outages = e
                .store()
                .account_outages_for_ids(&[acct_d_aid], 0, u64::MAX)
                .unwrap();
            let recovered = outages.iter().any(|o| o.end_ms.is_some());
            let rej: i64 = e
            .store()
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM account_pool_shares WHERE npub = ?1 AND verdict = 'rejected'",
                [&iso_bad_id.0[..]],
                |r| r.get(0),
            )
            .unwrap();
            let fed_after: i64 = e
                .store()
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM receipts WHERE npub = ?1 AND path = 'federation'",
                    [&iso_d_id.0[..]],
                    |r| r.get(0),
                )
                .unwrap();
            recovered && rej >= 3 && fed_after > fed_before_outage
        },
    )
    .await;
    assert!(
        count_all_receipts(&engine, &iso_d_id, 0, u64::MAX).0 > fed_before_outage,
        "acct.d must keep mining federation across account outage"
    );

    // Assert hub's Arrangement 1 link, upstream_outages, and upstream_pool_periods are 100% untouched!
    {
        let e = engine.lock().unwrap();
        assert!(
            e.upstream_session_up(),
            "hub Arrangement 1 link must stay up despite account faults"
        );
        assert_eq!(e.upstream_active_pool().0, 0);
        assert_eq!(
            e.store().outages(0, u64::MAX).unwrap().len(),
            outages_before,
            "account faults must NOT create hub upstream_outages"
        );
        assert_eq!(
            e.store().pool_periods(0, u64::MAX).unwrap().len(),
            periods_before,
            "account faults must NOT touch hub upstream_pool_periods"
        );
    }

    // 4. Hub Arrangement 1 failover to backup `b1` while Arrangement 2 accounts STAY on primary!
    primary.update_faults(|f| {
        f.refuse_identities
            .insert(HUB_USER.into(), "hub-maintenance".into());
    });
    primary.disconnect_identity(HUB_USER);

    wait_until(20, "hub Arrangement 1 failed over to backup b1", || {
        let e = engine.lock().unwrap();
        e.upstream_active_pool().0 == 1 && e.upstream_session_up()
    })
    .await;

    // While hub is on backup `b1`, acct.d continues accumulating accepted shares on PRIMARY!
    let acct_d_before = primary.identity_accounting("acct.d").0;
    wait_until(
        15,
        "acct.d still mines on primary while hub is on backup",
        || primary.identity_accounting("acct.d").0 >= acct_d_before + 5,
    )
    .await;
    assert_eq!(
        backup.identity_accounting("acct.d").0,
        0,
        "Arrangement 2 accounts must NEVER fail over to backup pool"
    );

    stop_iso.store(true, Ordering::SeqCst);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn cheats_skim_account_and_skew_split_caught_alone() {
    // ---- Subtest A: CheatFlags::skim_account caught by Rule 11 alone ----
    {
        let day1: u64 = hubledger::util::now_ms() / DAY_MS + 1;
        let clock = Clock::starting_at(day1 * DAY_MS + 60_000);
        let chain = Arc::new(SimChain::with_clock(
            bits_for(1.0 / 256.0),
            2,
            clock.clone(),
        ));
        // Set POOL_DIFF = DIFF so every accepted share is a pool-target share (fast 700+ sample).
        let sim = sv2_sim::start(
            &chain,
            Sv2SimConfig {
                channel_target: Some(sv2_sim::target_for(DIFF)),
                share_batch_size: 16,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let mut cfg = hub_config(None, "normal", 1);
        let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = ul.local_addr().unwrap().to_string();
        cfg.stratum = vec![sv_port(up_port.clone(), "sv1", "upstream")];
        cfg.split.default = SplitSetting::Percent(100);
        let mut u = sv2_sim::upstream_cfg(&sim, HUB_USER);
        u.allow_miner_accounts = true;
        cfg.upstream = Some(u);
        cfg.cheats = CheatFlags {
            skim_account: true,
            ..Default::default()
        };
        cfg.validate().unwrap();

        let key = cfg.hub_key().unwrap();
        let hub_npub = key.pubkey();
        let engine = Arc::new(Mutex::new(
            Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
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
        tokio::spawn(hub_api::engine::fpps::run(engine.clone(), 100));
        tokio::spawn(stratum::serve(
            engine.clone(),
            ul,
            cfg.stratum[0].clone(),
            stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx),
        ));
        let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = format!("http://{}", al.local_addr().unwrap());
        tokio::spawn(api::serve(engine.clone(), al));

        wait_until(20, "skim_account hub ready", || {
            let e = engine.lock().unwrap();
            e.current_job_on(Path::Upstream).is_some()
                && e.upstream_session_up()
                && e.miner_accounts_in_force()
        })
        .await;

        let stop = Arc::new(AtomicBool::new(false));
        let (victim_id, victim_script, victim_stats) = spawn_sv1_miner(
            &up_port,
            b"b6-victim",
            "path=upstream,upstream=victim.s19",
            stop.clone(),
        );
        // 800 claimed accepted shares -> ~600 reach pool (25% skim > 5% + 5 sigma).
        wait_until_info(
            240,
            "800 claimed accepted pool shares under skim_account",
            || account_accepted_pool_shares(&engine, &victim_id) >= 800,
            || {
                let e = engine.lock().unwrap();
                format!(
                    "aps={} miner_acc={} miner_rej={} sim_ident={:?}",
                    e.store()
                        .conn()
                        .query_row(
                            "SELECT COUNT(*) FROM account_pool_shares WHERE npub = ?1 AND verdict = 'accepted'",
                            [&victim_id.0[..]],
                            |r| r.get::<_, i64>(0),
                        )
                        .unwrap(),
                    victim_stats.accepted.load(Ordering::Relaxed),
                    victim_stats.rejected.load(Ordering::Relaxed),
                    sim.identity_accounting("victim.s19"),
                )
            },
        )
        .await;
        stop.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(500)).await;

        let (pool_shares, pool_work) = sim.identity_accounting("victim.s19");
        let days_file = write_pool_days_json("victim-skim", &[(day1, pool_work, pool_shares)]);
        // Advance clock past Day 1 midnight so Day 1 is finished.
        clock.advance_ms(DAY_MS as i64);

        let r = run_audit(
            api_url,
            None,
            chain,
            hub_npub,
            victim_id,
            victim_script,
            Path::Upstream,
            None,
            Some("victim.s19".into()),
            Some(days_file),
            Some(victim_stats.accepted.load(Ordering::Relaxed)),
            20,
            clock,
        )
        .await;
        assert_eq!(
            r.failed_rules(),
            vec![11],
            "skim_account must fail Rule 11 alone: {:?}",
            r.failures
        );
    }

    // ---- Subtest B: CheatFlags::skew_split on an `upstream=` miner caught by Rule 10 alone ----
    {
        let day1: u64 = hubledger::util::now_ms() / DAY_MS + 1;
        let clock = Clock::starting_at(day1 * DAY_MS + 60_000);
        let chain = Arc::new(SimChain::with_clock(
            bits_for(1.0 / 256.0),
            2,
            clock.clone(),
        ));
        let sim = sv2_sim::start(
            &chain,
            Sv2SimConfig {
                channel_target: Some(sv2_sim::target_for(POOL_DIFF)),
                share_batch_size: 4,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let node_stats = Arc::new(Mutex::new(PoolStats::default()));
        let sharechain = pool_sim::Sharechain::new(p2wpkh_for(b"b6 skew node"), 3);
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

        let mut cfg = hub_config(None, "normal", 1);
        let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let split_port = sl.local_addr().unwrap().to_string();
        cfg.stratum = vec![sv_port(split_port.clone(), "sv1", "split")];
        cfg.wallet.coinbase_maturity = 2;
        cfg.sidecar.node_url = Some(node_addr.clone());
        cfg.sidecar.node_token = Some(TOKEN.into());
        cfg.sidecar.api_url = Some(node_api.clone());
        let mut u = sv2_sim::upstream_cfg(&sim, HUB_USER);
        u.allow_miner_accounts = true;
        cfg.upstream = Some(u);
        cfg.cheats = CheatFlags {
            skew_split: true,
            ..Default::default()
        };
        cfg.validate().unwrap();

        let key = cfg.hub_key().unwrap();
        let hub_npub = key.pubkey();
        let hub_script = cfg.payout_script().unwrap();
        let engine = Arc::new(Mutex::new(
            Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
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
        tokio::spawn(stratum::serve(
            engine.clone(),
            sl,
            cfg.stratum[0].clone(),
            stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx),
        ));
        let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = format!("http://{}", al.local_addr().unwrap());
        tokio::spawn(api::serve(engine.clone(), al));

        wait_until(20, "skew_split hub ready", || {
            let e = engine.lock().unwrap();
            e.current_job_on(Path::Federation).is_some()
                && e.current_job_on(Path::Upstream).is_some()
                && e.upstream_session_up()
                && e.miner_accounts_in_force()
        })
        .await;

        let stop = Arc::new(AtomicBool::new(false));
        let (skew_id, skew_script, skew_stats) = spawn_sv1_miner(
            &split_port,
            b"b6-skewed",
            "split=50,upstream=skewed.s19",
            stop.clone(),
        );
        let d1_start = day1 * DAY_MS;
        let d1_end = (day1 + 1) * DAY_MS;
        wait_until(
            600,
            "account routing skew beyond the one-refresh band",
            || {
                let (w, n) = work_in_window(&engine, &skew_id, d1_start, d1_end);
                let tot = w[0] + w[1];
                let pct = if tot > 0 {
                    w[1] as f64 * 100.0 / tot as f64
                } else {
                    100.0
                };
                if n < 1_000 || pct >= 47.2 || account_accepted_pool_shares(&engine, &skew_id) < 15 {
                    return false;
                }
                let peak:i64=engine.lock().unwrap().store().conn().query_row(
                    "SELECT max(n) FROM (SELECT count(*) OVER (ORDER BY unix_ms
                      RANGE BETWEEN 999 PRECEDING AND CURRENT ROW) AS n FROM (
                      SELECT unix_ms FROM receipts WHERE npub=?1 AND unix_ms>=?2
                      UNION ALL SELECT unix_ms FROM account_receipts WHERE npub=?1 AND unix_ms>=?2))",
                    (&skew_id.0[..],d1_start),|r|r.get(0)).unwrap();
                peak*100 <= n
            },
        )
        .await;
        stop.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(500)).await;

        let (pool_shares, pool_work) = sim.identity_accounting("skewed.s19");
        let days_file = write_pool_days_json("skewed-pool", &[(day1, pool_work, pool_shares)]);
        clock.advance_ms(DAY_MS as i64);

        let r = run_audit(
            api_url,
            Some(node_api),
            chain,
            hub_npub,
            skew_id,
            skew_script,
            Path::Federation,
            Some(Split::Fixed(5_000)),
            Some("skewed.s19".into()),
            Some(days_file),
            Some(skew_stats.accepted.load(Ordering::Relaxed)),
            20,
            clock,
        )
        .await;
        assert_eq!(
            r.failed_rules(),
            vec![10],
            "skew_split on upstream= miner must fail Rule 10 alone: {:?}",
            r.failures
        );
        assert_eq!(r.rules[&11], auditor::Status::Pass);
    }
}

/// M7 regression: on a 2-channel SV2 proxy connection, opening a slow
/// Arrangement-2 account on channel 2 (2.5 s upstream open delay) MUST NOT
/// stall channel 1 — channel 1 keeps submitting shares and receiving
/// `SubmitSharesSuccess` immediately while channel 2 is still pending, and
/// channel 2 completes cleanly once the pool answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sv2_proxy_non_blocking_account_open_m7() {
    use sv2_link::miner::{grind_standard, MinerConn};
    use sv2_link::mining_sv2::{OpenExtendedMiningChannelOwned, SubmitSharesStandardOwned};
    use sv2_link::msg;
    use sv2_link::parsers_sv2::{AnyMessageOwned, MiningOwned};

    let clock = Clock::starting_at(20_600 * DAY_MS + 60_000);
    let chain = Arc::new(SimChain::with_clock(
        bits_for(1.0 / 256.0),
        2,
        clock.clone(),
    ));
    let mut faults = sv2_link::sim::Faults::default();
    faults
        .slow_open_identities
        .insert("slow.acct".into(), Duration::from_millis(2_500));
    let sim = sv2_sim::start(
        &chain,
        Sv2SimConfig {
            channel_target: Some(sv2_sim::target_for(POOL_DIFF)),
            faults,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let mut cfg = hub_config(None, "normal", 1);
    let (sv2_key_path, sv2_key) = write_temp_sv2_key("m7-proxy");
    let sv2l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sv2_port = sv2l.local_addr().unwrap().to_string();
    cfg.identity.sv2_authority_key_file = Some(sv2_key_path);
    cfg.stratum = vec![sv_port(sv2_port.clone(), "sv2", "split")];
    cfg.split.default = SplitSetting::Percent(50);
    let mut u = sv2_sim::upstream_cfg(&sim, HUB_USER);
    u.allow_miner_accounts = true;
    u.miner_account_open_secs = 10;
    cfg.upstream = Some(u);
    cfg.validate().unwrap();

    let key = cfg.hub_key().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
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
    tokio::spawn(hub_api::engine::fpps::run(engine.clone(), 100));
    tokio::spawn(sv2_ingress::serve(
        engine.clone(),
        sv2l,
        cfg.stratum[0].clone(),
        stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx),
        sv2_key.clone(),
    ));

    wait_until(20, "M7 hub ready", || {
        let e = engine.lock().unwrap();
        e.current_job_on(Path::Federation).is_some()
            && e.current_job_on(Path::Upstream).is_some()
            && e.upstream_session_up()
            && e.miner_accounts_in_force()
    })
    .await;

    let timeout = Duration::from_secs(10);
    let mut conn = MinerConn::connect(
        &sv2_port,
        sv2_key.public,
        msg::MINING_FLAG_REQUIRES_VERSION_ROLLING,
        timeout,
    )
    .await
    .unwrap();

    let addr1 = pool_sim::address_for(&p2wpkh_for(b"m7-ch1"));
    let addr2 = pool_sim::address_for(&p2wpkh_for(b"m7-ch2"));

    // Open channel 1 (Arrangement 1 Standard channel) and read its initial job + prevhash.
    let ch1 = conn
        .open_standard(1, &format!("{addr1}.c1?split=50"), 0.0, [0xff; 32], timeout)
        .await
        .unwrap();
    let target1: [u8; 32] = ch1.target.to_array();
    let mut job1 = None;
    let mut prev1 = None;
    while job1.is_none() || prev1.is_none() {
        match conn.recv(timeout).await.unwrap() {
            AnyMessageOwned::Mining(MiningOwned::NewMiningJob(j))
                if j.channel_id == ch1.channel_id =>
            {
                job1 = Some(j);
            }
            AnyMessageOwned::Mining(MiningOwned::SetNewPrevHash(p))
                if p.channel_id == ch1.channel_id =>
            {
                prev1 = Some(p);
            }
            _ => {}
        }
    }
    let j1 = job1.unwrap();
    let p1 = prev1.unwrap();

    // Send channel 2's OpenExtendedMiningChannel for `slow.acct` (2.5 s open delay).
    let open_started = std::time::Instant::now();
    conn.send(msg::mining(MiningOwned::OpenExtendedMiningChannel(
        OpenExtendedMiningChannelOwned {
            request_id: 2,
            user_identity: msg::str0255(&format!("{addr2}.c2?split=50,upstream=slow.acct"))
                .unwrap(),
            nominal_hash_rate: 0.0,
            max_target: [0xff; 32].into(),
            min_extranonce_size: 4,
        },
    )))
    .await
    .unwrap();

    // Immediately grind & submit a valid share on channel 1 while channel 2 is still opening!
    let merkle: [u8; 32] = j1.merkle_root.to_array();
    let prev_hash: [u8; 32] = p1.prev_hash.to_array();
    let (nonce, version) = grind_standard(
        &merkle,
        &prev_hash,
        j1.version,
        p1.nbits,
        p1.min_ntime,
        &target1,
        0,
        0,
    )
    .expect("share found");
    // R1: Start the share-ack clock when the share is actually sent (not before the
    // test's own CPU grind of `nonce`), and print both timings.
    let share_sent = std::time::Instant::now();
    conn.send(msg::mining(MiningOwned::SubmitSharesStandard(
        SubmitSharesStandardOwned {
            channel_id: ch1.channel_id,
            sequence_number: 1,
            job_id: j1.job_id,
            nonce,
            ntime: p1.min_ntime,
            version,
        },
    )))
    .await
    .unwrap();

    // Channel 1's SubmitSharesSuccess MUST arrive well before channel 2's 2.5 s open completes!
    let mut ch1_acked_at = None;
    let mut ch2_opened_at = None;
    while ch1_acked_at.is_none() || ch2_opened_at.is_none() {
        match conn.recv(timeout).await.unwrap() {
            AnyMessageOwned::Mining(MiningOwned::SubmitSharesSuccess(ok))
                if ok.channel_id == ch1.channel_id =>
            {
                ch1_acked_at = Some(share_sent.elapsed());
            }
            AnyMessageOwned::Mining(MiningOwned::OpenExtendedMiningChannelSuccess(ok))
                if ok.request_id == 2 =>
            {
                ch2_opened_at = Some(open_started.elapsed());
            }
            AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e))
                if e.request_id == 2 =>
            {
                panic!(
                    "channel 2 open unexpectedly refused: {}",
                    msg::text(&e.error_code)
                );
            }
            _ => {}
        }
    }
    let ack_dt = ch1_acked_at.unwrap();
    let ch2_dt = ch2_opened_at.unwrap();
    eprintln!("M7 timings: ch1_share_ack={ack_dt:?} ch2_open={ch2_dt:?}");
    assert!(
        ack_dt < Duration::from_millis(1_500),
        "M7 violated: channel 1 share ack stalled for {ack_dt:?} while channel 2 opened in {ch2_dt:?}"
    );
    assert!(
        ch2_dt >= Duration::from_millis(2_000),
        "expected slow.acct open delay >= 2s, got {ch2_dt:?}"
    );
}

/// S1 regression:
/// 1. When `[upstream] nominal_hashrate` is 100x+ higher than an account miner's
///    hashrate and the SV2 pool derives channel targets from `nominal_hash_rate`
///    (`channel_target: None`), the hub opens the account's channel with a
///    per-account `nominal_hashrate` (never the hub-wide figure) and the honest
///    hub passes Rules 1–11 cleanly.
/// 2. When the pool's target is `128x` harder than the port's `start_difficulty`
///    / `min_difficulty`, the hub floors the account session at `pool_diff / 32`
///    so every `AccountReceipt` satisfies `pool_diff / local_diff <= 32` by
///    construction and passes Rules 1–11.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn honest_high_hub_nominal_hashrate_and_pool_floor_pass_rules_1_to_11() {
    // ---- Subtest A: 100x+ hub nominal_hashrate with pool-derived targets ----
    {
        let day1: u64 = hubledger::util::now_ms() / DAY_MS + 1;
        let clock = Clock::starting_at(day1 * DAY_MS + 60_000);
        let chain = Arc::new(SimChain::with_clock(
            // Commit several paid windows over this short single-miner trace.
            bits_for(1.0 / 2048.0),
            2,
            clock.clone(),
        ));
        // `channel_target: None` -> pool derives each channel's target directly
        // from the client's `OpenExtendedMiningChannel.nominal_hash_rate`!
        let sim = sv2_sim::start(
            &chain,
            Sv2SimConfig {
                channel_target: None,
                shares_per_minute: 6.0,
                share_batch_size: 4,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let node_stats = Arc::new(Mutex::new(PoolStats::default()));
        let sharechain = pool_sim::Sharechain::new(p2wpkh_for(b"b6 s1 node"), 3);
        let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_addr = pl.local_addr().unwrap().to_string();
        tokio::spawn(pool_sim::serve_ipc(
            pl,
            chain.clone(),
            sharechain.clone(),
            // Sample enough hub-shares to judge Rule 7 on the short account trace.
            1.0 / 16384.0,
            node_stats.clone(),
            TOKEN.into(),
        ));
        let nl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_api = nl.local_addr().unwrap().to_string();
        tokio::spawn(pool_sim::serve_api(nl, sharechain));

        let mut cfg = hub_config(None, "normal", 1);
        let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let split_port = sl.local_addr().unwrap().to_string();
        cfg.stratum = vec![StratumCfg {
            listen: split_port.clone(),
            protocol: "sv1".into(),
            path: "split".into(),
            start_difficulty: DIFF,
            min_difficulty: DIFF,
            max_difficulty: 0.0,
            ..Default::default()
        }];
        cfg.wallet.coinbase_maturity = 2;
        cfg.sidecar.node_url = Some(node_addr.clone());
        cfg.sidecar.node_token = Some(TOKEN.into());
        cfg.sidecar.api_url = Some(node_api.clone());
        let mut u = sv2_sim::upstream_cfg(&sim, HUB_USER);
        u.allow_miner_accounts = true;
        // Hub-wide nominal_hashrate is ~100x+ above our CPU miner (~100 KH/s) and
        // >10,000x above the single-worker Stratum initial rate (~4.4 KH/s).
        u.nominal_hashrate = 5.0e7;
        cfg.upstream = Some(u);
        cfg.validate().unwrap();

        let key = cfg.hub_key().unwrap();
        let hub_npub = key.pubkey();
        let hub_script = cfg.payout_script().unwrap();
        let engine = Arc::new(Mutex::new(
            Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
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
        tokio::spawn(stratum::serve(
            engine.clone(),
            sl,
            cfg.stratum[0].clone(),
            stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx),
        ));
        let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = format!("http://{}", al.local_addr().unwrap());
        tokio::spawn(api::serve(engine.clone(), al));

        wait_until(20, "S1 hub ready", || {
            let e = engine.lock().unwrap();
            e.node_live
                && e.current_job_on(Path::Federation).is_some()
                && e.current_job_on(Path::Upstream).is_some()
                && e.upstream_session_up()
                && e.miner_accounts_in_force()
        })
        .await;

        // Confirm hub's Arrangement 1 channel really got the high hub-wide target (> 100x DIFF).
        let hub_diff = {
            let e = engine.lock().unwrap();
            let job = e.current_job_on(Path::Upstream).unwrap();
            hubledger::target::difficulty_from_target(job.sv2.as_ref().unwrap().pool_target)
        };
        assert!(
            hub_diff > DIFF * 100.0,
            "expected hub Arrangement 1 pool diff >> 100x DIFF, got {hub_diff} (DIFF={DIFF})"
        );

        let stop = Arc::new(AtomicBool::new(false));
        {
            let chain = chain.clone();
            let stop = stop.clone();
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    chain.advance_with_fees(1, 25_000);
                }
            });
        }
        let (alice_id, alice_script, alice_stats) = spawn_sv1_miner(
            &split_port,
            b"b6-s1-alice",
            "split=50,upstream=alice.s1",
            stop.clone(),
        );

        let d1_start = day1 * DAY_MS;
        let d1_end = (day1 + 1) * DAY_MS;
        wait_until_info(
            300,
            "S1 day 1 receipts, hub-shares and pool shares for alice.s1",
            || {
                let (work, n) = work_in_window(&engine, &alice_id, d1_start, d1_end);
                node_stats.lock().unwrap().blocks.len() >= 4
                    && work[0] >= 480
                    && n >= 600
                    && account_accepted_pool_shares(&engine, &alice_id) >= 20
            },
            || {
                format!(
                    "w={:?} aps={} sim={:?}",
                    work_in_window(&engine, &alice_id, d1_start, d1_end),
                    account_accepted_pool_shares(&engine, &alice_id),
                    sim.identity_accounting("alice.s1"),
                )
            },
        )
        .await;

        stop.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(500)).await;

        let (pool_shares, pool_work) = sim.identity_accounting("alice.s1");
        assert!(
            pool_shares >= 20,
            "expected >=20 pool shares, got {pool_shares}"
        );
        let days_file = write_pool_days_json("s1-alice", &[(day1, pool_work, pool_shares)]);

        clock.advance_ms(DAY_MS as i64);
        for _ in 0..8 {
            chain.advance_with_fees(1, 25_000);
        }

        let r = run_audit(
            api_url,
            Some(node_api),
            chain,
            hub_npub,
            alice_id,
            alice_script,
            Path::Federation,
            Some(Split::Fixed(5_000)),
            Some("alice.s1".into()),
            Some(days_file),
            Some(alice_stats.accepted.load(Ordering::Relaxed)),
            20,
            clock,
        )
        .await;
        assert!(r.ok(), "honest hub with 100x+ nominal_hashrate must pass Rules 1-11: failures={:?} rules={:?} notes={:?}", r.failures, r.rules, r.notes);
        assert_eq!(r.rules[&2], auditor::Status::Pass);
        assert_eq!(r.rules[&10], auditor::Status::Pass);
        assert_eq!(r.rules[&11], auditor::Status::Pass);
    }

    // ---- Subtest B: pool target 128x harder than start_difficulty -> floored at pool/32 ----
    {
        let day1: u64 = hubledger::util::now_ms() / DAY_MS + 1;
        let clock = Clock::starting_at(day1 * DAY_MS + 60_000);
        let chain = Arc::new(SimChain::with_clock(
            bits_for(1.0 / 256.0),
            2,
            clock.clone(),
        ));
        let hard_pool_diff = DIFF * 128.0; // 1 / 512.0 (128x harder than start/min DIFF)
        let sim = sv2_sim::start(
            &chain,
            Sv2SimConfig {
                channel_target: Some(sv2_sim::target_for(hard_pool_diff)),
                share_batch_size: 1,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let mut cfg = hub_config(None, "normal", 1);
        let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = ul.local_addr().unwrap().to_string();
        cfg.stratum = vec![StratumCfg {
            listen: up_port.clone(),
            protocol: "sv1".into(),
            path: "upstream".into(),
            start_difficulty: DIFF,
            min_difficulty: DIFF,
            max_difficulty: 0.0,
            ..Default::default()
        }];
        cfg.split.default = SplitSetting::Percent(100);
        let mut u = sv2_sim::upstream_cfg(&sim, HUB_USER);
        u.allow_miner_accounts = true;
        cfg.upstream = Some(u);
        cfg.validate().unwrap();

        let key = cfg.hub_key().unwrap();
        let hub_npub = key.pubkey();
        let engine = Arc::new(Mutex::new(
            Engine::with_clock(cfg.clone(), key, chain.clone(), None, None, clock.clone()).unwrap(),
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
        tokio::spawn(hub_api::engine::fpps::run(engine.clone(), 100));
        tokio::spawn(stratum::serve(
            engine.clone(),
            ul,
            cfg.stratum[0].clone(),
            stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx),
        ));
        let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = format!("http://{}", al.local_addr().unwrap());
        tokio::spawn(api::serve(engine.clone(), al));

        wait_until(20, "S1 floor hub ready", || {
            let e = engine.lock().unwrap();
            e.current_job_on(Path::Upstream).is_some()
                && e.upstream_session_up()
                && e.miner_accounts_in_force()
        })
        .await;

        let stop = Arc::new(AtomicBool::new(false));
        let (bob_id, bob_script, bob_stats) = spawn_sv1_miner(
            &up_port,
            b"b6-s1-bob",
            "path=upstream,upstream=bob.floor",
            stop.clone(),
        );
        wait_until(150, "bob.floor account receipts and pool shares", || {
            count_all_receipts(&engine, &bob_id, 0, u64::MAX).2 >= 40
                && account_accepted_pool_shares(&engine, &bob_id) >= 1
        })
        .await;
        stop.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(400)).await;

        // Every signed AccountReceipt must satisfy pool_diff / local_diff <= 32 (never 128x!).
        {
            let e = engine.lock().unwrap();
            let mut q = e
                .store()
                .conn()
                .prepare("SELECT local_target, pool_target FROM account_receipts WHERE npub = ?1")
                .unwrap();
            let rows: Vec<(u32, u32)> = q
                .query_map([&bob_id.0[..]], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert!(!rows.is_empty());
            for (lt, pt) in rows {
                let ratio =
                    hubledger::target::from_compact(lt) / hubledger::target::from_compact(pt);
                assert!(
                    ratio <= hubledger::target::U256::from(33u64),
                    "account floor violated: local={lt:08x} pool={pt:08x} ratio={ratio}"
                );
            }
        }

        let (pool_shares, pool_work) = sim.identity_accounting("bob.floor");
        let days_file = write_pool_days_json("s1-bob-floor", &[(day1, pool_work, pool_shares)]);
        clock.advance_ms(DAY_MS as i64);

        let r = run_audit(
            api_url,
            None,
            chain,
            hub_npub,
            bob_id,
            bob_script,
            Path::Upstream,
            None,
            Some("bob.floor".into()),
            Some(days_file),
            Some(bob_stats.accepted.load(Ordering::Relaxed)),
            20,
            clock,
        )
        .await;
        assert!(r.ok(), "honest hub with 128x pool target floored at pool/32 must pass Rules 1-11: failures={:?} rules={:?} notes={:?}", r.failures, r.rules, r.notes);
        assert_eq!(r.rules[&2], auditor::Status::Pass);
        assert_eq!(r.rules[&11], auditor::Status::Pass);
    }
}
