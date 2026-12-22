//! TDR 06 steps 0 to 2: a hub keeps one ledger per path and splits each
//! worker's work between them on one port. It serves its HashBridge node's
//! work and its own solo upstream jobs (until the SV2 link) on a `split`
//! port, where CPU miners mine with `split=50`, `path=federation`,
//! `path=upstream` and `x` (the hub's default, 25), and its upstream jobs
//! alone on an upstream port. `split=auto` is refused: this hub has no
//! `[upstream]` terms and no node read API to compute it from. Each
//! session follows both feeds and sends the job of the path furthest below
//! its worker's target; each share is credited to the ledger of the path of
//! the job it names, with its receipt, snapshot sequence and worker row on
//! that path. The `split=50` worker's accepted work lands at 50% per path,
//! `x` at 25%, and the single-path workers never leave their path. The API
//! serves each path's snapshots, proofs and receipts, lists the upstream
//! snapshots it keeps with the hub's signed kind-38381 events, and shows
//! each worker's split, current path and the day's work per path. The
//! federation auditor passes rules 1 to 7 for the split worker and the
//! federation worker; the upstream auditor passes rules 1 to 4 for every
//! worker that mined upstream, rule 3 against the hub's signed headers and
//! the roots upstream blocks commit, before and after retention prunes the
//! upstream snapshots it may.

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, hub_config};
use harness::pool_sim::{self, PoolStats};
use hub_api::config::{SplitSetting, StratumCfg};
use hub_api::{api, fedwatch, node_link, stratum, Engine};
use hubledger::canon::Envelope;
use hubledger::keys::address_miner_id;
use hubledger::merkle::{self, ProofStep};
use hubledger::nostr::Event;
use hubledger::target::share_weight;
use hubledger::types::{LedgerLeaf, Path, Receipt, SnapshotHeader};
use hubledger::Key32;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOKEN: &str = "test-token";
/// Session difficulty on both ports, the lowest a hub takes: one share in 256
/// is a block, one in 32 a hub-share (the node's share chain is at 1/2048,
/// so its ceiling never binds here; `hub_api::stratum`'s tests cover the
/// ceiling per path).
const DIFF: f64 = 1.0 / 65536.0;
/// The `split=50` worker's accepted shares before the split is measured. Its
/// session gets a job event every fraction of a second (a job set per second
/// on each path, and node work on every hub-share), and the routing keeps
/// its work within about one event's shares of the target, so its error is
/// a few shares in this many: well inside the ±1.5 pp the test asserts (tighter
/// than Rule 10's 2.0 pp bound). The property test in `hub_api::split` carries the precision.
const SPLIT_SHARES: u64 = 2_000;

fn port(listen: String, path: &str) -> StratumCfg {
    StratumCfg {
        listen,
        path: path.into(),
        start_difficulty: DIFF,
        min_difficulty: DIFF,
        max_difficulty: DIFF,
        ..Default::default()
    }
}

fn count_snapshots(e: &Engine, path: Path) -> i64 {
    e.store()
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM snapshots WHERE path = ?1",
            [path.as_str()],
            |r| r.get(0),
        )
        .unwrap()
}

/// A miner's receipted work per path, from its receipts' targets (as audit
/// rule 10 will compute it, TDR 06 §5.8).
fn receipted_work(e: &Engine, miner: &Key32) -> [u128; 2] {
    let mut q = e
        .store()
        .conn()
        .prepare("SELECT path, local_target FROM receipts WHERE npub = ?1")
        .unwrap();
    let mut work = [0u128; 2];
    let rows = q
        .query_map([&miner.0[..]], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
        })
        .unwrap();
    for row in rows {
        let (path, target) = row.unwrap();
        work[Path::parse(&path).unwrap().byte() as usize] += share_weight(target) as u128;
    }
    work
}

/// The upstream fraction of `work`, in percent.
fn upstream_pct(work: [u128; 2]) -> f64 {
    work[1] as f64 * 100.0 / (work[0] + work[1]) as f64
}

/// Authorize workers on one raw connection, in order, and return each
/// answer's `result` or error message.
fn authorize_all(addr: &str, workers: &[(&str, &str)]) -> Vec<Result<(), String>> {
    let sock = std::net::TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut w = sock.try_clone().unwrap();
    let mut send = |v: Value| {
        let mut l = v.to_string();
        l.push('\n');
        w.write_all(l.as_bytes()).unwrap();
    };
    send(json!({"id": 1, "method": "mining.subscribe", "params": []}));
    for (i, (user, password)) in workers.iter().enumerate() {
        send(json!({"id": 2 + i, "method": "mining.authorize", "params": [user, password]}));
    }
    let mut answers = vec![None; workers.len()];
    let mut lines = BufReader::new(sock).lines();
    while answers.iter().any(|a| a.is_none()) {
        let v: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        let Some(id) = v["id"].as_u64().filter(|i| *i >= 2) else {
            continue;
        };
        answers[id as usize - 2] = Some(match v["result"] == json!(true) {
            true => Ok(()),
            false => Err(v["error"][1].as_str().unwrap_or("").to_string()),
        });
    }
    answers.into_iter().map(Option::unwrap).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_port_splits_each_workers_work_between_the_paths() {
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 256.0), 2));
    let pool_script = p2wpkh_for(b"paths pool");
    let stats = Arc::new(Mutex::new(PoolStats::default()));
    let sharechain = pool_sim::Sharechain::new(pool_script.clone(), 3);
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pl.local_addr().unwrap().to_string();
    tokio::spawn(pool_sim::serve_ipc(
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

    // Job sets every second on each path, so sessions get frequent events.
    let mut cfg = hub_config(None, "normal", 1);
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let split_port = sl.local_addr().unwrap().to_string();
    let up_port = ul.local_addr().unwrap().to_string();
    cfg.stratum = vec![
        port(split_port.clone(), "split"),
        port(up_port.clone(), "upstream"),
    ];
    cfg.split.default = SplitSetting::Percent(25);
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
    assert!(engine.lock().unwrap().upstream_enabled());
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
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
    tokio::spawn(stratum::run_upstream_driver(engine.clone(), up_tx, 100));
    for (l, s) in [(sl, &cfg.stratum[0]), (ul, &cfg.stratum[1])] {
        let feeds = stratum::Feeds::for_listener(s, &rx, &up_rx);
        tokio::spawn(stratum::serve(engine.clone(), l, s.clone(), feeds));
    }
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_api_url = format!("http://{}", al.local_addr().unwrap());
    tokio::spawn(api::serve(engine.clone(), al));

    // The federation worker binds an npub; the others mine as addresses.
    let fed_miner = hubledger::SigningKey::from_seed("paths-federation-miner");
    let fed_script = p2wpkh_for(b"paths-federation-miner");
    let binding = hb_miner::binding_event(
        &fed_miner,
        &hb_miner::BindingSpec {
            hub: Some(hub_npub),
            payout_script: &fed_script,
            address: None,
            donation_bps: None,
            alias: None,
            chain: "regtest",
            public: false,
        },
        hubledger::util::now_ms() / 1000,
    );
    engine.lock().unwrap().apply_binding(&binding).unwrap();
    let fed_id = fed_miner.pubkey();
    let address = |seed: &[u8]| {
        let script = p2wpkh_for(seed);
        (
            pool_sim::address_for(&script),
            address_miner_id(&script),
            script,
        )
    };
    let (half_addr, half_id, half_script) = address(b"paths-split-miner");
    let (up_addr, up_id, up_script) = address(b"paths-upstream-miner");
    let (auto_addr, auto_id, auto_script) = address(b"paths-auto-miner");
    let (solo_addr, solo_id, solo_script) = address(b"paths-upstream-port-miner");

    // Passwords at authorize: one split per connection, no conflicting
    // options, no miner pool accounts; an upstream port mines upstream only.
    {
        let (split_port, up_port) = (split_port.clone(), up_port.clone());
        let (a, b) = (format!("{half_addr}.probe1"), format!("{half_addr}.probe2"));
        tokio::task::spawn_blocking(move || {
            let answers = authorize_all(
                &split_port,
                &[
                    (&a, "split=50"),
                    (&b, "path=federation"),
                    (&b, "x"),
                    (&b, "split=50,path=upstream"),
                    (&b, "upstream=alice.rig"),
                    (&b, "d=512, SPLIT=50"),
                ],
            );
            assert_eq!(answers[0], Ok(()));
            for (i, says) in [
                (1, "this connection mines split=50; a worker with split=0"),
                (2, "a worker with split=25"),
                (3, "conflict"),
                (4, "miner pool accounts"),
            ] {
                let e = answers[i].clone().unwrap_err();
                assert!(e.contains(says), "{i}: {e}");
            }
            assert_eq!(answers[5], Ok(()), "a second worker at the same split");
            // No terms and no node read API: no split=auto.
            let answers = authorize_all(&split_port, &[(&a, "split=auto")]);
            assert!(answers[0]
                .clone()
                .unwrap_err()
                .contains("split=auto is not offered"));
            let answers = authorize_all(&up_port, &[(&a, "split=50"), (&b, "x")]);
            assert!(answers[0]
                .clone()
                .unwrap_err()
                .contains("federation path is not available"));
            assert_eq!(answers[1], Ok(()));
        })
        .await
        .unwrap();
    }

    let stop = Arc::new(AtomicBool::new(false));
    let start = |url: &str, user: String, password: &str, threads: usize| {
        let s = Arc::new(hb_miner::client::MinerStats::default());
        let mcfg = hb_miner::client::MinerConfig {
            url: url.into(),
            user,
            password: password.into(),
            threads,
        };
        let (stop, stats) = (stop.clone(), s.clone());
        std::thread::spawn(move || hb_miner::client::mine_forever(&mcfg, stop, stats));
        s
    };
    let half_stats = start(&split_port, format!("{half_addr}.cpu0"), "split=50", 2);
    let fed_stats = start(
        &split_port,
        format!("{}.cpu0", fed_miner.npub()),
        "path=federation",
        1,
    );
    let up_stats = start(&split_port, format!("{up_addr}.cpu0"), "path=upstream", 1);
    let auto_stats = start(&split_port, format!("{auto_addr}.cpu0"), "x", 1);
    let solo_stats = start(&up_port, format!("{solo_addr}.cpu0"), "x", 1);

    // Both paths at work: the node took hub-shares and paid windows, the
    // upstream path issued receipts across several snapshots and found a
    // block, and the split worker has enough shares to measure.
    let day = hubledger::util::now_ms() / 86_400_000;
    let deadline = std::time::Instant::now() + Duration::from_secs(420);
    loop {
        let (acc, blocks) = {
            let s = stats.lock().unwrap();
            (s.accepted.len(), s.block_signatures.len())
        };
        let (acked, paid, up_receipts, up_blocks, up_seq) = {
            let e = engine.lock().unwrap();
            (
                e.hub_share_rows()
                    .iter()
                    .filter(|r| r.accepted == Some(true))
                    .count(),
                e.metrics.node_window_payouts,
                e.metrics.path_receipts[Path::Upstream.byte() as usize],
                e.state
                    .standalone_blocks
                    .iter()
                    .filter(|b| b.path == Path::Upstream)
                    .count(),
                e.state.upstream.next_snapshot_seq,
            )
        };
        let half_n = half_stats.accepted.load(Ordering::Relaxed);
        let auto_n = auto_stats.accepted.load(Ordering::Relaxed);
        if acc >= 5
            && blocks >= 4
            && acked >= 5
            && paid >= 2
            && up_receipts >= 30
            && up_blocks >= 1
            && up_seq > 5
            && half_n >= SPLIT_SHARES
            && auto_n >= SPLIT_SHARES / 2
            && solo_stats.accepted.load(Ordering::Relaxed) >= 30
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "node: {acc} shares, {blocks} blocks, {acked} acks, {paid} windows paid; upstream: \
             {up_receipts} receipts, {up_blocks} blocks, next snapshot {up_seq}; split \
             worker {half_n} shares, auto {auto_n}; alerts {:?}",
            engine.lock().unwrap().alerts
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    {
        let e = engine.lock().unwrap();
        // The split: each worker's receipted work per path against its
        // target. Its session routes by the day's work, so the measure is the
        // same one unless the test ran across 00:00 UTC.
        let half = receipted_work(&e, &half_id);
        let auto = receipted_work(&e, &auto_id);
        let (half_pct, auto_pct) = (upstream_pct(half), upstream_pct(auto));
        eprintln!(
            "split=50: {:.3}% upstream of {} shares' work {half:?}; x (25%): {:.3}% of {auto:?}; \
             {} switches",
            half_pct,
            half_stats.accepted.load(Ordering::Relaxed),
            auto_pct,
            e.metrics.split_switches
        );
        assert!((half_pct - 50.0).abs() <= 1.5, "split=50 at {half_pct}%");
        assert!((auto_pct - 25.0).abs() <= 2.0, "x (25%) at {auto_pct}%");
        if hubledger::util::now_ms() / 86_400_000 == day {
            for (id, work) in [(half_id, half), (auto_id, auto)] {
                let routed = e.route_work(&[(id, "cpu0".to_string())]);
                assert_eq!(routed, work, "the day's work is the receipted work");
            }
        }
        // The single-path workers never left their path.
        assert_eq!(receipted_work(&e, &fed_id)[1], 0);
        assert!(receipted_work(&e, &fed_id)[0] > 0);
        for id in [up_id, solo_id] {
            let w = receipted_work(&e, &id);
            assert!(w[0] == 0 && w[1] > 0, "{w:?}");
        }
        assert!(e.metrics.split_switches > 10);
        // Each share is credited to the path of the job it names: the job's
        // template is the one whose snapshot its coinbase commits, and that
        // snapshot is on the share's path.
        let (on_path, off_path, total): (i64, i64, i64) = e
            .store()
            .conn()
            .query_row(
                "SELECT SUM(n.path = s.path), SUM(n.path != s.path OR n.path IS NULL), COUNT(*)
                 FROM shares s LEFT JOIN snapshots n ON n.template_id = s.template_id",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((on_path, off_path), (total, 0));
        // Separate ledgers: each single-path miner's score is on its own path
        // only; the split miner has one on each.
        assert!(e.state.federation.ledger.stored(&fed_id) > 0);
        assert_eq!(e.state.federation.ledger.stored(&up_id), 0);
        assert!(e.state.upstream.ledger.stored(&up_id) > 0);
        assert_eq!(e.state.upstream.ledger.stored(&fed_id), 0);
        assert!(e.state.federation.ledger.stored(&half_id) > 0);
        assert!(e.state.upstream.ledger.stored(&half_id) > 0);
        // Separate snapshot sequences: both paths number from 1, and each
        // snapshot's header names its path.
        for path in [Path::Federation, Path::Upstream] {
            let pl = e.state.path(path);
            assert!(pl.next_snapshot_seq > 2, "{path:?}");
            let newest = pl.newest_seq();
            let h = e.ledger_body(path, newest).unwrap();
            let header = SnapshotHeader::from_bytes(
                &hex::decode(h["header_hex"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
            assert_eq!((header.path, header.snapshot_seq), (path, newest));
        }
        // Receipts carry their path and the snapshot sequence of that path.
        for (path, id) in [
            (Path::Upstream, up_id),
            (Path::Upstream, half_id),
            (Path::Federation, half_id),
            (Path::Federation, fed_id),
        ] {
            let rs = e.receipts_body(path, &id, 0, 1000);
            let rs = rs["receipts"].as_array().unwrap();
            assert!(rs.len() >= 30, "{path:?}");
            for r in rs {
                let rc =
                    Receipt::from_bytes(&hex::decode(r["hex"].as_str().unwrap()).unwrap()).unwrap();
                assert!(rc.verify());
                assert_eq!(rc.path, path);
                assert!(rc.snapshot_seq < e.state.path(path).next_snapshot_seq);
            }
        }
        for (path, id) in [(Path::Federation, up_id), (Path::Upstream, fed_id)] {
            let none = e.receipts_body(path, &id, 0, 1000);
            assert!(none["receipts"].as_array().unwrap().is_empty());
        }
        assert_eq!(
            e.metrics.path_receipts[Path::Upstream.byte() as usize],
            e.store()
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM receipts WHERE path = 'upstream'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap() as u64
        );
        let metrics = e.metrics_text();
        for m in [
            "hb_path_receipts_total{path=\"upstream\"}",
            "hb_path_accepted_work_today{path=\"upstream\"}",
            "hb_path_accepted_work_today{path=\"federation\"}",
            "hb_split_switches_total",
        ] {
            assert!(metrics.contains(m), "{m}");
        }
        // A block found on an upstream job paid the hub, commits the root of
        // the upstream snapshot it names, keeps that snapshot, and pays no
        // federation snapshot.
        let blocks = chain.blocks();
        for b in e
            .state
            .standalone_blocks
            .iter()
            .filter(|b| b.path == Path::Upstream)
        {
            assert!(!b.paid);
            let blk = blocks.iter().find(|x| x.hash == b.block_hash).unwrap();
            let paid: u64 = blk
                .coinbase_outputs
                .iter()
                .filter(|o| o.script == hub_script)
                .map(|o| o.value)
                .sum();
            assert_eq!(paid, b.value);
            let root = blk
                .coinbase_outputs
                .iter()
                .find_map(|o| hubledger::btc::parse_commitment(&o.script))
                .expect("an upstream block commits its root");
            let led = e.ledger_body(Path::Upstream, b.snapshot_seq).unwrap();
            assert_eq!(led["hub_ledger_root"], hex::encode(root));
            assert_eq!(led["referenced_by"], json!(b.block_hash));
            assert!(!e.window_paid(&b.block_hash));
            assert!(!e
                .state
                .ledger_entries
                .iter()
                .any(|x| x.block_hash == Some(b.block_hash)));
        }
        // The federation path paid its windows by federation snapshots.
        assert!(e.state.window_payouts.len() >= 2);
        assert!(e
            .state
            .ledger_entries
            .iter()
            .all(|x| x.path == Path::Federation));
    }

    // Over HTTP, each answer signed.
    {
        let (api_url, up_addr, half_addr) =
            (hub_api_url.clone(), up_addr.clone(), half_addr.clone());
        let (up_port, split_port) = (up_port.clone(), split_port.clone());
        let seq = engine.lock().unwrap().state.upstream.newest_seq();
        tokio::task::spawn_blocking(move || {
            let get = |path: String| -> Envelope {
                let env: Envelope = ureq::get(&format!("{api_url}{path}"))
                    .call()
                    .unwrap_or_else(|e| panic!("{path}: {e}"))
                    .into_json()
                    .unwrap();
                assert!(env.verify() && env.hub_npub == hub_npub, "{path}");
                env
            };
            let hub = get("/hub".into());
            assert_eq!(hub.body["paths"], json!(["federation", "upstream"]));
            assert_eq!(hub.body["stratum"]["upstream"], up_port.as_str());
            assert_eq!(hub.body["stratum"]["split"], split_port.as_str());
            assert_eq!(hub.body["split"]["default"], "25");
            assert_eq!(hub.body["split"]["auto"]["available"], false);
            // `/ledger` and `/proof` by path: the leaf proves to the upstream header.
            let led = get(format!("/ledger/{seq}?path=upstream"));
            let header_hex = led.body["header_hex"].as_str().unwrap().to_string();
            let header = SnapshotHeader::from_bytes(&hex::decode(&header_hex).unwrap()).unwrap();
            assert_eq!(header.path, Path::Upstream);
            let proof = get(format!("/proof/{seq}/{up_addr}?path=upstream"));
            assert_eq!(proof.body["header_hex"], header_hex.as_str());
            let leaf = LedgerLeaf::from_bytes(
                &hex::decode(proof.body["leaf_hex"].as_str().unwrap()).unwrap(),
                header.version,
            )
            .unwrap();
            assert_eq!(leaf.miner_npub, up_id);
            let steps: Vec<ProofStep> = serde_json::from_value(proof.body["path"].clone()).unwrap();
            assert!(merkle::verify(&leaf.hash(), &steps, &header.tree_root.0));
            // The upstream miner has receipts on the upstream path alone.
            let r = get(format!("/receipts/{up_addr}?path=upstream&limit=5"));
            assert_eq!(r.body["receipts"].as_array().unwrap().len(), 5);
            let r = get(format!("/receipts/{up_addr}"));
            assert!(r.body["receipts"].as_array().unwrap().is_empty());
            // Kept upstream snapshots, each with the hub's signed event.
            let list = get("/snapshots?path=upstream".into());
            let list = list.body["snapshots"].as_array().unwrap().clone();
            assert!(list.iter().any(|s| s["snapshot_seq"] == seq));
            for s in &list {
                let ev: Event = serde_json::from_value(s["event"].clone()).unwrap();
                assert!(ev.verify());
                assert_eq!(ev.pubkey, hub_npub.hex());
                assert_eq!(
                    ev.tag("d"),
                    Some(format!("upstream:{}", s["snapshot_seq"]).as_str())
                );
                assert_eq!(ev.tag("root"), s["hub_ledger_root"].as_str());
            }
            // The miner pages: both ledgers, each worker once with its split,
            // current path and the day's work per path; receipts by path.
            let page = get(format!("/miner/{up_addr}?path=upstream"));
            assert_ne!(page.body["ledgers"]["upstream"]["stored_score"], "0");
            assert_eq!(page.body["ledgers"]["federation"]["stored_score"], "0");
            let w = &page.body["workers"][0];
            assert_eq!(
                (&w["path"], &w["split"]),
                (&json!("upstream"), &json!("100"))
            );
            assert_eq!(w["by_path"]["federation"], Value::Null);
            let recent = page.body["receipts_recent"].as_array().unwrap();
            assert!(!recent.is_empty() && recent.iter().all(|r| r["path"] == "upstream"));
            let page = get(format!("/miner/{half_addr}"));
            let workers = page.body["workers"].as_array().unwrap();
            let w = workers.iter().find(|w| w["name"] == "cpu0").unwrap();
            assert_eq!(
                (&w["split"], &w["split_upstream_bps"]),
                (&json!("50"), &json!(5000))
            );
            assert!(w["path"] == "federation" || w["path"] == "upstream");
            assert!(w["switches"].as_u64().unwrap() > 0);
            for p in ["federation", "upstream"] {
                assert!(w["by_path"][p]["accepted"].as_u64().unwrap() > 0, "{p}");
            }
            let accepted = w["accepted"].as_u64().unwrap();
            assert_eq!(
                accepted,
                w["by_path"]["federation"]["accepted"].as_u64().unwrap()
                    + w["by_path"]["upstream"]["accepted"].as_u64().unwrap()
            );
            assert!(matches!(
                ureq::get(&format!("{api_url}/ledger/1?path=sideways")).call(),
                Err(ureq::Error::Status(400, _))
            ));
        })
        .await
        .unwrap();
    }

    // The auditors, from the chain and the hub's signed answers (and on the
    // federation path the node's API): rules 1 to 7 on the federation path
    // for the split worker and the federation worker, rules 1 to 4 on the
    // upstream path for every worker that mined upstream. Receipt parity
    // counts both paths' receipts against the miner's accepted shares.
    let audit = |path: Path,
                 miner: Key32,
                 key: Option<hubledger::SigningKey>,
                 script: Vec<u8>,
                 accepted: u64| {
        let (chain, node_api, api_url) = (chain.clone(), node_api.clone(), hub_api_url.clone());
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
                    miner_npub: miner,
                    miner_key: key,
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
    };
    // Stop miners before running the audits so in-flight shares cannot outrun
    // the accepted-share count passed to Rule 2 across sequential audits.
    stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let n = |s: &Arc<hb_miner::client::MinerStats>| s.accepted.load(Ordering::Relaxed);
    for (who, miner, key, script, stats) in [
        (
            "federation",
            fed_id,
            Some(fed_miner.clone()),
            fed_script.clone(),
            &fed_stats,
        ),
        ("split=50", half_id, None, half_script.clone(), &half_stats),
    ] {
        let r = audit(Path::Federation, miner, key, script, n(stats))
            .await
            .unwrap();
        assert!(
            r.ok(),
            "{who} federation audit: failures={:?} rules={:?} notes={:?}",
            r.failures,
            r.rules,
            r.notes
        );
        for rule in 1..=6u8 {
            assert_eq!(r.rules[&rule], auditor::Status::Pass, "{who}: rule {rule}");
        }
        assert_ne!(r.rules[&7], auditor::Status::Fail, "{who}: rule 7");
        assert!(r.blocks_checked > 0 && r.snapshots_checked > 0, "{who}");
    }
    let upstream_audits = [
        ("split=50", half_id, half_script.clone(), half_stats.clone()),
        ("path=upstream", up_id, up_script.clone(), up_stats.clone()),
        ("x", auto_id, auto_script.clone(), auto_stats.clone()),
        (
            "upstream port",
            solo_id,
            solo_script.clone(),
            solo_stats.clone(),
        ),
    ];
    for (who, miner, script, stats) in &upstream_audits {
        let r = audit(Path::Upstream, *miner, None, script.clone(), n(stats))
            .await
            .unwrap();
        assert!(
            r.ok(),
            "{who} upstream audit: failures={:?} rules={:?} notes={:?}",
            r.failures,
            r.rules,
            r.notes
        );
        for rule in 1..=4u8 {
            assert_eq!(r.rules[&rule], auditor::Status::Pass, "{who}: rule {rule}");
        }
        for rule in 5..=7u8 {
            assert_eq!(
                r.rules[&rule],
                auditor::Status::NotApplicable,
                "{who}: rule {rule}"
            );
        }
        assert!(r.snapshots_checked > 0 && r.path == Path::Upstream, "{who}");
    }

    // Retention prunes upstream snapshots no block references and that did
    // not close a UTC day; the newest and the blocks' stay, and the upstream
    // audit still passes.
    {
        let mut e = engine.lock().unwrap();
        let before = count_snapshots(&e, Path::Upstream);
        e.run_retention_to_end(hubledger::util::now_ms() + 2 * 86_400_000);
        let after = count_snapshots(&e, Path::Upstream);
        assert!(after < before, "no upstream snapshot pruned ({before})");
        let newest = e.state.upstream.newest_seq();
        assert!(e.ledger_body(Path::Upstream, newest).is_ok());
        let kept: Vec<u32> = e
            .state
            .standalone_blocks
            .iter()
            .filter(|b| b.path == Path::Upstream)
            .map(|b| b.snapshot_seq)
            .collect();
        for seq in kept {
            assert!(e.ledger_body(Path::Upstream, seq).is_ok(), "snapshot {seq}");
        }
        let gone = (1..newest).find(|s| e.ledger_body(Path::Upstream, *s).is_err());
        assert!(matches!(
            gone.map(|s| e.ledger_body(Path::Upstream, s)),
            Some(Err(hub_api::api::ApiError::Gone(_)))
        ));
    }
    let r = audit(Path::Upstream, up_id, None, up_script.clone(), n(&up_stats))
        .await
        .unwrap();
    assert!(
        r.ok(),
        "upstream audit after retention: failures={:?} rules={:?} notes={:?}",
        r.failures,
        r.rules,
        r.notes
    );

    stop.store(true, Ordering::SeqCst);
    for (who, s) in [
        ("split=50", &half_stats),
        ("federation", &fed_stats),
        ("upstream", &up_stats),
        ("x", &auto_stats),
        ("upstream port", &solo_stats),
    ] {
        assert_eq!(s.rejected.load(Ordering::Relaxed), 0, "{who}");
    }
}
