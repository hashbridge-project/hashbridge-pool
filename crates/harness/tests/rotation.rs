//! Hub key rotation (kind 1382): a hub stopped, handed to a new key and restarted on
//! the same database keeps every miner's audit passing on both paths, with receipts
//! under each key verifying and the old key refused from then on. Its relays get the
//! rotation, and a hub that hides one it made is caught from them.

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, hub_config};
use harness::relay_sim::SimRelay;
use hub_api::config::StratumCfg;
use hub_api::store::Store;
use hub_api::{api, relay, stratum, Engine};
use hubledger::canon::Envelope;
use hubledger::keyrot;
use hubledger::keys::address_miner_id;
use hubledger::nostr::kinds;
use hubledger::types::{Path, Receipt};
use hubledger::{Key32, SigningKey};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DIFF: f64 = 1.0 / 65536.0;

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

struct Running {
    tasks: Vec<tokio::task::JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    stats: Vec<Arc<hb_miner::client::MinerStats>>,
    api_url: String,
    engine: Arc<Mutex<Engine>>,
}

impl Running {
    async fn accepted_at_least(&self, n: u64) {
        let end = Instant::now() + Duration::from_secs(90);
        while self
            .stats
            .iter()
            .any(|s| s.accepted.load(Ordering::Relaxed) < n)
        {
            if Instant::now() >= end {
                let alerts = self.engine.lock().unwrap().health_body()["alerts"].clone();
                panic!("timed out waiting for {n} shares; alerts: {alerts}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Until `n` federation blocks are mined under this key, so that some mature.
    async fn federation_blocks_at_least(&self, n: u64) {
        let end = Instant::now() + Duration::from_secs(180);
        loop {
            let found = self.engine.lock().unwrap().metrics.path_blocks[0];
            if found >= n {
                return;
            }
            assert!(Instant::now() < end, "only {found} of {n} blocks in time");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in &self.tasks {
            t.abort();
        }
        drop(self.engine);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// The hub on `db`, signing with `key`, with one address miner on each path.
async fn start(
    chain: &Arc<SimChain>,
    db: &str,
    key: &SigningKey,
    relay_url: &str,
    miners: [&str; 2],
) -> Running {
    let mut cfg = hub_config(Some(db.to_string()), "normal", 1);
    cfg.identity.hub_nsec = Some(key.nsec());
    cfg.identity.hub_nsec_file = None;
    let fl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fed_port = fl.local_addr().unwrap().to_string();
    let up_port = ul.local_addr().unwrap().to_string();
    cfg.stratum = vec![
        port(fed_port.clone(), "federation"),
        port(up_port.clone(), "upstream"),
    ];
    cfg.identity.relays = vec![relay_url.to_string()];
    cfg.validate().unwrap();
    cfg.wallet.coinbase_maturity = 2;
    let engine = Arc::new(Mutex::new(
        Engine::new(
            cfg.clone(),
            cfg.hub_key().unwrap(),
            chain.clone(),
            None,
            None,
        )
        .unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    let mut tasks = vec![
        tokio::spawn({
            let e = engine.clone();
            async move {
                let _ = stratum::run_driver(e, tx, 100).await;
            }
        }),
        tokio::spawn({
            let e = engine.clone();
            async move {
                let _ = stratum::run_upstream_driver(e, up_tx, 100).await;
            }
        }),
    ];
    for (l, s) in [(fl, &cfg.stratum[0]), (ul, &cfg.stratum[1])] {
        let feeds = stratum::Feeds::for_listener(s, &rx, &up_rx);
        let (e, s) = (engine.clone(), s.clone());
        tasks.push(tokio::spawn(async move {
            let _ = stratum::serve(e, l, s, feeds).await;
        }));
    }
    let al = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", al.local_addr().unwrap());
    {
        let e = engine.clone();
        tasks.push(tokio::spawn(async move {
            let _ = api::serve(e, al).await;
        }));
    }
    {
        let (e, url) = (engine.clone(), relay_url.to_string());
        std::thread::spawn(move || relay::run(e, url));
    }
    let stop = Arc::new(AtomicBool::new(false));
    let mut stats = Vec::new();
    for (url, seed) in [(&fed_port, miners[0]), (&up_port, miners[1])] {
        let s = Arc::new(hb_miner::client::MinerStats::default());
        let mcfg = hb_miner::client::MinerConfig {
            url: url.clone(),
            user: format!(
                "{}.cpu0",
                harness::pool_sim::address_for(&p2wpkh_for(seed.as_bytes()))
            ),
            password: "x".into(),
            threads: 1,
        };
        let (stop, st) = (stop.clone(), s.clone());
        std::thread::spawn(move || hb_miner::client::mine_forever(&mcfg, stop, st));
        stats.push(s);
    }
    Running {
        tasks,
        stop,
        stats,
        api_url,
        engine,
    }
}

async fn audit(
    chain: &Arc<SimChain>,
    api_url: &str,
    known: Key32,
    path: Path,
    seed: &str,
    relays: Vec<String>,
) -> anyhow::Result<auditor::Report> {
    audit_split(chain, api_url, known, path, seed, relays, None).await
}

/// [`audit`] for a miner that declares its split (rule 10).
async fn audit_split(
    chain: &Arc<SimChain>,
    api_url: &str,
    known: Key32,
    path: Path,
    seed: &str,
    relays: Vec<String>,
    split: Option<hub_api::split::Split>,
) -> anyhow::Result<auditor::Report> {
    let script = p2wpkh_for(seed.as_bytes());
    let (chain, api_url) = (chain.clone(), api_url.to_string());
    tokio::task::spawn_blocking(move || {
        let src = auditor::NodeSources::new(api_url, chain, Some(script.clone()), 0)
            .with_relays(relays, false);
        auditor::audit(
            &auditor::AuditConfig {
                miner_npub: address_miner_id(&script),
                miner_key: None,
                hub_npub: known,
                expected_script: Some(script),
                donation_bps: None,
                accepted_mode: Default::default(),
                accepted_shares: None,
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
                clock: Default::default(),
            },
            &src,
        )
    })
    .await
    .unwrap()
}

/// Which hub keys signed a miner's receipts, as served.
async fn receipt_signers(api_url: &str, seed: &str, path: Path) -> Vec<Key32> {
    let id = address_miner_id(&p2wpkh_for(seed.as_bytes()));
    let url = format!(
        "{api_url}/receipts/{}?path={}&limit=1000",
        id.hex(),
        path.as_str()
    );
    tokio::task::spawn_blocking(move || {
        let env: Envelope = ureq::get(&url).call().unwrap().into_json().unwrap();
        let mut signers = Vec::new();
        for r in env.body["receipts"].as_array().unwrap() {
            let bytes = hex::decode(r["hex"].as_str().unwrap()).unwrap();
            let receipt = Receipt::from_bytes(&bytes).unwrap();
            assert!(receipt.verify(), "receipt {r} does not verify");
            if !signers.contains(&receipt.hub_npub) {
                signers.push(receipt.hub_npub);
            }
        }
        signers
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_rotates_its_key_and_every_audit_still_passes() {
    let dir = std::env::temp_dir().join(format!("hb-rotation-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("hub.sqlite").to_string_lossy().to_string();
    // One share in 16 is a block, so blocks are mined under each key.
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 4096.0), 2));
    let sim = SimRelay::start();
    let (old, new) = (
        SigningKey::from_seed("rotation-old"),
        SigningKey::from_seed("rotation-new"),
    );
    let miners = ["rotation-fed-miner", "rotation-up-miner"];

    let before = start(&chain, &db, &old, &sim.url, miners).await;
    before.accepted_at_least(30).await;
    before.federation_blocks_at_least(4).await;
    before.stop().await;

    // The handover. A second rotation to the same key is refused, and the database
    // no longer opens for the old key.
    {
        let mut store = Store::open(Some(&db), "normal", old.pubkey()).unwrap();
        let (r, c) = store
            .rotate_key(&old, &new, "regtest", 1_800_000_000)
            .unwrap();
        let parsed = keyrot::parse_rotation(&r, &c).unwrap();
        assert_eq!((parsed.old, parsed.new), (old.pubkey(), new.pubkey()));
        assert!(parsed.effective[0] > 0 && parsed.effective[1] > 0);
        assert!(store
            .rotate_key(&new, &new, "regtest", 1_800_000_000)
            .is_err());
    }
    let refused = Store::open(Some(&db), "normal", old.pubkey())
        .err()
        .unwrap();
    assert!(refused.to_string().contains("key rotation"), "{refused:#}");

    let after = start(&chain, &db, &new, &sim.url, miners).await;
    after.accepted_at_least(30).await;
    after.federation_blocks_at_least(4).await;
    after.stop.store(true, Ordering::Relaxed);
    let api_url = after.api_url.clone();

    // Receipts from before and after are served, each verifying under its own key.
    for (seed, path) in [(miners[0], Path::Federation), (miners[1], Path::Upstream)] {
        assert_eq!(
            receipt_signers(&api_url, seed, path).await,
            vec![old.pubkey(), new.pubkey()],
            "{path:?}"
        );
    }

    // Both paths pass, for a miner who knows only the old key and for one who
    // joined knowing only the new one. Rule 2 walks across the rotation.
    // With no grace, so blocks mined under each key are judged: the hub gets time to pay.
    for known in [old.pubkey(), new.pubkey()] {
        for (seed, path) in [(miners[0], Path::Federation), (miners[1], Path::Upstream)] {
            let end = Instant::now() + Duration::from_secs(60);
            let r = loop {
                let r = audit(&chain, &api_url, known, path, seed, vec![sim.url.clone()])
                    .await
                    .unwrap();
                if r.failures.is_empty() || Instant::now() > end {
                    break r;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            };
            assert!(r.failures.is_empty(), "{path:?}: {:?}", r.failures);
            assert_eq!(r.hub_npub, new.pubkey());
            assert!(r.receipts >= 60, "{path:?}: {} receipts", r.receipts);
            if path == Path::Federation {
                assert!(r.blocks_checked > 0, "no block judged across the rotation");
                assert!(r.expected_sats > 0, "nothing owed across the rotation");
            }
        }
    }

    // Rule 10 reads the upstream receipts in the federation audit: those under the
    // old key count too, or a miner all upstream would look to have sent a share of
    // its work nowhere for a month.
    let upstream = audit(
        &chain,
        &api_url,
        new.pubkey(),
        Path::Upstream,
        miners[1],
        vec![],
    )
    .await
    .unwrap();
    let r = audit_split(
        &chain,
        &api_url,
        new.pubkey(),
        Path::Federation,
        miners[1],
        vec![],
        Some(hub_api::split::Split::Fixed(10_000)),
    )
    .await
    .unwrap();
    let split = r.split.expect("rule 10 ran");
    let counted: usize = split
        .days
        .iter()
        .map(|d| (d.receipts + d.left_out) as usize)
        .sum();
    assert_eq!(counted, upstream.receipts, "{:?}", split.notes);
    assert!(split.days.iter().all(|d| d.work_federation == 0));

    // A miner trusting some other key is told so, rather than following the chain.
    let stranger = SigningKey::from_seed("rotation-stranger").pubkey();
    let e = audit(
        &chain,
        &api_url,
        stranger,
        Path::Upstream,
        miners[1],
        vec![],
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("does not hold"), "{e:#}");

    // The relay gets the rotation and its confirmation.
    let end = Instant::now() + Duration::from_secs(20);
    while sim.events_of_kind(kinds::KEY_ROTATION).len() < 2 {
        assert!(Instant::now() < end, "the rotation never reached the relay");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Bindings made for the old key still apply.
    {
        let miner = SigningKey::from_seed("rotation-binder");
        let binding = hb_miner::binding_event(
            &miner,
            &hb_miner::BindingSpec {
                hub: Some(old.pubkey()),
                payout_script: &p2wpkh_for(b"rotation-binder"),
                address: None,
                donation_bps: None,
                alias: None,
                chain: "regtest",
                public: false,
            },
            hubledger::util::now_ms() / 1000,
        );
        after
            .engine
            .lock()
            .unwrap()
            .apply_binding(&binding)
            .unwrap();
    }
    after.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The stolen-key case the rotation exists for: a thief runs the old key after the
/// real hub moved on and serves an API with no rotation in it. The relay still has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_hiding_a_rotation_is_caught_from_the_relays() {
    let chain = Arc::new(SimChain::new(bits_for(1.0 / 256.0), 2));
    let sim = SimRelay::start();
    let dir = std::env::temp_dir().join(format!("hb-rotation-hide-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("hub.sqlite").to_string_lossy().to_string();
    let (old, new) = (
        SigningKey::from_seed("hide-old"),
        SigningKey::from_seed("hide-new"),
    );
    let miners = ["hide-fed-miner", "hide-up-miner"];
    let hub = start(&chain, &db, &old, &sim.url, miners).await;
    hub.accepted_at_least(5).await;

    // The honest operator rotated elsewhere; both events reached the relay.
    let rotation = keyrot::rotation_event(&old, &new.pubkey(), [1, 1], "regtest", 1_800_000_000);
    let confirmation = keyrot::confirmation_event(&new, &rotation, 1_800_000_001);
    let url = sim.url.clone();
    tokio::task::spawn_blocking(move || {
        let mut c = relay::RelayConn::connect(&url).unwrap();
        c.publish(&rotation).unwrap();
        c.publish(&confirmation).unwrap();
    })
    .await
    .unwrap();

    // Without the relay the old key's hub looks fine; with it, it does not.
    let api_url = hub.api_url.clone();
    audit(
        &chain,
        &api_url,
        old.pubkey(),
        Path::Upstream,
        miners[1],
        vec![],
    )
    .await
    .unwrap();
    let e = audit(
        &chain,
        &api_url,
        old.pubkey(),
        Path::Upstream,
        miners[1],
        vec![sim.url.clone()],
    )
    .await
    .unwrap_err();
    assert!(
        e.to_string().contains("relays hold a key rotation"),
        "{e:#}"
    );
    hub.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}
