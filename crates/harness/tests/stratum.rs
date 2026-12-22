//! The Stratum server as a miner meets it, over TCP.
//!
//! `a_header_space_is_credited_at_one_difficulty`: a session's difficulty
//! rises and falls with vardiff. Every share in one header space is credited
//! at one difficulty, whichever of the space's job ids it names, and must
//! meet it: the receipts' `local_target` show it. A rise waits for the next
//! job, so a share held back on the job before is credited at that job's
//! difficulty; a fall sends the job again under a new id and lowers its whole
//! space. An address is bound by its first accepted share, not by
//! `mining.authorize`, a rejected share makes no worker row, and a share
//! naming a job the port never sent (the upstream path's, on a federation
//! port) is not found.
//!
//! `hostile_connections_are_closed_and_capped`: a line with no end, a
//! connection that never authorizes, one with no share accepted (whatever
//! else it sends), too many workers on one connection, too many connections
//! from one address (refused) and in all (the one with no share closed).

use harness::chain::SimChain;
use harness::devnet::p2wpkh_for;
use harness::load::{bits_for, hub_config, hub_key};
use hub_api::config::StratumCfg;
use hub_api::{stratum, Engine, SharedEngine};
use hubledger::btc::{self, Header};
use hubledger::keys::address_miner_id;
use hubledger::target::{normalize, target_from_difficulty, to_compact, U256};
use hubledger::types::Path;
use hubledger::Hash32;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// The port's floor and starting difficulty.
const FLOOR: f64 = 1.0 / 65536.0;

struct Hub {
    engine: SharedEngine,
    chain: Arc<SimChain>,
    federation: String,
    upstream: String,
}

/// A standalone hub with a federation port and an upstream port, both
/// `port(listen, path)`, on a chain whose shares are not blocks and whose
/// tip stays until the test moves it, so its jobs stay.
async fn start(port: impl Fn(String, &str) -> StratumCfg) -> Hub {
    let chain = Arc::new(SimChain::new(bits_for(1_000.0), 10));
    let mut cfg = hub_config(None, "normal", 300);
    let fl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ul = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let federation = fl.local_addr().unwrap().to_string();
    let upstream = ul.local_addr().unwrap().to_string();
    cfg.stratum = vec![
        port(federation.clone(), "federation"),
        port(upstream.clone(), "upstream"),
    ];
    cfg.validate().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::new(cfg.clone(), hub_key(), chain.clone(), None, None).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (up_tx, up_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(stratum::run_driver(engine.clone(), tx, 100));
    tokio::spawn(stratum::run_upstream_driver(engine.clone(), up_tx, 100));
    for (l, s) in [(fl, &cfg.stratum[0]), (ul, &cfg.stratum[1])] {
        let feeds = stratum::Feeds::for_listener(s, &rx, &up_rx);
        tokio::spawn(stratum::serve(engine.clone(), l, s.clone(), feeds));
    }
    Hub {
        engine,
        chain,
        federation,
        upstream,
    }
}

/// A `mining.notify` as the client took it, and the difficulty the hub had
/// set when it came.
#[derive(Debug, Clone)]
struct Notified {
    id: String,
    prev_hash: Hash32,
    coinb1: Vec<u8>,
    coinb2: Vec<u8>,
    branch: Vec<Hash32>,
    version: u32,
    bits: u32,
    ntime: u32,
    diff: f64,
}

struct Client {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
    next_id: u64,
    en1: Vec<u8>,
    en2: u32,
    diff: f64,
    jobs: Vec<Notified>,
}

impl Client {
    async fn connect(addr: &str) -> Client {
        Self::from(TcpStream::connect(addr).await.unwrap())
    }

    /// A connection from another loopback address.
    async fn connect_from(from: &str, addr: &str) -> Client {
        let s = TcpSocket::new_v4().unwrap();
        s.bind(format!("{from}:0").parse().unwrap()).unwrap();
        Self::from(s.connect(addr.parse().unwrap()).await.unwrap())
    }

    fn from(sock: TcpStream) -> Client {
        let (r, w) = sock.into_split();
        Client {
            r: BufReader::new(r),
            w,
            next_id: 1,
            en1: vec![],
            en2: 0,
            diff: 0.0,
            jobs: vec![],
        }
    }

    async fn send(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let line = json!({ "id": id, "method": method, "params": params }).to_string() + "\n";
        self.w.write_all(line.as_bytes()).await.unwrap();
        id
    }

    /// The next line, or `None` when the hub closed the connection.
    async fn recv(&mut self, secs: u64) -> Option<Value> {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(secs), self.r.read_line(&mut line))
            .await
            .expect("a line from the hub in time");
        match n {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(serde_json::from_str(&line).unwrap()),
        }
    }

    /// Take a notification: a new difficulty, or a job at the one in force.
    fn take(&mut self, v: &Value) {
        let p = &v["params"];
        match v["method"].as_str() {
            Some("mining.set_difficulty") => self.diff = p[0].as_f64().unwrap(),
            Some("mining.notify") => {
                let hex32 = |s: &Value| {
                    let mut b = [0u8; 32];
                    hex::decode_to_slice(s.as_str().unwrap(), &mut b).unwrap();
                    b
                };
                let u32hex = |s: &Value| u32::from_str_radix(s.as_str().unwrap(), 16).unwrap();
                self.jobs.push(Notified {
                    id: p[0].as_str().unwrap().into(),
                    prev_hash: btc::prevhash_from_stratum(p[1].as_str().unwrap()).unwrap(),
                    coinb1: hex::decode(p[2].as_str().unwrap()).unwrap(),
                    coinb2: hex::decode(p[3].as_str().unwrap()).unwrap(),
                    branch: p[4].as_array().unwrap().iter().map(hex32).collect(),
                    version: u32hex(&p[5]),
                    bits: u32hex(&p[6]),
                    ntime: u32hex(&p[7]),
                    diff: self.diff,
                });
            }
            _ => {}
        }
    }

    /// Call `method` and take the notifications before its answer.
    async fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.send(method, params).await;
        loop {
            let v = self.recv(10).await.expect("the hub's answer");
            if v["id"] == json!(id) {
                return v;
            }
            self.take(&v);
        }
    }

    /// Take notifications until `f` holds.
    async fn until(&mut self, secs: u64, f: impl Fn(&Client) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while !f(self) {
            assert!(Instant::now() < deadline, "not within {secs} s");
            if let Some(v) = self.recv(secs).await {
                self.take(&v);
            }
        }
    }

    async fn subscribe(&mut self) {
        let r = self.call("mining.subscribe", json!(["test/1"])).await;
        self.en1 = hex::decode(r["result"][1].as_str().unwrap()).unwrap();
    }

    fn job(&self, id: &str) -> Notified {
        self.jobs.iter().rev().find(|j| j.id == id).unwrap().clone()
    }

    /// A share on `job` whose hash value `ok` takes: `[en2, ntime, nonce]`.
    fn grind(&mut self, job: &Notified, ok: impl Fn(U256) -> bool) -> Value {
        loop {
            self.en2 += 1;
            let en2 = self.en2.to_be_bytes();
            let cb = btc::assemble_coinbase(&job.coinb1, &self.en1, &en2, &job.coinb2);
            let mut h = Header {
                version: job.version,
                prev_hash: job.prev_hash,
                merkle_root: btc::merkle_root_from_branch(&btc::txid(&cb), &job.branch),
                time: job.ntime,
                bits: job.bits,
                nonce: 0,
            };
            for nonce in 0..1_000_000u32 {
                h.nonce = nonce;
                if ok(U256::from_little_endian(&h.hash())) {
                    return json!([
                        hex::encode(en2),
                        format!("{:08x}", job.ntime),
                        format!("{nonce:08x}")
                    ]);
                }
            }
        }
    }

    /// Submit a share on job `id`, as `user`, whose hash meets `meet` and,
    /// with `miss`, does not meet that: the hub's answer.
    async fn submit(&mut self, user: &str, id: &str, meet: f64, miss: Option<f64>) -> Value {
        let job = self.job(id);
        let (t, m) = (
            target_from_difficulty(meet),
            miss.map(target_from_difficulty),
        );
        let s = self.grind(&job, |v| v <= t && m.is_none_or(|m| v > m));
        let params = json!([user, id, s[0], s[1], s[2]]);
        self.call("mining.submit", params).await
    }
}

fn compact(d: f64) -> u32 {
    to_compact(normalize(target_from_difficulty(d)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_header_space_is_credited_at_one_difficulty() {
    let hub = start(|listen, path| StratumCfg {
        listen,
        path: path.into(),
        start_difficulty: FLOOR,
        min_difficulty: FLOOR,
        vardiff_target_secs: 1,
        idle_timeout_secs: 0,
        ..Default::default()
    })
    .await;
    let script = p2wpkh_for(b"stratum vardiff miner");
    let miner = address_miner_id(&script);
    let user = format!(
        "{}.rig",
        btc::script_to_address(&script, "regtest").unwrap()
    );
    let mut c = Client::connect(&hub.federation).await;
    c.subscribe().await;
    let r = c.call("mining.authorize", json!([user, "x"])).await;
    assert_eq!(r["result"], json!(true), "{r}");
    c.until(10, |c| !c.jobs.is_empty()).await;
    let a = c.jobs[0].clone();
    assert_eq!(a.diff, FLOOR);
    {
        // Authorized, but no share yet: nothing is bound or stored.
        let e = hub.engine.lock().unwrap();
        assert!(!e.state.bindings.contains_key(&miner));
        assert_eq!(e.store().count("bindings").unwrap(), 0);
    }
    // A rejected share makes no worker row.
    let r = c
        .call(
            "mining.submit",
            json!([
                user,
                "ffff",
                "00000000",
                format!("{:08x}", a.ntime),
                "00000000"
            ]),
        )
        .await;
    assert_eq!(r["error"][0], json!(21), "{r}");
    assert!(hub
        .engine
        .lock()
        .unwrap()
        .state
        .workers
        .keys()
        .all(|w| w.npub != miner));
    // The upstream path's job, on this federation port: not this port's job.
    let up = loop {
        if let Some(j) = hub.engine.lock().unwrap().current_job_on(Path::Upstream) {
            break j.clone();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let target = target_from_difficulty(FLOOR);
    let p = harness::load::grind(&up, c.en1.clone().try_into().unwrap(), 1 << 30, target);
    let r = c
        .call(
            "mining.submit",
            json!([
                user,
                format!("{:x}", up.job_id),
                hex::encode(&p.extranonce2),
                format!("{:08x}", p.ntime),
                format!("{:08x}", p.nonce)
            ]),
        )
        .await;
    assert_eq!(r["error"][0], json!(21), "another path's job: {r}");

    // Shares at the floor until vardiff wants more (16 of them, at once):
    // nothing goes out, and the job's header space keeps the floor.
    let mut credited = vec![];
    for n in 0..20 {
        let r = c.submit(&user, &a.id, a.diff, None).await;
        assert_eq!(r["result"], json!(true), "{r}");
        credited.push(a.diff);
        if n == 0 {
            let e = hub.engine.lock().unwrap();
            let b = e.state.bindings[&miner].active.clone().unwrap();
            assert_eq!(b.payout_script, script, "bound by its first share");
        }
    }
    assert_eq!((c.jobs.len(), c.diff), (1, FLOOR), "a rise sends nothing");
    // The next job, another space, goes out at the new difficulty.
    hub.chain.advance(1);
    c.until(10, |c| c.jobs.len() == 2).await;
    let b = c.jobs[1].clone();
    let d1 = b.diff;
    assert!(d1 > a.diff, "a rise: {d1}");
    assert_ne!(b.prev_hash, a.prev_hash);

    // A share on the first job that meets the new difficulty, as one held
    // back for it would: credited at its own job's.
    let r = c.submit(&user, &a.id, d1, None).await;
    assert_eq!(r["result"], json!(true), "{r}");
    credited.push(a.diff);
    // On the new job, only the new difficulty counts.
    let r = c.submit(&user, &b.id, a.diff, Some(d1)).await;
    assert_eq!(r["error"][0], json!(23), "below its job's difficulty: {r}");
    let r = c.submit(&user, &b.id, d1, None).await;
    assert_eq!(r["result"], json!(true), "{r}");
    credited.push(d1);

    // No shares for four intervals: vardiff halves it, and the job goes out
    // again at once under a new id.
    c.until(15, |c| c.jobs.len() == 3).await;
    let b2 = c.jobs[2].clone();
    let d2 = b2.diff;
    assert!(d2 < d1 && d2 >= FLOOR, "a fall: {d2}");
    assert!(![a.id.as_str(), b.id.as_str()].contains(&b2.id.as_str()));
    assert_eq!(
        (&b2.coinb1, b2.prev_hash),
        (&b.coinb1, b.prev_hash),
        "the same job"
    );
    // The whole space fell: under either id, a share meeting only the lower
    // difficulty is taken, and one meeting the higher is credited no more.
    for (id, meet, miss) in [
        (&b.id, d2, Some(d1)),
        (&b.id, d1, None),
        (&b2.id, d1, None),
        (&b2.id, d2, Some(d1)),
    ] {
        let r = c.submit(&user, id, meet, miss).await;
        assert_eq!(r["result"], json!(true), "{id} {meet}: {r}");
        credited.push(d2);
    }
    // The first job's space keeps its own.
    let r = c.submit(&user, &a.id, a.diff, None).await;
    assert_eq!(r["result"], json!(true), "{r}");
    credited.push(a.diff);

    // The receipts, in order, carry each share's job's difficulty.
    let e = hub.engine.lock().unwrap();
    let receipts = e
        .store()
        .receipts_after(Path::Federation, &miner, 0, 1_000)
        .unwrap();
    let got: Vec<u32> = receipts.iter().map(|r| r.receipt.local_target).collect();
    let want: Vec<u32> = credited.iter().map(|d| compact(*d)).collect();
    assert_eq!(got, want);
    // Rejections counted against the worker once it had a share accepted.
    let w = e
        .state
        .workers
        .iter()
        .find(|(k, _)| k.npub == miner)
        .map(|(_, w)| w.clone())
        .unwrap();
    assert_eq!((w.accepted as usize, w.rejected), (credited.len(), 1));
    let rejections: u64 = e.metrics.share_rejections.values().sum();
    assert_eq!(rejections, 3);
}

/// A connection that the hub closes reads to its end; one it keeps does not.
async fn closed(c: &mut Client, secs: u64) -> bool {
    let mut b = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(secs), c.r.read(&mut b)).await {
            Err(_) => return false,
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_connections_are_closed_and_capped() {
    let hub = start(|listen, path| StratumCfg {
        listen,
        path: path.into(),
        start_difficulty: FLOOR,
        min_difficulty: FLOOR,
        vardiff_target_secs: 1,
        max_sessions: 3,
        max_sessions_per_ip: 2,
        max_workers_per_session: 2,
        authorize_timeout_secs: 1,
        idle_timeout_secs: 4,
        ..Default::default()
    })
    .await;
    let addr = hub.federation.clone();
    let user = |n: u8| {
        let script = p2wpkh_for(&[b'w', n]);
        format!(
            "{}.rig",
            btc::script_to_address(&script, "regtest").unwrap()
        )
    };

    // A line with no end: closed once it passes 16 KiB.
    let mut c = Client::connect(&addr).await;
    let _ = c.w.write_all(&vec![b'x'; 20 * 1024]).await;
    assert!(closed(&mut c, 5).await, "an endless line");

    // Workers on one connection, at most two.
    let mut c = Client::connect(&addr).await;
    c.subscribe().await;
    for n in 0..2 {
        let r = c.call("mining.authorize", json!([user(n), "x"])).await;
        assert_eq!(r["result"], json!(true), "{r}");
    }
    let r = c.call("mining.authorize", json!([user(2), "x"])).await;
    assert_eq!(r["error"][0], json!(24), "a third worker: {r}");
    // The same worker again is no new one.
    let r = c.call("mining.authorize", json!([user(1), "x"])).await;
    assert_eq!(r["result"], json!(true), "{r}");
    // No share for idle_timeout_secs: closed.
    let t = Instant::now();
    assert!(closed(&mut c, 15).await, "an idle connection");
    assert!(t.elapsed() >= Duration::from_secs(3), "{:?}", t.elapsed());

    // Nor does anything else the client sends keep it open: a line a second,
    // each a submit the hub refuses.
    let mut c = Client::connect(&addr).await;
    c.subscribe().await;
    let r = c.call("mining.authorize", json!([user(3), "x"])).await;
    assert_eq!(r["result"], json!(true), "{r}");
    let t = Instant::now();
    let mut ended = false;
    while !ended && t.elapsed() < Duration::from_secs(20) {
        let junk = b"{\"id\":9,\"method\":\"mining.submit\",\"params\":[]}\n";
        if c.w.write_all(junk).await.is_err() {
            break;
        }
        ended = closed(&mut c, 1).await;
    }
    assert!(ended, "kept open by lines that are no share");
    assert!(t.elapsed() >= Duration::from_secs(3), "{:?}", t.elapsed());

    // Subscribed and never authorized: closed after authorize_timeout_secs.
    let mut c = Client::connect(&addr).await;
    c.subscribe().await;
    assert!(closed(&mut c, 10).await, "never authorized");

    // Two connections from one address: a third from it is refused.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut a1 = Client::connect_from("127.0.0.1", &addr).await;
    a1.subscribe().await;
    let mut a2 = Client::connect_from("127.0.0.1", &addr).await;
    a2.subscribe().await;
    let mut a3 = Client::connect_from("127.0.0.1", &addr).await;
    assert!(closed(&mut a3, 5).await, "a third from one address");
    let mut b1 = Client::connect_from("127.0.0.2", &addr).await;
    b1.subscribe().await;
    // Three in all: a fourth takes the place of the oldest with no share.
    let mut b2 = Client::connect_from("127.0.0.2", &addr).await;
    b2.subscribe().await;
    assert!(closed(&mut a1, 2).await, "the oldest, closed for a fourth");
    for c in [&mut a2, &mut b1] {
        assert!(!closed(c, 0).await);
    }
    // The other port counts its own.
    let mut u = Client::connect_from("127.0.0.1", &hub.upstream).await;
    u.subscribe().await;
    assert!(!closed(&mut a2, 0).await);
    // A closed connection frees its place: the next closes no one.
    drop(b2);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut a4 = Client::connect_from("127.0.0.1", &addr).await;
    a4.subscribe().await;
    for c in [&mut a2, &mut b1] {
        assert!(!closed(c, 0).await);
    }
}

/// Group-commit batching under `synchronous = "full"` (`group_commit_ms = 5`):
/// concurrent Stratum `mining.submit` requests coalesce into fewer SQLite
/// transactions, return valid signed receipts, detect intra-batch duplicates,
/// and never acknowledge a share if the SQLite batch commit fails (fail-stopping
/// the hub so `/health` reports `ok: false`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_commit_coalesces_detects_intra_batch_dupes_and_fail_stops_on_commit_error() {
    let db_path = std::env::temp_dir()
        .join(format!(
            "hb-stratum-gc-{}-{}.sqlite",
            std::process::id(),
            hubledger::util::now_ms()
        ))
        .to_string_lossy()
        .into_owned();
    let cleanup = |p: &str| {
        for s in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{p}{s}"));
        }
    };

    let chain = Arc::new(SimChain::new(bits_for(1_000.0), 10));
    let mut cfg = hub_config(Some(db_path.clone()), "full", 300);
    cfg.storage.group_commit_ms = 5;
    let fl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = fl.local_addr().unwrap().to_string();
    cfg.stratum = vec![StratumCfg {
        listen: addr.clone(),
        path: "federation".into(),
        start_difficulty: FLOOR,
        min_difficulty: FLOOR,
        vardiff_target_secs: 60,
        idle_timeout_secs: 0,
        ..Default::default()
    }];
    cfg.validate().unwrap();
    let engine = Arc::new(Mutex::new(
        Engine::new(cfg.clone(), hub_key(), chain.clone(), None, None).unwrap(),
    ));
    let (tx, rx) = tokio::sync::watch::channel(None);
    let (_up_tx, up_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(stratum::run_driver(engine.clone(), tx, 100));
    let feeds = stratum::Feeds::for_listener(&cfg.stratum[0], &rx, &up_rx);
    tokio::spawn(stratum::serve(
        engine.clone(),
        fl,
        cfg.stratum[0].clone(),
        feeds,
    ));

    // Wait for the first job to be issued so all clients get it immediately. A hub
    // whose disk is under `storage.min_free_mib` issues none until there is more:
    // say why rather than wait forever.
    let deadline = Instant::now() + Duration::from_secs(30);
    while engine.lock().unwrap().current_job().is_none() {
        if Instant::now() >= deadline {
            let alerts = engine.lock().unwrap().health_body()["alerts"].clone();
            panic!("no job within 30 s; alerts: {alerts}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Open 12 concurrent Stratum clients, each mining as a distinct address miner.
    const CLIENTS: usize = 12;
    let mut clients = Vec::with_capacity(CLIENTS);
    let mut users = Vec::with_capacity(CLIENTS);
    let mut miner_ids = Vec::with_capacity(CLIENTS);
    for i in 0..CLIENTS {
        let script = p2wpkh_for(format!("gc-miner-{i}").as_bytes());
        let id = address_miner_id(&script);
        let user = format!(
            "{}.rig",
            btc::script_to_address(&script, "regtest").unwrap()
        );
        let mut c = Client::connect(&addr).await;
        c.subscribe().await;
        let r = c.call("mining.authorize", json!([user, "x"])).await;
        assert_eq!(r["result"], json!(true), "{r}");
        c.until(10, |c| !c.jobs.is_empty()).await;
        clients.push(c);
        users.push(user);
        miner_ids.push(id);
    }

    // Pre-grind one valid share per client so all 12 submits hit the server together.
    let target = target_from_difficulty(FLOOR);
    let mut payloads = Vec::with_capacity(CLIENTS);
    for (i, c) in clients.iter_mut().enumerate() {
        let job = c.jobs[0].clone();
        let s = c.grind(&job, |v| v <= target);
        payloads.push(json!([users[i], job.id, s[0], s[1], s[2]]));
    }

    // Fire all 12 submits concurrently across sessions.
    let mut set = tokio::task::JoinSet::new();
    for (mut c, params) in clients.into_iter().zip(payloads.iter().cloned()) {
        set.spawn(async move {
            let reply = c.call("mining.submit", params).await;
            (c, reply)
        });
    }
    let mut clients = Vec::with_capacity(CLIENTS);
    while let Some(res) = set.join_next().await {
        let (c, reply) = res.unwrap();
        assert_eq!(
            reply["result"],
            json!(true),
            "valid share rejected: {reply}"
        );
        clients.push(c);
    }

    // Verify coalescing, valid signed receipts, synchronous = FULL, and persisted bindings.
    {
        let e = engine.lock().unwrap();
        assert_eq!(e.store().synchronous().unwrap(), 2, "synchronous = FULL");
        assert_eq!(e.metrics.shares_accepted, CLIENTS as u64);
        assert!(
            e.metrics.share_commit_batches < CLIENTS as u64,
            "expected concurrent submits to coalesce: {} batches for {} shares",
            e.metrics.share_commit_batches,
            e.metrics.shares_accepted
        );
        assert_eq!(e.store().count("shares").unwrap(), CLIENTS as u64);
        assert_eq!(e.store().count("receipts").unwrap(), CLIENTS as u64);
        assert_eq!(e.store().count("bindings").unwrap(), CLIENTS as u64);
        for id in &miner_ids {
            let rs = e
                .store()
                .receipts_after(Path::Federation, id, 0, 10)
                .unwrap();
            assert_eq!(rs.len(), 1);
            assert!(rs[0].receipt.verify(), "signed receipt must verify");
        }
    }

    // Intra-batch duplicate detection: submit the exact same fresh share twice in one
    // batch via Engine::submit_batch (guaranteed same batch).
    let c0 = &mut clients[0];
    let job = c0.jobs[0].clone();
    let s = c0.grind(&job, |v| v <= target);
    let p_dup = hub_api::engine::SubmitParams {
        extranonce1: c0.en1.clone(),
        extranonce2: hex::decode(s[0].as_str().unwrap()).unwrap(),
        job_id: u64::from_str_radix(&job.id, 16).unwrap(),
        ntime: u32::from_str_radix(s[1].as_str().unwrap(), 16).unwrap(),
        nonce: u32::from_str_radix(s[2].as_str().unwrap(), 16).unwrap(),
        version: job.version,
        target,
    };
    {
        let mut e = engine.lock().unwrap();
        let res = e.submit_batch(&[
            hub_api::engine::BatchSubmission {
                npub: miner_ids[0],
                worker: "rig",
                address: None,
                params: &p_dup,
            },
            hub_api::engine::BatchSubmission {
                npub: miner_ids[0],
                worker: "rig",
                address: None,
                params: &p_dup,
            },
        ]);
        assert_eq!(res.len(), 2);
        assert!(res[0].is_ok(), "first copy accepted: {:?}", res[0]);
        assert!(
            matches!(res[1], Err(hub_api::engine::SubmitError::Duplicate(_))),
            "second copy in same batch must be duplicate: {:?}",
            res[1]
        );
    }

    // Now simulate a SQLite write/commit failure and verify Stratum NEVER acks any share
    // in the batch and the hub fail-stops (`/health` ok == false).
    let accepted_before = {
        let e = engine.lock().unwrap();
        e.store()
            .conn()
            .execute_batch(
                "CREATE TRIGGER fail_shares BEFORE INSERT ON shares
                 BEGIN SELECT RAISE(ABORT, 'simulated disk full'); END;",
            )
            .unwrap();
        e.metrics.shares_accepted
    };
    let mut fail_set = tokio::task::JoinSet::new();
    for mut c in clients.into_iter().take(4) {
        let job = c.jobs[0].clone();
        let s = c.grind(&job, |v| v <= target);
        // Look up this client's authorized user (any authorized user on that session works;
        // find matching user by submitting a fresh share via c).
        // Re-authorize with a known address so we don't need to track order after JoinSet.
        let script = p2wpkh_for(format!("gc-fail-{}", c.en1[3]).as_bytes());
        let user = format!(
            "{}.rig",
            btc::script_to_address(&script, "regtest").unwrap()
        );
        let auth = c.call("mining.authorize", json!([user, "x"])).await;
        assert_eq!(auth["result"], json!(true), "{auth}");
        let params = json!([user, job.id, s[0], s[1], s[2]]);
        fail_set.spawn(async move { c.call("mining.submit", params).await });
    }
    while let Some(res) = fail_set.join_next().await {
        let reply = res.unwrap();
        assert_eq!(
            reply["result"],
            Value::Null,
            "unpersisted share MUST NOT be acknowledged: {reply}"
        );
        assert_eq!(reply["error"][0], json!(20), "{reply}");
    }
    {
        let e = engine.lock().unwrap();
        assert!(e.storage_error.is_some(), "hub must fail-stop");
        assert_eq!(
            e.health_body()["ok"],
            json!(false),
            "/health must report ok: false"
        );
        assert_eq!(e.metrics.shares_accepted, accepted_before);
        assert_eq!(e.store().count("shares").unwrap(), accepted_before);
        assert_eq!(e.store().count("receipts").unwrap(), accepted_before);
    }

    drop(engine);
    cleanup(&db_path);
}
