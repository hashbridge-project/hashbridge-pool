//! Hub-shares the node has not answered for (P-H1, N-H6): kept, sent again, and decided.

use super::tests::{grind_share, AcceptingTip};
use super::*;
use crate::config::HubConfig;
use crate::store::durable_commits;

const MINUTE: u64 = 60_000;

struct Db(String);

impl Db {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "hb-node-submits-{}-{name}.sqlite",
            std::process::id()
        ));
        let db = Db(p.to_string_lossy().into_owned());
        db.remove();
        db
    }

    fn remove(&self) {
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", self.0));
        }
    }

    /// A hub with a node, on this database, at `clock`.
    fn hub(&self, clock: &Clock) -> Engine {
        let mut cfg = HubConfig::from_toml(
            "[identity]\nhub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"\n\
             payout_script = \"51\"\n[[stratum]]\npath = \"federation\"\n\
             [sidecar]\nnode_url = \"127.0.0.1:1\"\nnode_token = \"t\"\n\
             [storage]\nsynchronous = \"normal\"\n",
        )
        .unwrap();
        cfg.storage.db_path = Some(self.0.clone());
        let key = SigningKey::from_seed("node-submits");
        let chain = Arc::new(AcceptingTip::new(1));
        Engine::with_clock(cfg, key, chain, None, None, clock.clone()).unwrap()
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        self.remove();
    }
}

fn clock() -> Clock {
    Clock::starting_at(20_400 * DAY_MS + 3_600_000)
}

/// Link the node, and take its job `id` on the root the hub names.
fn node_work(e: &mut Engine, id: &str) -> Arc<Job> {
    node_work_at(e, id, from_compact(0x207f_ffff))
}

/// [`node_work`], with the share chain at `target`.
fn node_work_at(e: &mut Engine, id: &str, target: U256) -> Arc<Job> {
    e.node_set_target(target);
    e.node_link_up();
    let (snapshot_seq, root) = e.node_root_due().unwrap().expect("a root is due");
    e.node_job(&work_on(id, snapshot_seq, &root), &[0; 4])
        .unwrap()
        .expect("a job");
    Arc::new(e.current_job().unwrap().clone())
}

/// The node's job `id` on the root of snapshot `snapshot_seq`.
fn work_on(id: &str, snapshot_seq: u32, root: &Key32) -> NodeNotify {
    let mut signature = ROOT_TAG.to_vec();
    signature.extend_from_slice(&root.0);
    let out = TxOut {
        value: 1,
        script: vec![0x51],
    };
    let (coinb1, coinb2) = btc::coinbase_parts_tagged(100, &[out], 12, &signature);
    NodeNotify {
        job_id: id.into(),
        prevhash: "02".repeat(32),
        coinb1: hex::encode(coinb1),
        coinb2: hex::encode(coinb2),
        branch: vec![],
        version: "20000000".into(),
        nbits: "1f7fffff".into(),
        ntime: format!("{:08x}", 1_761_900_000),
        clean: true,
        snapshot_seq,
    }
}

/// A share on `job`, distinct by `fill`.
fn params(job: &Job, fill: u8, block: bool) -> SubmitParams {
    grind_share(job, fill, from_compact(0x207f_ffff), block)
}

fn mine(e: &mut Engine, job: &Job, fill: u8, block: bool) -> Key32 {
    let miner = SigningKey::from_seed("node-submits-miner").pubkey();
    e.submit(miner, "w1", &params(job, fill, block))
        .unwrap()
        .share_hash
}

fn row(e: &Engine, share: &Key32) -> HubShareRow {
    e.store.hub_share(share).unwrap().expect("a hub-share")
}

fn state(e: &Engine, share: &Key32) -> Option<String> {
    e.store
        .conn()
        .query_row(
            "SELECT state FROM node_submits WHERE share_hash = ?1",
            [&share.0[..]],
            |r| r.get(0),
        )
        .ok()
}

fn times_sent(e: &Engine, share: &Key32) -> u32 {
    e.store
        .conn()
        .query_row(
            "SELECT sends FROM node_submits WHERE share_hash = ?1",
            [&share.0[..]],
            |r| r.get(0),
        )
        .unwrap()
}

/// What is due, up to `max`, as a link takes it and writes it all out.
fn send(e: &mut Engine, max: usize) -> Vec<NodeSubmit> {
    let out = e.take_node_submits(max);
    e.node_submits_written(out.iter().map(|s| s.share_hash).collect());
    out
}

fn sent(e: &mut Engine) -> Vec<Key32> {
    let out = send(e, NODE_SUBMITS_PER_PASS);
    out.iter().map(|s| s.share_hash).collect()
}

/// A node on mainnet names its network `main`, as Bitcoin Core does, or `bitcoin`, as
/// rust-bitcoin: a hub on `networks/mainnet.toml` links with either, and with no other chain's.
#[tokio::test]
async fn a_mainnet_hub_links_with_a_node_by_either_of_its_names() {
    use node_ipc::Msg;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const MAINNET: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../networks/mainnet.toml");
    for (network, links) in [
        ("main", true),
        ("bitcoin", true),
        ("mainnet", true),
        ("signet", false),
        ("test", false),
    ] {
        let mut cfg = HubConfig::from_toml(
            "[identity]\nhub_nsec = \"0000000000000000000000000000000000000000000000000000000000000003\"\n\
             payout_script = \"51\"\n[network]\nchain = \"mainnet\"\n[[stratum]]\npath = \"federation\"\n\
             [sidecar]\nnode_url = \"127.0.0.1:1\"\nnode_token = \"t\"\n",
        )
        .unwrap();
        cfg.network.params_file = Some(MAINNET.into());
        let key = SigningKey::from_seed("mainnet-hub");
        let chain = Arc::new(AcceptingTip::new(1));
        let e = Engine::with_clock(cfg, key, chain, None, None, clock()).unwrap();
        let p = e.network_params.as_ref().unwrap();
        assert_eq!(p.chain, "mainnet");
        let welcome = Msg::Welcome {
            extranonce1: "0a0b0c0d".into(),
            extranonce2_size: 8,
            version_mask: 0x1fff_e000,
            network: network.into(),
            genesis: p.genesis_share_hash.clone(),
            ruleset_version: Some(p.limits().ruleset_version),
            max_payees: Some(p.limits().max_payees),
        };
        let engine = Arc::new(std::sync::Mutex::new(e));

        let node = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let link = crate::node_link::NodeLinkCfg {
            url: node.local_addr().unwrap().to_string(),
            token: "t".into(),
            payout_address: "bc1".into(),
        };
        let (jobs, _keep) = tokio::sync::watch::channel(None);
        let hub = tokio::spawn(crate::node_link::run(engine.clone(), jobs, link));
        let (mut sock, _) = node.accept().await.unwrap();
        let mut len = [0u8; 4];
        sock.read_exact(&mut len).await.unwrap();
        let mut hello = vec![0u8; node_ipc::frame_len(len).unwrap()];
        sock.read_exact(&mut hello).await.unwrap();
        sock.write_all(&node_ipc::encode(1, welcome)).await.unwrap();
        // Refused, the hub closes; taken, it names a root.
        let answered = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            sock.read_exact(&mut len),
        );
        let answered = answered.await.expect("the hub said nothing").is_ok();
        assert_eq!(answered, links, "{network}");
        assert_eq!(engine.lock().unwrap().node_live, links, "{network}");
        hub.abort();
    }
}

/// A lost link leaves its unanswered hub-shares queued, and the next takes them: a block
/// first, with the job and the extranonce it was found on.
#[test]
fn a_lost_link_leaves_its_hub_shares_to_the_next() {
    let db = Db::new("relink");
    let mut e = db.hub(&clock());
    let job = node_work(&mut e, "job-a");
    let share = mine(&mut e, &job, 1, false);
    let block = mine(&mut e, &job, 2, true);
    let first = e.take_node_submits(NODE_SUBMITS_PER_PASS);
    assert_eq!(first.len(), 2);
    assert_eq!((first[0].share_hash, first[0].is_block), (block, true));
    assert_eq!(first[0].job_id, "job-a");
    assert_eq!(first[0].extranonce2, [0, 0, 0, 0, 2, 2, 2, 2]);
    assert!(sent(&mut e).is_empty(), "sent once on a link");

    e.node_down("connection closed");
    for s in [&share, &block] {
        assert_eq!(row(&e, s).accepted, None, "no verdict was given");
        assert_eq!(state(&e, s).as_deref(), Some("queued"));
    }
    assert_eq!(e.metrics.hub_shares_rejected, 0);
    e.node_link_up();
    assert_eq!(e.take_node_submits(NODE_SUBMITS_PER_PASS), first);

    e.node_ack(&share, true, None);
    e.node_ack(&block, false, Some("low difficulty".into()));
    assert_eq!(row(&e, &share).accepted, Some(true));
    assert_eq!(row(&e, &block).accepted, Some(false));
    assert_eq!((state(&e, &share), state(&e, &block)), (None, None));
    e.node_down("again");
    assert!(sent(&mut e).is_empty(), "answered for");
}

/// A hub that stopped before the node answered sends its hub-shares again, for ten minutes,
/// and gives them up after fifteen: not to be sent again, and for the share chain to decide,
/// since the node may have taken them.
#[test]
fn a_restarted_hub_sends_its_unanswered_hub_shares_again() {
    let db = Db::new("restart");
    let clock = clock();
    let (share, block) = {
        let mut e = db.hub(&clock);
        let job = node_work(&mut e, "job-a");
        let share = mine(&mut e, &job, 1, false);
        let block = mine(&mut e, &job, 2, true);
        assert_eq!(e.first_hub_share_height(), None);
        // One was sent and its answer never read; the other never left.
        assert_eq!(send(&mut e, 1)[0].share_hash, block);
        (share, block)
    };
    {
        let mut e = db.hub(&clock);
        assert_eq!(e.first_hub_share_height(), Some(100), "either may be there");
        let again = send(&mut e, NODE_SUBMITS_PER_PASS);
        assert_eq!(again[0].share_hash, block);
        assert_eq!(again[1].share_hash, share);
        assert_eq!(again[0].job_id, "job-a");
        assert_eq!(again[0].extranonce2, [0, 0, 0, 0, 2, 2, 2, 2]);
    }
    clock.advance_ms(11 * MINUTE as i64);
    {
        let mut e = db.hub(&clock);
        assert!(sent(&mut e).is_empty(), "the node may have let its job go");
        assert_eq!(row(&e, &share).accepted, None);
        // Given up while the hub runs, too.
        clock.advance_ms(4 * MINUTE as i64);
        e.node_down("no link");
        for s in [&share, &block] {
            let r = row(&e, s);
            assert_eq!(r.accepted, None);
            assert!(r.reason.unwrap().starts_with("node lost"));
            assert_eq!(state(&e, s).as_deref(), Some("undecided"));
        }
        assert!(e.alerts.iter().any(|a| a.contains("given up")));
    }
    let mut e = db.hub(&clock);
    assert!(sent(&mut e).is_empty());
    assert_eq!(e.first_hub_share_height(), Some(100), "still read from");
}

/// A hub-share given up without ever having been sent is on no share chain, and is given up only
/// after a day without a node. One sent on a link that was lost may be there, and is given up
/// after fifteen minutes.
#[test]
fn only_a_hub_share_never_sent_is_refused_when_given_up() {
    let db = Db::new("never-sent");
    let clock = clock();
    let mut e = db.hub(&clock);
    let job = node_work(&mut e, "job-a");
    let (first, never) = (mine(&mut e, &job, 1, false), mine(&mut e, &job, 2, false));
    assert_eq!(send(&mut e, 1)[0].share_hash, first);
    e.node_down("connection closed");
    clock.advance_ms(15 * MINUTE as i64);
    e.node_down("no link");
    assert_eq!(row(&e, &first).accepted, None);
    assert_eq!(state(&e, &first).as_deref(), Some("undecided"));
    assert_eq!(row(&e, &never).accepted, None);
    assert_eq!(state(&e, &never).as_deref(), Some("queued"));

    clock.advance_ms(24 * 60 * MINUTE as i64);
    e.node_link_up();
    assert!(sent(&mut e).is_empty());
    let r = row(&e, &never);
    assert_eq!(r.accepted, Some(false));
    assert_eq!(
        r.reason.as_deref(),
        Some("node lost: no answer in 1440 minutes")
    );
    assert_eq!(state(&e, &never), None);
}

/// A block found while no node is linked, whose link is back only once a node may have let its
/// job go: it is sent all the same, once, by the hub that found it and by one started since. Sent,
/// it is as any other: not again past its ten minutes.
#[test]
fn a_block_the_node_never_had_is_sent_however_late_the_link_is_back() {
    for restart in [false, true] {
        let db = Db::new(&format!("late-block-{restart}"));
        let clock = clock();
        let mut e = db.hub(&clock);
        let job = node_work(&mut e, "job-a");
        e.node_down("connection closed");
        let block = mine(&mut e, &job, 1, true);
        let share = mine(&mut e, &job, 2, false);
        clock.advance_ms(11 * MINUTE as i64);
        if restart {
            drop(e);
            e = db.hub(&clock);
        }
        clock.advance_ms(5 * MINUTE as i64);
        e.node_down("still no link");
        assert_eq!(state(&e, &block).as_deref(), Some("queued"), "{restart}");
        e.node_link_up();
        let out = send(&mut e, NODE_SUBMITS_PER_PASS);
        let hashes: Vec<Key32> = out.iter().map(|s| s.share_hash).collect();
        assert_eq!(hashes, [block, share], "{restart}");
        assert!(out[0].is_block);
        assert_eq!(out[0].job_id, "job-a");
        assert_eq!(times_sent(&e, &block), 1);
        e.node_ack(&block, true, None);
        assert_eq!(row(&e, &block).accepted, Some(true));

        // The link is lost before the other's answer.
        e.node_down("connection closed");
        e.node_link_up();
        assert!(sent(&mut e).is_empty(), "{restart}");
        assert_eq!(row(&e, &share).accepted, None);
        assert_eq!(state(&e, &share).as_deref(), Some("undecided"));
    }
}

/// A link takes a batch and is lost before it has written it all: what it did not write goes with
/// the next one, however late, by the same hub and by one started since. What it did write is as
/// any other sent. The node may have it all the same, so its answer to one it had is no refusal,
/// and one given up after a day is left to the share chain.
#[test]
fn a_hub_share_a_lost_link_never_wrote_is_sent_however_late() {
    for restart in [false, true] {
        let db = Db::new(&format!("never-written-{restart}"));
        let clock = clock();
        let mut e = db.hub(&clock);
        let job = node_work(&mut e, "job-a");
        let block = mine(&mut e, &job, 1, true);
        let [first, second, third] = [2, 3, 4].map(|n| mine(&mut e, &job, n, false));
        assert_eq!(e.take_node_submits(NODE_SUBMITS_PER_PASS).len(), 4);
        e.node_submits_written(vec![first]);
        let times = [block, first, second, third].map(|s| times_sent(&e, &s));
        assert_eq!(times, [0, 1, 0, 0]);
        if restart {
            drop(e);
            e = db.hub(&clock);
        } else {
            e.node_down("connection closed");
        }
        clock.advance_ms(11 * MINUTE as i64);
        e.node_link_up();
        // Taken again, and that link is lost before it writes any.
        let hashes =
            |out: Vec<NodeSubmit>| -> Vec<Key32> { out.iter().map(|s| s.share_hash).collect() };
        let out = hashes(e.take_node_submits(NODE_SUBMITS_PER_PASS));
        assert_eq!(out, [block, second, third], "{restart}");
        e.node_down("connection closed");
        clock.advance_ms(5 * MINUTE as i64);
        e.node_link_up();
        assert_eq!(state(&e, &first).as_deref(), Some("queued"));
        assert_eq!(hashes(send(&mut e, 2)), [block, second], "{restart}");
        assert_eq!(state(&e, &first).as_deref(), Some("undecided"));
        e.node_ack(&block, true, None);
        e.node_ack(&second, false, Some(node_ipc::DUPLICATE_SHARE.into()));
        assert_eq!(row(&e, &block).accepted, Some(true));
        assert_eq!(row(&e, &second).accepted, None, "a link may have sent it");
        assert_eq!(e.metrics.hub_shares_rejected, 0);

        e.node_down("connection closed");
        clock.advance_ms(24 * 60 * MINUTE as i64);
        e.node_link_up();
        assert!(sent(&mut e).is_empty(), "{restart}");
        assert_eq!(row(&e, &third).accepted, None);
        assert_eq!(state(&e, &third).as_deref(), Some("undecided"));
    }
}

/// The next message the hub sent on `sock`.
async fn read_msg(sock: &mut tokio::net::TcpStream) -> node_ipc::Msg {
    use tokio::io::AsyncReadExt;
    let mut len = [0u8; 4];
    sock.read_exact(&mut len).await.unwrap();
    let mut body = vec![0u8; node_ipc::frame_len(len).unwrap()];
    sock.read_exact(&mut body).await.unwrap();
    node_ipc::decode_body(&body).unwrap().msg
}

/// The link counts what it wrote: a hub-share that waited for a node is sent once over a real
/// connection, and is counted though the node goes without a word.
#[tokio::test]
async fn a_link_counts_the_hub_shares_it_wrote() {
    use tokio::io::AsyncWriteExt;
    let db = Db::new("counted");
    let mut e = db.hub(&clock());
    let job = node_work(&mut e, "job-a");
    e.node_down("connection closed");
    let block = mine(&mut e, &job, 1, true);
    let network = e.cfg.network.chain.clone();
    let engine = Arc::new(std::sync::Mutex::new(e));

    let node = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let link = crate::node_link::NodeLinkCfg {
        url: node.local_addr().unwrap().to_string(),
        token: "t".into(),
        payout_address: "bc1".into(),
    };
    let (jobs, _keep) = tokio::sync::watch::channel(None);
    let hub = tokio::spawn(crate::node_link::run(engine.clone(), jobs, link));
    let (mut sock, _) = node.accept().await.unwrap();
    read_msg(&mut sock).await;
    let welcome = node_ipc::Msg::Welcome {
        extranonce1: "0a0b0c0d".into(),
        extranonce2_size: 8,
        version_mask: 0x1fff_e000,
        network,
        genesis: "00".repeat(32),
        ruleset_version: None,
        max_payees: None,
    };
    sock.write_all(&node_ipc::encode(1, welcome)).await.unwrap();
    let limit = std::time::Duration::from_secs(20);
    let submit =
        async { while !matches!(read_msg(&mut sock).await, node_ipc::Msg::Submit { .. }) {} };
    let submitted = tokio::time::timeout(limit, submit).await;
    submitted.expect("no hub-share");
    drop(sock);
    let counted = async {
        while times_sent(&engine.lock().unwrap(), &block) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    let counted = tokio::time::timeout(limit, counted).await;
    counted.expect("not counted");
    hub.abort();
    let e = engine.lock().unwrap();
    assert_eq!(times_sent(&e, &block), 1);
    assert_eq!(row(&e, &block).accepted, None);
}

/// How often a hub-share was sent outlives the hub: what a stopped one never sent goes out, and
/// what it did send, long ago, does not.
#[test]
fn how_often_a_hub_share_was_sent_is_kept_over_a_restart() {
    let db = Db::new("sends");
    let clock = clock();
    let (once, never) = {
        let mut e = db.hub(&clock);
        let job = node_work(&mut e, "job-a");
        let hashes = (mine(&mut e, &job, 1, false), mine(&mut e, &job, 2, false));
        assert_eq!(send(&mut e, 1)[0].share_hash, hashes.0);
        hashes
    };
    let e = db.hub(&clock);
    assert_eq!((times_sent(&e, &once), times_sent(&e, &never)), (1, 0));
    assert_eq!(e.node_pending[&once].sends, 1);
    assert_eq!(e.node_pending[&never].sends, 0);
    drop(e);
    clock.advance_ms(12 * MINUTE as i64);
    let mut e = db.hub(&clock);
    assert_eq!(sent(&mut e), [never]);
    assert_eq!((times_sent(&e, &once), times_sent(&e, &never)), (1, 1));
    // Read back, it may have been sent by a hub that could not count: no verdict.
    e.node_ack(&never, false, Some(node_ipc::DUPLICATE_SHARE.into()));
    assert_eq!(row(&e, &never).accepted, None);
}

/// A node that took a hub-share, lost the link before its answer and restarted knows neither the
/// job nor that it had the share: that it does not know the job is no verdict.
#[test]
fn a_node_that_forgot_the_job_leaves_its_hub_share_to_the_share_chain() {
    let db = Db::new("job-gone");
    let clock = clock();
    let share = {
        let mut e = db.hub(&clock);
        let job = node_work(&mut e, "job-a");
        let share = mine(&mut e, &job, 1, false);
        assert_eq!(sent(&mut e), [share]);
        e.node_down("connection closed");
        e.node_link_up();
        assert_eq!(sent(&mut e), [share]);
        e.node_ack(&share, false, Some(node_ipc::JOB_NOT_FOUND.into()));
        assert_eq!(e.metrics.hub_shares_rejected, 0);
        share
    };
    let mut e = db.hub(&clock);
    assert!(sent(&mut e).is_empty(), "not again: the job is gone");
    let r = row(&e, &share);
    assert_eq!(r.accepted, None);
    assert_eq!(r.reason.as_deref(), Some(node_ipc::JOB_NOT_FOUND));
    assert_eq!(state(&e, &share).as_deref(), Some("undecided"));
    assert_eq!(e.first_hub_share_height(), Some(100));
}

/// What a long outage left is given up at the start, before anything is sent.
#[test]
fn hub_shares_too_old_at_the_start_are_given_up() {
    let db = Db::new("stale");
    let clock = clock();
    let share = {
        let mut e = db.hub(&clock);
        let job = node_work(&mut e, "job-a");
        let share = mine(&mut e, &job, 1, false);
        assert_eq!(sent(&mut e), [share]);
        share
    };
    clock.advance_ms(15 * MINUTE as i64);
    let mut e = db.hub(&clock);
    assert!(row(&e, &share).reason.unwrap().starts_with("node lost"));
    assert_eq!(row(&e, &share).accepted, None, "the node may have it");
    assert!(sent(&mut e).is_empty());
}

/// The node refuses a root three times, and the hub mines standalone for so long that the root's
/// jobs are gone from memory and retention has run. The root it then takes still goes with the
/// list it was frozen with, its snapshot can be shown, and a block of its work pays each miner.
#[test]
fn a_root_refused_for_long_keeps_its_list_and_its_snapshot() {
    const WHY: &str = "not now";
    let db = Db::new("refused-root");
    let clock = clock();
    let mut e = db.hub(&clock);
    let refresh = e.cfg.bitcoind.template_refresh_secs as i64 * 1000;
    // The easiest share that weighs anything, which is a block here.
    let target = hubledger::target::target_from_difficulty(1.0 / 65536.0);
    let job = node_work_at(&mut e, "job-a", target);
    let scripts = [1u8, 2].map(|n| [vec![0, 20], vec![n; 20]].concat());
    let miners = scripts.each_ref().map(|s| address_miner_id(s));
    for (n, script) in scripts.iter().enumerate() {
        let p = grind_share(&job, n as u8, target, true);
        e.submit_by(miners[n], "w", Some(script), &p).unwrap();
    }
    clock.advance_ms(refresh);
    let (refused, root, list) = e.node_root_to_send().unwrap().expect("a root");
    for s in &scripts {
        assert!(list.iter().any(|p| p.script == *s), "{list:?}");
    }
    for n in 1..=3 {
        e.node_root_refused(refused, WHY);
        assert_eq!(e.standalone_fallback, n == 3);
        if n < 3 {
            clock.advance_ms(refresh);
            let again = e.node_root_to_send().unwrap().expect("named again");
            assert_eq!(again, (refused, root, list.clone()));
        }
    }

    let before = e.next_job_id;
    while e.next_job_id < before + 10 {
        clock.advance_ms(1_000);
        e.force_refresh = true;
        e.refresh().unwrap();
    }
    assert!(!e.state.federation.snapshots.contains_key(&refused));
    let oldest = e.jobs.values().map(|j| j.template_id).min().unwrap();
    let unreferenced: bool = e
        .store
        .conn()
        .query_row(
            "SELECT referenced_by IS NULL AND template_id < ?2 FROM snapshots
             WHERE path = 'federation' AND snapshot_seq = ?1",
            rusqlite::params![refused, oldest as i64],
            |r| r.get(0),
        )
        .unwrap();
    assert!(unreferenced, "nothing but the node's roots keeps it");
    e.retention.next_hourly_ms = 0;
    e.retention.next_daily_ms = 0;
    e.run_retention_to_end(e.now());
    assert!(e.metrics.snapshots_pruned > 0);

    clock.advance_ms(refresh);
    let again = e.node_root_to_send().unwrap().expect("named again");
    assert_eq!(
        again,
        (refused, root, list),
        "with the list it was frozen with"
    );
    let n = work_on("job-b", refused, &root);
    e.node_job(&n, &[0; 4]).unwrap().expect("a job");
    assert!(!e.standalone_fallback);
    e.ledger_body(Path::Federation, refused).unwrap();
    for m in &miners {
        e.proof_body(Path::Federation, refused, m).unwrap();
    }

    let job = Arc::new(e.current_job().unwrap().clone());
    let p = grind_share(&job, 3, target, true);
    let share = e.submit(miners[0], "w", &p).unwrap().share_hash;
    e.node_ack(&share, true, None);
    let paid = fed_sidecar::p2pool::Attribution {
        hub_sats: 1_000_000,
        parts: vec![(share, 1_000_000)],
        listed_paid: Default::default(),
        fold: Default::default(),
    };
    let view = e.node_view().unwrap();
    let block = Key32([9; 32]);
    let split = e.start_node_payout(view, block, 200, &paid).unwrap();
    let mut split = split.expect("not paid before");
    while e.payout_step(&mut split, 1) {}
    for m in &miners {
        assert_eq!(split.sums[&(*m, 0)], 500_000, "{:?}", split.sums);
    }
    e.finish_payout(split).unwrap();
    assert!(e.window_paid(&block));
}

/// Work that commits a snapshot the database no longer has is not served, and a root refused is
/// not named again without its snapshot: another is frozen.
#[test]
fn no_work_is_served_on_a_snapshot_that_is_gone() {
    let db = Db::new("snapshot-gone");
    let clock = clock();
    let mut e = db.hub(&clock);
    let refresh = e.cfg.bitcoind.template_refresh_secs as i64 * 1000;
    node_work(&mut e, "job-a");
    clock.advance_ms(refresh);
    let (seq, root) = e.node_root_due().unwrap().expect("a root");
    e.node_root_refused(seq, "not now");
    let gone = "PRAGMA foreign_keys = OFF; DELETE FROM snapshots WHERE path = 'federation'";
    e.store.conn().execute_batch(gone).unwrap();

    let jobs = e.next_job_id;
    let err = e.node_job(&work_on("job-b", seq, &root), &[0; 4]);
    assert!(err.unwrap_err().to_string().contains("no longer has"));
    assert_eq!(e.next_job_id, jobs);
    clock.advance_ms(refresh);
    assert_eq!(e.node_root_to_send().unwrap().expect("a root").0, seq + 1);
}

/// A backlog goes a bounded number at a time, so that it fits the link's writer.
#[test]
fn a_backlog_is_sent_in_parts() {
    let db = Db::new("backlog");
    let mut e = db.hub(&clock());
    let job = node_work(&mut e, "job-a");
    for fill in 0..=255u8 {
        mine(&mut e, &job, fill, false);
    }
    assert!(e.take_node_submits(0).is_empty());
    let parts: Vec<usize> = (0..4).map(|_| sent(&mut e).len()).collect();
    assert_eq!(parts, [100, 100, 56, 0]);
}

/// The miner of a block is answered once the block's submit is synced to disk, whatever
/// `[storage] synchronous` says; another share's is not synced. The link is woken for a block.
#[tokio::test]
async fn a_block_for_the_node_is_on_disk_before_the_miner_is_answered() {
    let db = Db::new("durable");
    let mut e = db.hub(&clock());
    let job = node_work(&mut e, "job-a");
    // A hub-share's mark on its snapshot is synced, and a block's is made twice: the third is
    // the block's submit.
    let before = durable_commits();
    mine(&mut e, &job, 1, false);
    assert_eq!(durable_commits() - before, 1);
    assert!(!woken(&e).await);
    let before = durable_commits();
    let block = mine(&mut e, &job, 2, true);
    assert_eq!(durable_commits() - before, 3);
    assert!(woken(&e).await);
    let r = row(&e, &block);
    assert!(r.block && r.accepted.is_none());
    assert_eq!(state(&e, &block).as_deref(), Some("queued"));
    assert_eq!(e.store.synchronous().unwrap(), 1, "normal again");
}

/// Whether the link was woken since this was last asked. Never waits long.
async fn woken(e: &Engine) -> bool {
    let limit = std::time::Duration::from_millis(100);
    tokio::time::timeout(limit, e.node_wake.notified())
        .await
        .is_ok()
}

/// The database cannot take a block's submit: the hub stops, and the node is sent it all the
/// same, as it is a block found after that, once.
#[tokio::test]
async fn a_block_the_database_could_not_take_is_sent_to_the_node() {
    let db = Db::new("failed");
    let mut e = db.hub(&clock());
    let job = node_work(&mut e, "job-a");
    e.store
        .conn()
        .execute_batch("PRAGMA query_only = 1")
        .unwrap();
    let miner = SigningKey::from_seed("node-submits-miner").pubkey();
    let p = params(&job, 1, true);
    assert!(e.submit(miner, "w1", &p).is_err());
    assert!(e.storage_error.is_some());
    assert_eq!(e.metrics.receipts_issued, 0);
    assert!(woken(&e).await);
    let first = e.take_node_submits(NODE_SUBMITS_PER_PASS);
    assert_eq!(first.len(), 1);
    assert!(first[0].is_block);

    // The hub has stopped accounting.
    let next = params(&job, 2, true);
    for _ in 0..2 {
        assert!(e.submit(miner, "w1", &next).is_err());
    }
    assert!(e.submit(miner, "w1", &params(&job, 3, false)).is_err());
    assert!(woken(&e).await);
    let second = e.take_node_submits(NODE_SUBMITS_PER_PASS);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].extranonce2, [0, 0, 0, 0, 2, 2, 2, 2]);
}

/// `pending:`, a job the node keeps no more shares of, and `duplicate share` for one sent before
/// are no verdicts: the hub-share stays undecided, is not sent again, and counts where the block watcher starts to read.
#[test]
fn a_share_the_node_cannot_decide_stays_undecided() {
    let db = Db::new("undecided");
    let clock = clock();
    let (pending, twice) = {
        let mut e = db.hub(&clock);
        let job = node_work(&mut e, "job-a");
        let [pending, twice, dup, full] = [1, 2, 3, 4].map(|n| mine(&mut e, &job, n, false));
        assert_eq!(sent(&mut e).len(), 4);
        // Sent once, a duplicate is another's work or the hub's own mistake.
        e.node_ack(&dup, false, Some(node_ipc::DUPLICATE_SHARE.into()));
        assert_eq!(row(&e, &dup).accepted, Some(false));
        assert_eq!(e.metrics.hub_shares_rejected, 1);
        assert_eq!(e.first_hub_share_height(), None);
        // As a node from before `pending:` says it, of a share it may have taken.
        e.node_ack(&full, false, Some("job share limit reached".into()));
        assert_eq!(row(&e, &full).accepted, None);
        assert_eq!(state(&e, &full).as_deref(), Some("undecided"));
        assert_eq!(e.metrics.hub_shares_rejected, 1);
        e.settle_undecided(&[(full, true)]);
        assert_eq!(row(&e, &full).accepted, Some(true));

        let why = "pending: no answer from the share chain";
        e.node_ack(&pending, false, Some(why.into()));
        assert_eq!(e.first_hub_share_height(), Some(100));
        e.node_down("connection closed");
        e.node_link_up();
        assert_eq!(sent(&mut e), [twice]);
        e.node_ack(&twice, false, Some(node_ipc::DUPLICATE_SHARE.into()));
        for s in [&pending, &twice] {
            assert_eq!(row(&e, s).accepted, None);
            assert_eq!(state(&e, s).as_deref(), Some("undecided"));
        }
        assert_eq!(row(&e, &pending).reason.as_deref(), Some(why));
        assert_eq!(e.metrics.hub_shares_rejected, 1, "neither is a refusal");
        (pending, twice)
    };
    let mut e = db.hub(&clock);
    assert!(sent(&mut e).is_empty());
    assert_eq!(e.first_hub_share_height(), Some(100));
    let (first, next) = e.undecided_hub_shares(None, 1).unwrap();
    let (rest, last) = e.undecided_hub_shares(next, 10).unwrap();
    assert_eq!([first.len(), rest.len()], [1, 1]);
    assert_eq!((first[0].share_hash, last), (pending, None));

    e.settle_undecided(&[(pending, true), (twice, false)]);
    e.settle_undecided(&[(twice, true)]);
    assert_eq!(row(&e, &pending).accepted, Some(true));
    let r = row(&e, &twice);
    assert_eq!(r.accepted, Some(false), "decided once");
    assert_eq!(r.reason.as_deref(), Some("never seen on the share chain"));
    assert!(e.undecided_hub_shares(None, 10).unwrap().0.is_empty());
    assert_eq!(e.metrics.hub_shares_rejected, 1);
}
