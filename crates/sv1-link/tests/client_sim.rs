//! Unit and async integration tests for `sv1-link`.

use std::time::Duration;
use sv1_link::client::{AGENT_USER_AGENT, STANDARD_USER_AGENT};
use sv1_link::coinbase::{
    self, block_header, encode_sv1_en2, meets_target, merkle_root_from_branch, sha256d,
    short_job_id, sv1_parts, target_from_difficulty, Hash32,
};
use sv1_link::exmsg::{
    self, ExFrame, STATUS_ACCEPT, STATUS_ACCEPT_STALE, STATUS_DUPLICATE_SHARE,
    STATUS_ILLEGAL_VERMASK, STATUS_JOB_NOT_FOUND_OR_STALE, STATUS_LOW_DIFFICULTY, STATUS_SOLVED,
    STATUS_SOLVED_STALE,
};
use sv1_link::sim::{MockSv1Pool, SimConfig};
use sv1_link::wire::{self, WireMsg, WireReader, MAX_JSON_LINE};
use sv1_link::{connect, AgentMode, ClientConfig, Error, Event, NegotiatedMode, PoolJob, Sv1Share};
use tokio::sync::mpsc;

// ------------------------------------------------------------------ exact btcpool wire vectors

#[test]
fn btcpool_exmessage_exact_wire_vectors() {
    // 0x01 REGISTER_WORKER: session_id = 0x0102, agent = "hb", worker = "rig1"
    // len = 4 + 2 + 2 + 1 + 4 + 1 = 14 (0x000e)
    let reg = ExFrame::RegisterWorker {
        session_id: 0x0102,
        client_agent: "hb".into(),
        worker_name: "rig1".into(),
    };
    let reg_bytes = reg.encode().unwrap();
    assert_eq!(
        hex::encode(&reg_bytes),
        "7f010e0002016862007269673100",
        "REGISTER_WORKER exact hex"
    );
    assert_eq!(ExFrame::decode(&reg_bytes).unwrap(), reg);

    // REGISTER_WORKER sanitization & length bounds: always 8 <= len <= 100.
    let dirty = ExFrame::RegisterWorker {
        session_id: 0x0042,
        client_agent: format!("a'b\"c\\d\x00\x07{}", "x".repeat(50)),
        worker_name: format!("w'\"\\\n\t{}", "y".repeat(120)),
    };
    let dirty_bytes = dirty.encode().unwrap();
    assert!((8..=100).contains(&dirty_bytes.len()));
    assert_eq!(dirty_bytes.len(), 8 + 24 + 64);
    let ExFrame::RegisterWorker {
        client_agent,
        worker_name,
        ..
    } = ExFrame::decode(&dirty_bytes).unwrap()
    else {
        panic!("expected RegisterWorker");
    };
    assert_eq!(client_agent.len(), 24);
    assert_eq!(worker_name.len(), 64);
    assert!(client_agent.starts_with("abcd"));
    assert!(worker_name.starts_with('w'));

    // Reject REGISTER_WORKER with len > 100 or len < 8 or session_id = 0xFFFF.
    assert!(ExFrame::RegisterWorker {
        session_id: 0xFFFF,
        client_agent: "hb".into(),
        worker_name: "w".into(),
    }
    .encode()
    .is_err());
    let mut too_long = vec![0x7F, 0x01, 101, 0, 1, 0];
    too_long.extend_from_slice(&[b'a'; 93]);
    too_long.push(0);
    too_long.push(0);
    assert_eq!(too_long.len(), 101);
    assert!(ExFrame::decode(&too_long).is_err());
    assert!(ExFrame::decode(&[0x7F, 0x01, 7, 0, 1, 0, 0]).is_err());

    // 0x04 UNREGISTER_WORKER: exact 6 bytes
    let unreg = ExFrame::UnregisterWorker { session_id: 0x1234 };
    let unreg_bytes = unreg.encode().unwrap();
    assert_eq!(hex::encode(&unreg_bytes), "7f0406003412");
    assert_eq!(ExFrame::decode(&unreg_bytes).unwrap(), unreg);

    // 0x02 SUBMIT_SHARE: exact 15 bytes
    let s02 = ExFrame::SubmitShare {
        short_job_id: 0x07,
        session_id: 0x0102,
        ex_nonce2: 0x1122_3344,
        nonce: 0x5566_7788,
        ntime: None,
        version_mask: None,
    };
    let b02 = s02.encode().unwrap();
    assert_eq!(b02.len(), 15);
    assert_eq!(hex::encode(&b02), "7f020f000702014433221188776655");
    assert_eq!(ExFrame::decode(&b02).unwrap(), s02);

    // 0x03 SUBMIT_SHARE_WITH_TIME: exact 19 bytes
    let s03 = ExFrame::SubmitShare {
        short_job_id: 0x07,
        session_id: 0x0102,
        ex_nonce2: 0x1122_3344,
        nonce: 0x5566_7788,
        ntime: Some(0x6550_1122),
        version_mask: None,
    };
    let b03 = s03.encode().unwrap();
    assert_eq!(b03.len(), 19);
    assert_eq!(hex::encode(&b03), "7f031300070201443322118877665522115065");
    assert_eq!(ExFrame::decode(&b03).unwrap(), s03);

    // 0x12 SUBMIT_SHARE_WITH_VER: exact 19 bytes (NOT 15!)
    let s12 = ExFrame::SubmitShare {
        short_job_id: 0x07,
        session_id: 0x0102,
        ex_nonce2: 0x1122_3344,
        nonce: 0x5566_7788,
        ntime: None,
        version_mask: Some(0x0000_6000),
    };
    let b12 = s12.encode().unwrap();
    assert_eq!(b12.len(), 19);
    assert_eq!(hex::encode(&b12), "7f121300070201443322118877665500600000");
    assert_eq!(ExFrame::decode(&b12).unwrap(), s12);
    // Reject doc-typo 15-byte 0x12 frame.
    let mut bad12 = b02.clone();
    bad12[1] = 0x12;
    assert!(ExFrame::decode(&bad12).is_err());

    // 0x13 SUBMIT_SHARE_WITH_TIME_VER: exact 23 bytes
    let s13 = ExFrame::SubmitShare {
        short_job_id: 0x07,
        session_id: 0x0102,
        ex_nonce2: 0x1122_3344,
        nonce: 0x5566_7788,
        ntime: Some(0x6550_1122),
        version_mask: Some(0x0000_6000),
    };
    let b13 = s13.encode().unwrap();
    assert_eq!(b13.len(), 23);
    assert_eq!(
        hex::encode(&b13),
        "7f13170007020144332211887766552211506500600000"
    );
    assert_eq!(ExFrame::decode(&b13).unwrap(), s13);

    // 0x05 MINING_SET_DIFF: diff_exp = 10 (diff = 1024), 2 session ids [0x0001, 0x0002]
    // len = 7 + 2*2 = 11 (0x000b)
    let msd = ExFrame::MiningSetDiff {
        diff_exp: 10,
        session_ids: vec![0x0001, 0x0002],
    };
    let b05 = msd.encode().unwrap();
    assert_eq!(hex::encode(&b05), "7f050b000a020001000200");
    assert_eq!(ExFrame::decode(&b05).unwrap(), msd);
    assert_eq!(exmsg::diff_from_exp(10), Some(1024.0));
    assert_eq!(exmsg::diff_from_exp(64), None);
    // Reject diff_exp > 63 and mismatched count.
    assert!(ExFrame::decode(&[0x7F, 0x05, 7, 0, 64, 0, 0]).is_err());
    assert!(ExFrame::decode(&[0x7F, 0x05, 9, 0, 10, 2, 0, 1, 0]).is_err());

    // 0x10 SUBMIT_RESPONSE: exact 10 bytes
    let resp = ExFrame::SubmitResponse {
        index: 0x002a,
        status: STATUS_ACCEPT,
    };
    let b10 = resp.encode().unwrap();
    assert_eq!(b10.len(), 10);
    // 1_798_084_231 = 0x6b2c_9687 -> LE bytes 87 96 2c 6b
    assert_eq!(hex::encode(&b10), "7f100a002a0087962c6b");
    assert_eq!(ExFrame::decode(&b10).unwrap(), resp);

    for st in [
        STATUS_ACCEPT,
        STATUS_ACCEPT_STALE,
        STATUS_SOLVED,
        STATUS_SOLVED_STALE,
    ] {
        assert!(exmsg::is_accepted_status(st));
    }
    assert!(!exmsg::is_accepted_status(STATUS_LOW_DIFFICULTY));
    assert_eq!(
        exmsg::status_reason(STATUS_JOB_NOT_FOUND_OR_STALE),
        "job-not-found-or-stale"
    );
    assert_eq!(
        exmsg::status_reason(STATUS_DUPLICATE_SHARE),
        "duplicate-share"
    );
    assert_eq!(
        exmsg::status_reason(STATUS_LOW_DIFFICULTY),
        "low-difficulty"
    );
    assert_eq!(
        exmsg::status_reason(STATUS_ILLEGAL_VERMASK),
        "illegal-vermask"
    );
    assert_eq!(exmsg::status_reason(999), "status-999");
}

#[test]
fn coinbase_helpers_and_short_job_id() {
    let (hc1, hc2, pad) = sv1_parts(b"c1", b"en1!", 8, b"c2").unwrap();
    assert_eq!(hc1, b"c1en1!");
    assert_eq!(hc2, b"c2");
    assert_eq!(pad, 0);

    let (hc1, hc2, pad) = sv1_parts(b"c1", b"en1!", 12, b"c2").unwrap();
    assert_eq!(hc1, b"c1en1!");
    assert_eq!(hc2, b"\0\0\0\0c2");
    assert_eq!(pad, 4);

    assert_eq!(
        encode_sv1_en2(&[0, 0, 0x01, 0x02], &[0xde, 0xad, 0xbe, 0xef], 4),
        "00000102deadbeef00000000"
    );

    // Validation bounds
    assert!(sv1_parts(b"c1", b"en1", 7, b"c2").is_err());
    assert!(sv1_parts(b"c1", b"en1", 33, b"c2").is_err());
    assert!(sv1_parts(b"c1", &[0u8; 33], 8, b"c2").is_err());
    assert!(sv1_parts(&vec![0u8; 60_000], b"en1", 8, &vec![0u8; 50_000]).is_err());

    // Decimal parsed before hex!
    assert_eq!(short_job_id("0"), Some(0));
    assert_eq!(short_job_id("10"), Some(10));
    assert_eq!(short_job_id("255"), Some(255));
    assert_eq!(short_job_id("256"), None);
    assert_eq!(short_job_id("ab"), Some(0xab));
    assert_eq!(short_job_id("f"), Some(0x0f));
    assert_eq!(short_job_id(""), None);
    assert_eq!(short_job_id("+1"), None);
    assert_eq!(short_job_id("1234abcd"), None);
}

#[test]
fn wire_interleaved_chunked_and_oversized_rejection() {
    let f1 = serde_json::json!({"id": 1, "result": true, "error": null});
    let f2 = ExFrame::SubmitResponse {
        index: 7,
        status: STATUS_ACCEPT,
    };
    let f3 = serde_json::json!({"id": null, "method": "mining.set_difficulty", "params": [16]});

    let mut stream = Vec::new();
    stream.extend_from_slice(b"   \r\n");
    stream.extend_from_slice(&serde_json::to_vec(&f1).unwrap());
    stream.extend_from_slice(b"\r\n");
    stream.extend_from_slice(&f2.encode().unwrap());
    stream.extend_from_slice(&serde_json::to_vec(&f3).unwrap());
    stream.push(b'\n');

    // Feed 1 byte at a time to test every split boundary.
    let mut buf = Vec::new();
    let mut decoded = Vec::new();
    for b in stream {
        buf.push(b);
        while let Some(m) = wire::try_decode_buf(&mut buf).unwrap() {
            decoded.push(m);
        }
    }
    assert_eq!(
        decoded,
        vec![WireMsg::Json(f1), WireMsg::Ex(f2), WireMsg::Json(f3)]
    );

    // Oversized JSON line without newline rejected immediately.
    let mut huge = vec![b' '; MAX_JSON_LINE];
    assert!(matches!(
        wire::try_decode_buf(&mut huge),
        Err(Error::FrameTooLarge(_))
    ));
}

#[tokio::test]
async fn wire_reader_rejects_oversized_stream() {
    let data = vec![b'a'; MAX_JSON_LINE + 100];
    let mut reader = WireReader::new(std::io::Cursor::new(data));
    assert!(matches!(
        reader.read_msg().await,
        Err(Error::FrameTooLarge(_))
    ));
}

#[test]
fn client_config_debug_redacts_password() {
    let mut cfg = ClientConfig::new("pool.example:3333", "alice.rig1");
    cfg.password = "super-secret-pass-999".into();
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("super-secret-pass-999"), "{dbg}");
    assert!(dbg.contains("<redacted>"), "{dbg}");
}

// ------------------------------------------------------------------ async helpers

async fn recv_event(rx: &mut mpsc::Receiver<Event>) -> Event {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for event")
        .expect("event channel closed unexpectedly")
}

async fn recv_job(rx: &mut mpsc::Receiver<Event>) -> PoolJob {
    loop {
        match recv_event(rx).await {
            Event::JobActive(job) => return job,
            Event::DifficultyChanged { .. } | Event::VersionMaskChanged { .. } => continue,
            other => panic!("unexpected event while waiting for JobActive: {other:?}"),
        }
    }
}

/// Grind a share as a downstream Stratum V1 miner hashing
/// `hub_coinb1 || miner_en1 || miner_en2 || hub_coinb2`, returning the share
/// plus the downstream-computed `(coinbase, header, header_hash)`.
fn grind_downstream_share(
    job: &PoolJob,
    miner_en1: [u8; 4],
    miner_en2: [u8; 4],
    ntime: u32,
    version: u32,
    diff: f64,
) -> (Sv1Share, Vec<u8>, [u8; 80], Hash32) {
    let mut coinbase = Vec::with_capacity(job.hub_coinb1.len() + 8 + job.hub_coinb2.len());
    coinbase.extend_from_slice(&job.hub_coinb1);
    coinbase.extend_from_slice(&miner_en1);
    coinbase.extend_from_slice(&miner_en2);
    coinbase.extend_from_slice(&job.hub_coinb2);

    let cb_txid = sha256d(&coinbase);
    let merkle_root = merkle_root_from_branch(&cb_txid, &job.merkle_branch);
    let target = target_from_difficulty(diff).unwrap();

    for nonce in 0u32..10_000_000 {
        let header = block_header(
            version,
            &job.prev_hash,
            &merkle_root,
            ntime,
            job.nbits,
            nonce,
        );
        let hash = sha256d(&header);
        if meets_target(&hash, target) {
            let share = Sv1Share {
                pool_job_id: job.pool_job_id.clone(),
                short_job_id: job.short_job_id,
                job_ntime: job.ntime,
                job_version: job.version,
                miner_en1,
                miner_en2,
                en2_pad_len: job.en2_pad_len,
                ntime,
                nonce,
                version,
                job_version_mask: job.version_mask,
            };
            return (share, coinbase, header, hash);
        }
    }
    panic!("failed to grind share at diff {diff}");
}

// ------------------------------------------------------------------ integration tests

#[tokio::test]
async fn btcagent_coinbase_and_header_equality_all_submit_variants_and_lazy_reg() {
    let mut sim_cfg = SimConfig::btc_agent();
    // Non-zero BIP9 bit both outside version_mask (bit 2) and inside version_mask (bit 13 = 0x2000)!
    sim_cfg.initial_version = 0x2000_2004;
    sim_cfg.merkle_branch = vec![[0x33; 32], [0x44; 32]];
    let pool = MockSv1Pool::start(sim_cfg).await.unwrap();

    let cfg = ClientConfig::new(pool.endpoint(), "hub1");
    let (handle, mut rx, info) = connect(cfg).await.unwrap();
    assert_eq!(
        info.mode,
        NegotiatedMode::BtcAgent {
            verrol: true,
            subres: true
        }
    );
    assert_eq!(info.extranonce2_size, 8);
    assert_eq!(info.version_mask, 0x1fff_e000);
    assert_eq!(pool.stats().connections, 1);
    // Strict btcpool NullDispatcher check: agent.get_capabilities MUST have
    // executed AFTER mining.authorize so subres_enabled became true.
    assert_eq!(pool.stats().subres_enabled_count, 1);

    let job = recv_job(&mut rx).await;
    assert_eq!(job.short_job_id, Some(1));
    assert_eq!(job.en2_pad_len, 0);

    // Test all 4 ExMessage submit opcodes:
    //  1) 0x02: unchanged ntime & version (also exercises lazy worker registration for sid 0x0042!)
    //  2) 0x03: rolled ntime, unchanged version
    //  3) 0x12: unchanged ntime, rolled version (clearing bit 13 and setting bit 14 -> XOR = 0x6000)
    //  4) 0x13: rolled ntime AND rolled version
    let cases = [
        (
            10u64,
            [0u8, 0, 0x00, 0x42],
            [0x01u8, 0x02, 0x03, 0x04],
            job.ntime,
            job.version,
        ),
        (
            11u64,
            [0u8, 0, 0x00, 0x42],
            [0x01u8, 0x02, 0x03, 0x05],
            job.ntime + 5,
            job.version,
        ),
        (
            12u64,
            [0u8, 0, 0x00, 0x42],
            [0x01u8, 0x02, 0x03, 0x06],
            job.ntime,
            0x2000_4004u32,
        ),
        (
            13u64,
            [0u8, 0, 0x00, 0x42],
            [0x01u8, 0x02, 0x03, 0x07],
            job.ntime + 9,
            0x2000_c004u32,
        ),
    ];

    let mut expected = Vec::new();
    for (tag, en1, en2, ntime, ver) in cases {
        let (share, cb, hdr, hash) =
            grind_downstream_share(&job, en1, en2, ntime, ver, job.difficulty);
        expected.push((cb, hdr, hash, ver, ntime));
        handle.submit_share(tag, share).unwrap();

        match recv_event(&mut rx).await {
            Event::ShareSubmitted { tag: t, .. } => assert_eq!(t, tag),
            other => panic!("expected ShareSubmitted, got {other:?}"),
        }
        match recv_event(&mut rx).await {
            Event::ShareAccepted { tag: t, .. } => assert_eq!(t, tag),
            other => panic!("expected ShareAccepted, got {other:?}"),
        }
    }

    let stats = pool.stats();
    assert_eq!(stats.accepted_shares.len(), 4);
    // Lazy registration occurred for session 0x0042.
    assert_eq!(
        stats.registered_workers.get(&0x0042),
        Some(&("hb".to_string(), "w-0042".to_string()))
    );
    for (i, (cb, hdr, hash, ver, ntime)) in expected.into_iter().enumerate() {
        let got = &stats.accepted_shares[i];
        assert_eq!(got.session_id, Some(0x0042));
        assert_eq!(got.coinbase, cb, "case {i} coinbase mismatch");
        assert_eq!(got.header, hdr, "case {i} header mismatch");
        assert_eq!(got.header_hash, hash, "case {i} hash mismatch");
        assert_eq!(got.version, ver, "case {i} version mismatch");
        assert_eq!(got.ntime, ntime, "case {i} ntime mismatch");
    }

    // Explicit register + unregister.
    handle.register_worker(0x0077, "miner-77".into()).unwrap();
    handle.unregister_worker(0x0042).unwrap();
    // Send a 0x05 MINING_SET_DIFF for session 0x0077 (diff_exp = 0 -> diff = 1.0).
    pool.send_mining_set_diff(0, vec![0x0077]);
    match recv_event(&mut rx).await {
        Event::SessionDifficultyChanged {
            session_ids,
            difficulty,
        } => {
            assert_eq!(session_ids, vec![0x0077]);
            assert_eq!(difficulty, 1.0);
        }
        other => panic!("expected SessionDifficultyChanged, got {other:?}"),
    }

    // Verify pool recorded explicit register + unregister.
    let stats = pool.stats();
    assert_eq!(
        stats.registered_workers.get(&0x0077),
        Some(&("hb".to_string(), "miner-77".to_string()))
    );
    assert!(stats.unregistered_workers.contains(&0x0042));

    handle.close();
}

#[tokio::test]
async fn standard_sv1_coinbase_and_header_equality_en2_8_and_12() {
    for en2_size in [8usize, 12usize] {
        let mut sim_cfg = SimConfig::standard_sv1(en2_size, false);
        sim_cfg.initial_version = 0x2000_2004;
        sim_cfg.merkle_branch = vec![[0x55; 32]];
        let pool = MockSv1Pool::start(sim_cfg).await.unwrap();

        let cfg = ClientConfig::new(pool.endpoint(), "hub1.worker");
        let (handle, mut rx, info) = connect(cfg).await.unwrap();
        assert_eq!(info.mode, NegotiatedMode::StandardSv1);
        assert_eq!(info.extranonce2_size, en2_size);
        // Auto drops the `"btccom-agent/"` probe connection and reconnects once
        // with `STANDARD_USER_AGENT` so btcpool-derived servers never trap the
        // session in `StratumMessageAgentDispatcher`.
        let st = pool.stats();
        assert_eq!(st.connections, 2);
        assert_eq!(
            st.subscribed_user_agents,
            vec![
                AGENT_USER_AGENT.to_string(),
                STANDARD_USER_AGENT.to_string()
            ]
        );

        let job = recv_job(&mut rx).await;
        assert_eq!(job.en2_pad_len, en2_size - 8);

        let (share, cb, hdr, hash) = grind_downstream_share(
            &job,
            [0x12, 0x34, 0x56, 0x78],
            [0x9a, 0xbc, 0xde, 0xf0],
            job.ntime + 3,
            0x2000_8004,
            job.difficulty,
        );
        handle.submit_share(99, share).unwrap();

        assert!(matches!(
            recv_event(&mut rx).await,
            Event::ShareSubmitted { tag: 99, .. }
        ));
        assert!(matches!(
            recv_event(&mut rx).await,
            Event::ShareAccepted { tag: 99, .. }
        ));

        let stats = pool.stats();
        assert_eq!(stats.accepted_shares.len(), 1);
        assert_eq!(stats.accepted_shares[0].coinbase, cb);
        assert_eq!(stats.accepted_shares[0].header, hdr);
        assert_eq!(stats.accepted_shares[0].header_hash, hash);
        assert_eq!(stats.accepted_shares[0].version, 0x2000_8004);
        handle.close();
    }
}

#[tokio::test]
async fn auto_mode_reconnects_plain_sv1_when_pool_drops_on_capabilities() {
    let sim_cfg = SimConfig::standard_sv1(8, true);
    let pool = MockSv1Pool::start(sim_cfg).await.unwrap();

    let cfg = ClientConfig::new(pool.endpoint(), "hub1");
    let (handle, mut rx, info) = connect(cfg).await.unwrap();
    assert_eq!(info.mode, NegotiatedMode::StandardSv1);
    assert_eq!(pool.stats().connections, 2);

    let job = recv_job(&mut rx).await;
    let (share, cb, hdr, hash) = grind_downstream_share(
        &job,
        [0, 0, 0, 1],
        [0, 0, 0, 2],
        job.ntime,
        job.version,
        job.difficulty,
    );
    handle.submit_share(1, share).unwrap();
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareSubmitted { tag: 1, .. }
    ));
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareAccepted { tag: 1, .. }
    ));
    let stats = pool.stats();
    assert_eq!(stats.accepted_shares[0].coinbase, cb);
    assert_eq!(stats.accepted_shares[0].header, hdr);
    assert_eq!(stats.accepted_shares[0].header_hash, hash);
    handle.close();
}

#[tokio::test]
async fn agent_mode_required_fails_on_standard_sv1_and_off_skips_agent() {
    let std_pool = MockSv1Pool::start(SimConfig::standard_sv1(8, false))
        .await
        .unwrap();
    let mut cfg = ClientConfig::new(std_pool.endpoint(), "hub1");
    cfg.agent_mode = AgentMode::BtcAgent;
    assert!(matches!(
        connect(cfg).await,
        Err(Error::AgentUnsupported(_))
    ));

    // AgentMode::Off connects to a btcpool server in StandardSv1 mode.
    let agent_pool = MockSv1Pool::start(SimConfig::btc_agent()).await.unwrap();
    let mut cfg = ClientConfig::new(agent_pool.endpoint(), "hub1");
    cfg.agent_mode = AgentMode::Off;
    cfg.suggest_difficulty = Some(32.0);
    let (handle, mut rx, info) = connect(cfg).await.unwrap();
    assert_eq!(info.mode, NegotiatedMode::StandardSv1);
    let job = recv_job(&mut rx).await;
    let (share, ..) = grind_downstream_share(
        &job,
        [0, 0, 0, 1],
        [0, 0, 0, 1],
        job.ntime,
        job.version,
        job.difficulty,
    );
    handle.submit_share(7, share).unwrap();
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareSubmitted { tag: 7, .. }
    ));
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareAccepted { tag: 7, .. }
    ));
    assert_eq!(agent_pool.stats().suggested_difficulties, vec![32.0]);
    handle.close();
}

#[tokio::test]
async fn notify_before_difficulty_held_until_difficulty_arrives() {
    let mut sim_cfg = SimConfig::btc_agent();
    sim_cfg.notify_before_diff = true;
    let pool = MockSv1Pool::start(sim_cfg).await.unwrap();

    let cfg = ClientConfig::new(pool.endpoint(), "hub1");
    let (handle, mut rx, _info) = connect(cfg).await.unwrap();
    // First event must be DifficultyChanged, followed immediately by the buffered JobActive.
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::DifficultyChanged { .. }
    ));
    assert!(matches!(recv_event(&mut rx).await, Event::JobActive(_)));
    handle.close();
}

#[tokio::test]
async fn rejections_local_drops_and_unconfirmed_timeout() {
    let pool = MockSv1Pool::start(SimConfig::btc_agent()).await.unwrap();
    let mut cfg = ClientConfig::new(pool.endpoint(), "hub1");
    cfg.share_ack_timeout = Duration::from_millis(120);
    let (handle, mut rx, _info) = connect(cfg).await.unwrap();
    let job = recv_job(&mut rx).await;

    // 1. Local drops: invalid en1 prefix, session id 0xFFFF, missing short_job_id, illegal version bits.
    let base_share = Sv1Share {
        pool_job_id: job.pool_job_id.clone(),
        short_job_id: job.short_job_id,
        job_ntime: job.ntime,
        job_version: job.version,
        miner_en1: [0, 0, 0, 1],
        miner_en2: [0, 0, 0, 1],
        en2_pad_len: 0,
        ntime: job.ntime,
        nonce: 0,
        version: job.version,
        job_version_mask: job.version_mask,
    };

    let mut bad_en1 = base_share.clone();
    bad_en1.miner_en1 = [1, 0, 0, 1];
    handle.submit_share(100, bad_en1).unwrap();
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareDropped { tag: 100, .. }
    ));

    let mut bad_sid = base_share.clone();
    bad_sid.miner_en1 = [0, 0, 0xFF, 0xFF];
    handle.submit_share(101, bad_sid).unwrap();
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareDropped { tag: 101, .. }
    ));

    let mut bad_ver = base_share.clone();
    bad_ver.version = job.version ^ 0x0000_0001; // bit 0 is outside 0x1fffe000
    handle.submit_share(102, bad_ver).unwrap();
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareDropped { tag: 102, .. }
    ));

    // 2. Pool-side rejection mapping (duplicate share).
    let (valid_share, ..) = grind_downstream_share(
        &job,
        [0, 0, 0, 2],
        [0, 0, 0, 3],
        job.ntime,
        job.version,
        job.difficulty,
    );
    handle.submit_share(200, valid_share.clone()).unwrap();
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareSubmitted { tag: 200, .. }
    ));
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareAccepted { tag: 200, .. }
    ));
    // Re-submit exact same share -> duplicate-share rejection.
    handle.submit_share(201, valid_share).unwrap();
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareSubmitted { tag: 201, .. }
    ));
    match recv_event(&mut rx).await {
        Event::ShareRejected { tag: 201, code, .. } => assert_eq!(code, "duplicate-share"),
        other => panic!("expected ShareRejected(duplicate-share), got {other:?}"),
    }

    // 3. Stalled submits -> SharesUnconfirmed after share_ack_timeout.
    pool.set_stall_submits(true);
    let (stalled, ..) = grind_downstream_share(
        &job,
        [0, 0, 0, 2],
        [0, 0, 0, 9],
        job.ntime,
        job.version,
        job.difficulty,
    );
    handle.submit_share(300, stalled).unwrap();
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareSubmitted { tag: 300, .. }
    ));
    match recv_event(&mut rx).await {
        Event::SharesUnconfirmed { tags } => assert_eq!(tags, vec![300]),
        other => panic!("expected SharesUnconfirmed([300]), got {other:?}"),
    }

    handle.close();
}

#[tokio::test]
async fn oversized_json_line_and_idle_timeout_disconnect() {
    // 1. Oversized JSON line causes immediate read-error disconnect.
    let pool = MockSv1Pool::start(SimConfig::standard_sv1(8, false))
        .await
        .unwrap();
    let cfg = ClientConfig::new(pool.endpoint(), "hub1");
    let (_handle, mut rx, _info) = connect(cfg).await.unwrap();
    let _job = recv_job(&mut rx).await;

    pool.send_raw_bytes(vec![b'x'; MAX_JSON_LINE + 64]);
    match recv_event(&mut rx).await {
        Event::Disconnected { reason } => {
            assert!(
                reason.contains("frame too large"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected Disconnected, got {other:?}"),
    }

    // 2. Idle timeout causes Disconnected { reason: "idle-timeout" }.
    let mut idle_sim = SimConfig::standard_sv1(8, false);
    idle_sim.send_initial_job = false;
    let pool2 = MockSv1Pool::start(idle_sim).await.unwrap();
    let mut cfg2 = ClientConfig::new(pool2.endpoint(), "hub1");
    cfg2.read_idle_timeout = Duration::from_millis(120);
    let (_handle2, mut rx2, _info2) = connect(cfg2).await.unwrap();

    match recv_event(&mut rx2).await {
        Event::Disconnected { reason } => assert_eq!(reason, "idle-timeout"),
        other => panic!("expected idle-timeout Disconnected, got {other:?}"),
    }
}

#[test]
fn prevhash_stratum_roundtrip() {
    let mut prev = [0u8; 32];
    for (i, b) in prev.iter_mut().enumerate() {
        *b = i as u8;
    }
    let s = coinbase::stratum_prevhash(&prev);
    assert_eq!(coinbase::prevhash_from_stratum(&s).unwrap(), prev);
}

#[tokio::test]
async fn auto_mode_reconnects_plain_sv1_on_silent_ignore_capabilities() {
    let sim_cfg = SimConfig::silent_ignore_capabilities(8);
    let pool = MockSv1Pool::start(sim_cfg).await.unwrap();

    let mut cfg = ClientConfig::new(pool.endpoint(), "hub1");
    cfg.reply_timeout = Duration::from_millis(200);
    cfg.suggest_difficulty = Some(64.0);
    let (handle, mut rx, info) = connect(cfg).await.unwrap();
    assert_eq!(info.mode, NegotiatedMode::StandardSv1);
    // Must drop the `"btccom-agent/"` probe connection and reconnect once with
    // `STANDARD_USER_AGENT`.
    let st = pool.stats();
    assert_eq!(st.connections, 2);
    assert_eq!(
        st.subscribed_user_agents,
        vec![
            AGENT_USER_AGENT.to_string(),
            STANDARD_USER_AGENT.to_string()
        ]
    );

    let job = recv_job(&mut rx).await;
    let (share, cb, hdr, hash) = grind_downstream_share(
        &job,
        [0, 0, 0, 1],
        [0, 0, 0, 2],
        job.ntime,
        job.version,
        job.difficulty,
    );
    handle.submit_share(42, share).unwrap();
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareSubmitted { tag: 42, .. }
    ));
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareAccepted { tag: 42, .. }
    ));
    let stats = pool.stats();
    assert_eq!(stats.suggested_difficulties, vec![64.0]);
    assert_eq!(stats.accepted_shares.len(), 1);
    assert_eq!(stats.accepted_shares[0].coinbase, cb);
    assert_eq!(stats.accepted_shares[0].header, hdr);
    assert_eq!(stats.accepted_shares[0].header_hash, hash);
    handle.close();
}

#[tokio::test]
async fn configure_drop_and_silent_timeout_preserve_btcagent_negotiation() {
    // 1. Pool drops TCP on mining.configure: retry skips mining.configure
    //    WITHOUT clearing try_agent, so BtcAgent + 0x10 SUBMIT_RESPONSE still succeed.
    let mut drop_cfg = SimConfig::btc_agent();
    drop_cfg.drop_on_configure = true;
    drop_cfg.version_mask = 0;
    let pool = MockSv1Pool::start(drop_cfg).await.unwrap();

    let cfg = ClientConfig::new(pool.endpoint(), "hub1");
    let (handle, mut rx, info) = connect(cfg).await.unwrap();
    assert_eq!(
        info.mode,
        NegotiatedMode::BtcAgent {
            verrol: false,
            subres: true,
        }
    );
    assert_eq!(info.version_mask, 0);
    assert_eq!(pool.stats().connections, 2);
    assert_eq!(pool.stats().subres_enabled_count, 1);

    let job = recv_job(&mut rx).await;
    let (share, ..) = grind_downstream_share(
        &job,
        [0, 0, 0, 3],
        [0, 0, 0, 4],
        job.ntime,
        job.version,
        job.difficulty,
    );
    handle.submit_share(51, share).unwrap();
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareSubmitted { tag: 51, .. }
    ));
    assert!(matches!(
        recv_event(&mut rx).await,
        Event::ShareAccepted { tag: 51, .. }
    ));
    handle.close();

    // 2. Pool silently ignores mining.configure: continues on same socket with
    //    version_mask = 0 and still negotiates BtcAgent.
    let mut ignore_cfg = SimConfig::btc_agent();
    ignore_cfg.silent_ignore_configure = true;
    ignore_cfg.version_mask = 0;
    let pool2 = MockSv1Pool::start(ignore_cfg).await.unwrap();

    let mut cfg2 = ClientConfig::new(pool2.endpoint(), "hub1");
    cfg2.reply_timeout = Duration::from_millis(200);
    let (handle2, mut rx2, info2) = connect(cfg2).await.unwrap();
    assert_eq!(
        info2.mode,
        NegotiatedMode::BtcAgent {
            verrol: false,
            subres: true,
        }
    );
    assert_eq!(info2.version_mask, 0);
    assert_eq!(pool2.stats().connections, 1);
    assert_eq!(pool2.stats().subres_enabled_count, 1);

    let job2 = recv_job(&mut rx2).await;
    let (share2, ..) = grind_downstream_share(
        &job2,
        [0, 0, 0, 5],
        [0, 0, 0, 6],
        job2.ntime,
        job2.version,
        job2.difficulty,
    );
    handle2.submit_share(52, share2).unwrap();
    assert!(matches!(
        recv_event(&mut rx2).await,
        Event::ShareSubmitted { tag: 52, .. }
    ));
    assert!(matches!(
        recv_event(&mut rx2).await,
        Event::ShareAccepted { tag: 52, .. }
    ));
    handle2.close();
}

#[tokio::test]
async fn handshake_rejects_excessive_buffered_notifications() {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // Flood > MAX_HANDSHAKE_BUFFERED notifications without answering RPCs.
        let note = b"{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[1]}\n";
        for _ in 0..80 {
            if stream.write_all(note).await.is_err() {
                break;
            }
        }
        let _ = stream.flush().await;
        // Keep socket open while the client reads past MAX_HANDSHAKE_BUFFERED.
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let mut cfg = ClientConfig::new(addr.to_string(), "hub1");
    cfg.version_rolling_mask = None;
    let err = connect(cfg).await.err().expect("expected Protocol error");
    assert!(
        matches!(err, Error::Protocol(ref msg) if msg.contains("too many notifications")),
        "unexpected error: {err:?}"
    );
    server.abort();
}

#[tokio::test]
async fn auto_mode_reconnects_standard_ua_against_btcpool_with_disabled_or_slow_capabilities() {
    // Both disabled (`capabilities: []`) and silently ignored `agent.get_capabilities`
    // on a btcpool-like server (which silently drops JSON `mining.submit` on any
    // `"btccom-agent/"` session!) must cause Auto mode to drop the probe socket,
    // reconnect with `STANDARD_USER_AGENT`, and have JSON `mining.submit` shares accepted.
    for (disable_caps, silent_caps) in [(true, false), (false, true)] {
        let mut sim_cfg = SimConfig::btc_agent();
        sim_cfg.disable_capabilities = disable_caps;
        sim_cfg.silent_ignore_capabilities = silent_caps;
        let pool = MockSv1Pool::start(sim_cfg).await.unwrap();

        let mut cfg = ClientConfig::new(pool.endpoint(), "hub1");
        cfg.reply_timeout = Duration::from_millis(200);
        let (handle, mut rx, info) = connect(cfg).await.unwrap();
        assert_eq!(info.mode, NegotiatedMode::StandardSv1);
        let st = pool.stats();
        assert_eq!(st.connections, 2);
        assert_eq!(
            st.subscribed_user_agents,
            vec![
                AGENT_USER_AGENT.to_string(),
                STANDARD_USER_AGENT.to_string()
            ]
        );

        let job = recv_job(&mut rx).await;
        let (share, cb, hdr, hash) = grind_downstream_share(
            &job,
            [0, 0, 0, 7],
            [0, 0, 0, 8],
            job.ntime,
            job.version,
            job.difficulty,
        );
        handle.submit_share(77, share).unwrap();
        assert!(matches!(
            recv_event(&mut rx).await,
            Event::ShareSubmitted { tag: 77, .. }
        ));
        assert!(matches!(
            recv_event(&mut rx).await,
            Event::ShareAccepted { tag: 77, .. }
        ));
        let st = pool.stats();
        assert_eq!(st.accepted_shares.len(), 1);
        assert_eq!(st.accepted_shares[0].coinbase, cb);
        assert_eq!(st.accepted_shares[0].header, hdr);
        assert_eq!(st.accepted_shares[0].header_hash, hash);
        handle.close();
    }
}

/// A pool's `mining.set_version_mask` binds later jobs (BIP 310): a share on
/// a job sent before it, rolling bits that job allowed, goes to the pool (whose
/// verdict it is), and only a share outside its own job's mask is dropped.
#[tokio::test]
async fn a_narrower_version_mask_binds_later_jobs_not_shares_on_earlier_ones() {
    let pool = MockSv1Pool::start(SimConfig::standard_sv1(8, false))
        .await
        .unwrap();
    let (handle, mut rx, _) = connect(ClientConfig::new(pool.endpoint(), "hub1"))
        .await
        .unwrap();
    let job = recv_job(&mut rx).await;
    assert_eq!(job.version_mask, 0x1fff_e000);
    pool.set_version_mask(0x0000_2000);
    loop {
        if let Event::VersionMaskChanged { mask } = recv_event(&mut rx).await {
            assert_eq!(mask, 0x0000_2000);
            break;
        }
    }
    let (share, ..) = grind_downstream_share(
        &job,
        [0, 0, 0, 9],
        [0, 0, 0, 1],
        job.ntime,
        job.version ^ 0x0800_0000,
        1.0 / 65536.0,
    );
    assert_eq!(share.job_version_mask, 0x1fff_e000);
    handle.submit_share(1, share.clone()).unwrap();
    match recv_event(&mut rx).await {
        Event::ShareSubmitted { tag: 1, .. } => {}
        other => panic!("a share on the earlier job was not sent: {other:?}"),
    }
    match recv_event(&mut rx).await {
        Event::ShareRejected { tag: 1, .. } | Event::ShareAccepted { tag: 1, .. } => {}
        other => panic!("no verdict from the pool: {other:?}"),
    }
    let mut narrow = share;
    narrow.job_version_mask = 0x0000_2000;
    narrow.nonce = narrow.nonce.wrapping_add(1);
    handle.submit_share(2, narrow).unwrap();
    match recv_event(&mut rx).await {
        Event::ShareDropped { tag: 2, reason } => assert_eq!(reason, "version-mask-violation"),
        other => panic!("{other:?}"),
    }
    handle.close();
}
