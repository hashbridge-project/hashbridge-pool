//! The client against the mock pool + JDS (`sim`): handshake, the full
//! declaration flow, share verdicts, and each fault.

mod common;

use common::*;
use std::time::Duration;
use sv2_link::client::{Event, JobStage};
use sv2_link::error::{Conn, Error};
use sv2_link::sim::{DisconnectAt, Faults, PrefixChange, Refuse, SimTip};

const T0: u32 = 1_760_000_000;

fn no_reuse(sim: &sv2_link::sim::Sim) {
    assert!(
        sim.log().reused_tokens().is_empty(),
        "a token was presented twice"
    );
}

#[tokio::test]
async fn handshake_setup_channel_and_tokens() {
    let (sim, c) = start(sim_cfg()).await;
    let info = c.info();
    assert_eq!(
        info.extranonce_prefix.len(),
        4,
        "pool_sv2 layout: server id + 3-byte index"
    );
    assert_eq!(info.extranonce_prefix[0], 1, "server_id");
    assert_eq!(info.extranonce_size, X);
    assert_eq!(info.full_extranonce_len(), 20);
    assert_eq!(info.target, EASY);
    assert_eq!(info.pool_outputs.len(), 1);
    assert_eq!(info.pool_outputs[0].value, 0);
    assert_eq!(
        info.pool_flags, 0x2,
        "REQUIRES_EXTENDED_CHANNELS echoed for work selection"
    );
    let log = sim.log();
    assert_eq!(log.setups, vec![(Conn::Pool, 0b110), (Conn::Jds, 0b1)]);
    assert_eq!(log.channels, vec![(1, "hub1".to_string())]);
    assert_eq!(log.tokens_allocated, 2);
}

#[tokio::test]
async fn full_flow_with_missing_transactions_and_batches() {
    let (sim, mut c) = start(sim_cfg()).await;
    let info = c.info();
    let tip = sim.tip();
    let txs = vec![tx(1), tx(2), tx(3)];
    sim.add_to_mempool(&txs[0].data).unwrap(); // the JDS knows one of three
    let req = job(&info, &tip, &txs, T0);
    let id = c.h.declare_job(req.clone()).unwrap();
    let evs = c.until(|e| matches!(e, Event::JobActive { .. })).await;
    assert_eq!(
        evs,
        vec![
            Event::JobDeclared {
                job: id,
                missing_tx_rounds: 1
            },
            Event::JobActive {
                job: id,
                pool_job_id: 1,
                target: EASY
            }
        ]
    );

    // 7 shares, batch size 3: two acknowledgements, one share pending.
    let mut nonce = 0;
    for tag in 1..=7u64 {
        let (s, _) = grind(&req, &info.extranonce_prefix, &EASY, &mut nonce, 7, true);
        c.h.submit_share(id, s, tag).unwrap();
    }
    let evs = c
        .until(|e| matches!(e, Event::SharesAccepted { last_seq: 6, .. }))
        .await;
    let accepted: Vec<(u64, u32)> = evs
        .iter()
        .filter_map(|e| match e {
            Event::SharesAccepted { shares, .. } => Some(shares.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(accepted, (1..=6).map(|i| (i as u64, i)).collect::<Vec<_>>());
    let log = sim.log();
    assert_eq!(
        log.acks,
        vec![(3, 3, 0), (6, 3, 0)],
        "new_shares_sum is 0 at sub-1 difficulty"
    );
    assert!(log
        .shares
        .iter()
        .all(|s| s.result == Ok(false) && s.job_id == 1));
    assert_eq!(log.declarations[0].missing_tx_rounds, 1);
    assert_eq!(log.declarations[0].result, Ok(()));
    let since = log.custom_jobs[0].since_declared.unwrap();
    assert!(
        since < Duration::from_millis(500),
        "SetCustomMiningJob {since:?} after activation"
    );
    assert_eq!(sim.share_accounting(info.channel_id).unwrap().0, 7);
    no_reuse(&sim);

    // The seventh share has no verdict when the session ends.
    c.h.close();
    let evs = c.until(|e| matches!(e, Event::Disconnected { .. })).await;
    assert!(evs.contains(&Event::SharesUnconfirmed {
        shares: vec![(7, 7)]
    }));
}

#[tokio::test]
async fn shares_found_before_the_job_is_active_are_cached() {
    let mut cfg = sim_cfg();
    cfg.faults.slow_custom_job = Some(Duration::from_millis(300));
    let (sim, mut c) = start(cfg).await;
    let info = c.info();
    let req = job(&info, &sim.tip(), &[], T0);
    let id = c.h.declare_job(req.clone()).unwrap();
    let mut nonce = 0;
    for tag in [10u64, 11] {
        let (s, _) = grind(&req, &info.extranonce_prefix, &EASY, &mut nonce, 1, true);
        c.h.submit_share(id, s, tag).unwrap();
    }
    let evs = c
        .until(|e| matches!(e, Event::ShareSubmitted { tag: 11, .. }))
        .await;
    let names: Vec<&str> = evs
        .iter()
        .map(|e| match e {
            Event::JobDeclared { .. } => "declared",
            Event::JobActive { .. } => "active",
            Event::ShareSubmitted { .. } => "submitted",
            _ => "other",
        })
        .collect();
    assert_eq!(names, vec!["declared", "active", "submitted", "submitted"]);
    // The sim saw no share before the job existed.
    assert!(sim.log().shares.iter().all(|s| s.result.is_ok()));
}

#[tokio::test]
async fn refused_declaration_fails_the_job_and_drops_its_cached_shares() {
    let mut cfg = sim_cfg();
    cfg.faults.refuse_declare = Some(Refuse::nth(1, "invalid-job"));
    let (sim, mut c) = start(cfg).await;
    let info = c.info();
    let req = job(&info, &sim.tip(), &[], T0);
    let id = c.h.declare_job(req.clone()).unwrap();
    let (s, _) = grind(&req, &info.extranonce_prefix, &EASY, &mut 0, 1, true);
    c.h.submit_share(id, s, 5).unwrap();
    let evs = c.until(|e| matches!(e, Event::ShareDropped { .. })).await;
    assert!(evs.contains(&Event::JobFailed {
        job: id,
        stage: JobStage::Declare,
        code: "invalid-job".into()
    }));
    assert_eq!(
        evs.last().unwrap(),
        &Event::ShareDropped {
            tag: 5,
            job: id,
            reason: "job-failed".into()
        }
    );
    // The next declaration, with a fresh token, goes through.
    c.activate(job(&info, &sim.tip(), &[], T0)).await;
    assert_eq!(sim.log().declarations.len(), 2);
    assert!(sim.log().shares.is_empty());
    no_reuse(&sim);
}

#[tokio::test]
async fn refused_custom_job() {
    let mut cfg = sim_cfg();
    cfg.faults.refuse_custom_job = Some(Refuse::nth(1, "invalid-coinbase-tx-outputs"));
    let (sim, mut c) = start(cfg).await;
    let info = c.info();
    let id = c.h.declare_job(job(&info, &sim.tip(), &[], T0)).unwrap();
    let evs = c.until(|e| matches!(e, Event::JobFailed { .. })).await;
    assert_eq!(
        evs.last().unwrap(),
        &Event::JobFailed {
            job: id,
            stage: JobStage::CustomJob,
            code: "invalid-coinbase-tx-outputs".into()
        }
    );
    c.activate(job(&info, &sim.tip(), &[], T0)).await;
    no_reuse(&sim);
}

#[tokio::test]
async fn share_verdicts_rejections_and_local_drops() {
    let mut cfg = sim_cfg();
    cfg.faults.reject_shares = Some((2, "stale-share".into()));
    let sim = sv2_link::sim::Sim::start(cfg).await.unwrap();
    let mut ccfg = client_cfg(&sim);
    ccfg.check_share_target = false; // let a low share reach the pool
    let mut c = client_with(&sim, ccfg).await;
    let info = c.info();
    let req = job(&info, &sim.tip(), &[], T0);
    let (id, _, _) = c.activate(req.clone()).await;
    let mut nonce = 0;
    let (good1, _) = grind(&req, &info.extranonce_prefix, &EASY, &mut nonce, 2, true);
    let (good2, _) = grind(&req, &info.extranonce_prefix, &EASY, &mut nonce, 2, true);
    let (low, _) = grind(&req, &info.extranonce_prefix, &EASY, &mut nonce, 2, false);
    c.h.submit_share(id, good1.clone(), 1).unwrap(); // seq 1: ok
    c.h.submit_share(id, good2, 2).unwrap(); // seq 2: forced stale-share
    c.h.submit_share(id, low, 3).unwrap(); // seq 3: difficulty-too-low
    c.h.submit_share(id, good1.clone(), 4).unwrap(); // seq 4: forced (every 2nd)
    c.h.submit_share(id, good1, 5).unwrap(); // seq 5: duplicate-share
    let mut short = grind(&req, &info.extranonce_prefix, &EASY, &mut nonce, 2, true).0;
    short.extranonce.pop();
    c.h.submit_share(id, short, 6).unwrap(); // never sent
    c.h.submit_share(
        999,
        grind(&req, &info.extranonce_prefix, &EASY, &mut nonce, 2, true).0,
        7,
    )
    .unwrap();
    let evs = c
        .until_all(|evs| {
            evs.iter()
                .any(|e| matches!(e, Event::ShareDropped { tag: 7, .. }))
                && evs
                    .iter()
                    .any(|e| matches!(e, Event::ShareRejected { seq: 5, .. }))
        })
        .await;
    let rejected: Vec<(u64, u32, String)> = evs
        .iter()
        .filter_map(|e| match e {
            Event::ShareRejected { tag, seq, code } => Some((*tag, *seq, code.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        rejected,
        vec![
            (2, 2, "stale-share".into()),
            (3, 3, "difficulty-too-low".into()),
            (4, 4, "stale-share".into()),
            (5, 5, "duplicate-share".into()),
        ]
    );
    assert!(evs.contains(&Event::ShareDropped {
        tag: 6,
        job: id,
        reason: "bad-extranonce-size".into()
    }));
    assert!(evs.contains(&Event::ShareDropped {
        tag: 7,
        job: 999,
        reason: "unknown-job".into()
    }));
    // With the local check on (the default), a low share never leaves.
    let mut c2 = client_with(&sim, client_cfg(&sim)).await;
    let info2 = c2.info();
    let req2 = job(&info2, &sim.tip(), &[], T0);
    let (id2, _, _) = c2.activate(req2.clone()).await;
    let (low2, _) = grind(&req2, &info2.extranonce_prefix, &EASY, &mut nonce, 3, false);
    c2.h.submit_share(id2, low2, 9).unwrap();
    assert_eq!(
        c2.next().await,
        Event::ShareDropped {
            tag: 9,
            job: id2,
            reason: "below-target".into()
        }
    );
}

#[tokio::test]
async fn a_replayed_activated_token_is_never_presented() {
    let (sim, mut c) = start(sim_cfg()).await;
    let info = c.info();
    c.activate(job(&info, &sim.tip(), &[], T0)).await;
    sim.update_faults(|f| f.replay_activated_token = true);
    let id = c.h.declare_job(job(&info, &sim.tip(), &[], T0)).unwrap();
    let evs = c.until(|e| matches!(e, Event::JobFailed { .. })).await;
    assert_eq!(
        evs.last().unwrap(),
        &Event::JobFailed {
            job: id,
            stage: JobStage::CustomJob,
            code: "duplicate-token".into()
        }
    );
    sim.update_faults(|f| f.replay_activated_token = false);
    c.activate(job(&info, &sim.tip(), &[], T0)).await;
    let log = sim.log();
    assert_eq!(log.custom_jobs.len(), 2, "the replayed token was not sent");
    no_reuse(&sim);
}

#[tokio::test]
async fn a_replayed_allocated_token_is_discarded() {
    let mut cfg = sim_cfg();
    cfg.faults.replay_allocated_token = true;
    let (sim, mut c) = start(cfg).await;
    sim.update_faults(|f| f.replay_allocated_token = false);
    let info = c.info();
    // Two tokens were requested; the second repeated the first and was
    // discarded, then replaced.
    c.activate(job(&info, &sim.tip(), &[], T0)).await;
    c.activate(job(&info, &sim.tip(), &[], T0)).await;
    no_reuse(&sim);
}

#[tokio::test]
async fn token_expiry() {
    let (sim, mut c) = start(sim_cfg()).await;
    let info = c.info();
    // Activated tokens: a TTL of 0 means the pool refuses even an immediate
    // SetCustomMiningJob.
    sim.set_active_token_ttl(Duration::ZERO);
    let id = c.h.declare_job(job(&info, &sim.tip(), &[], T0)).unwrap();
    let evs = c.until(|e| matches!(e, Event::JobFailed { .. })).await;
    assert_eq!(
        evs.last().unwrap(),
        &Event::JobFailed {
            job: id,
            stage: JobStage::CustomJob,
            code: "invalid-mining-job-token".into()
        }
    );
    sim.set_active_token_ttl(Duration::from_secs(10));
    c.activate(job(&info, &sim.tip(), &[], T0)).await;

    // Allocated tokens: after they expire at the JDS, the client retries
    // once with fresh ones.
    sim.expire_allocated_tokens();
    c.activate(job(&info, &sim.tip(), &[], T0)).await;
    let decl: Vec<_> = sim
        .log()
        .declarations
        .iter()
        .map(|d| d.result.clone())
        .collect();
    assert_eq!(
        decl,
        vec![
            Ok(()),
            Ok(()),
            Err("invalid-mining-job-token".into()),
            Ok(())
        ]
    );
    no_reuse(&sim);
}

#[tokio::test]
async fn extranonce_prefix_changes_between_jobs() {
    let (sim, mut c) = start(sim_cfg()).await;
    let info = c.info();
    let tip = sim.tip();
    let req1 = job(&info, &tip, &[], T0);
    let (j1, _, _) = c.activate(req1.clone()).await;

    sim.change_extranonce_prefix(PrefixChange::SameLength);
    let ev = c.next().await;
    let Event::ExtranoncePrefixChanged {
        prefix,
        full_extranonce_len,
    } = ev
    else {
        panic!("{ev:?}")
    };
    assert_eq!(full_extranonce_len, 20);
    assert_ne!(prefix, info.extranonce_prefix);
    assert_eq!(c.info().extranonce_prefix, prefix);

    let info2 = c.info();
    let req2 = job(&info2, &tip, &[], T0);
    let (j2, _, _) = c.activate(req2.clone()).await;
    let mut nonce = 0;
    // A share on the new job with the new prefix, and one on the old job
    // with the old prefix: the pool keeps each job's own prefix.
    let (s2, _) = grind(&req2, &prefix, &EASY, &mut nonce, 3, true);
    let (s1, _) = grind(&req1, &info.extranonce_prefix, &EASY, &mut nonce, 3, true);
    c.h.submit_share(j2, s2, 1).unwrap();
    c.h.submit_share(j1, s1, 2).unwrap();
    c.until(|e| matches!(e, Event::ShareSubmitted { tag: 2, .. }))
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(sim.log().accepted_shares(), 2, "{:?}", sim.log().shares);

    // A longer prefix changes N: a coinbase built for 20 bytes is refused
    // locally, one built for 21 works.
    sim.change_extranonce_prefix(PrefixChange::Longer);
    let ev = c.next().await;
    assert!(
        matches!(
            ev,
            Event::ExtranoncePrefixChanged {
                full_extranonce_len: 21,
                ..
            }
        ),
        "{ev:?}"
    );
    let stale = c.h.declare_job(job(&info2, &tip, &[], T0)).unwrap();
    assert_eq!(
        c.next().await,
        Event::JobFailed {
            job: stale,
            stage: JobStage::Declare,
            code: "stale-extranonce-size".into()
        }
    );
    let info3 = c.info();
    let req3 = job(&info3, &tip, &[], T0);
    let (j3, _, _) = c.activate(req3.clone()).await;
    let (s3, _) = grind(&req3, &info3.extranonce_prefix, &EASY, &mut nonce, 4, true);
    c.h.submit_share(j3, s3, 3).unwrap();
    c.until(|e| matches!(e, Event::ShareSubmitted { tag: 3, .. }))
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(sim.log().accepted_shares(), 3, "{:?}", sim.log().shares);
    no_reuse(&sim);
}

#[tokio::test]
async fn a_prefix_change_before_the_custom_job_makes_it_unusable() {
    let mut cfg = sim_cfg();
    cfg.faults.prefix_change_before_custom_job = Some((1, PrefixChange::SameLength));
    let (sim, mut c) = start(cfg).await;
    let info = c.info();
    let id = c.h.declare_job(job(&info, &sim.tip(), &[], T0)).unwrap();
    let evs = c.until(|e| matches!(e, Event::JobFailed { .. })).await;
    assert!(
        matches!(evs[evs.len() - 2], Event::ExtranoncePrefixChanged { .. }),
        "{evs:?}"
    );
    assert_eq!(
        evs.last().unwrap(),
        &Event::JobFailed {
            job: id,
            stage: JobStage::CustomJob,
            code: "extranonce-prefix-changed".into()
        }
    );
    // The pool did set the job (with the new prefix): the client dropped it.
    assert!(sim.log().custom_jobs[0].result.is_ok());
    c.activate(job(&c.info(), &sim.tip(), &[], T0)).await;
}

#[tokio::test]
async fn jds_disconnect_ends_the_session() {
    let (sim, mut c) = start(sim_cfg()).await;
    let info = c.info();
    let req = job(&info, &sim.tip(), &[], T0);
    let (j1, _, _) = c.activate(req.clone()).await;
    let (s, _) = grind(&req, &info.extranonce_prefix, &EASY, &mut 0, 1, true);
    c.h.submit_share(j1, s, 42).unwrap();
    c.until(|e| matches!(e, Event::ShareSubmitted { .. })).await;
    sim.update_faults(|f| f.disconnect = Some(DisconnectAt::OnDeclare));
    let j2 = c.h.declare_job(job(&info, &sim.tip(), &[], T0)).unwrap();
    let evs = c.until(|e| matches!(e, Event::Disconnected { .. })).await;
    assert!(evs.contains(&Event::JobFailed {
        job: j2,
        stage: JobStage::Declare,
        code: "disconnected".into()
    }));
    assert!(evs.contains(&Event::SharesUnconfirmed {
        shares: vec![(42, 1)]
    }));
    match evs.last().unwrap() {
        Event::Disconnected { reason } => assert!(reason.contains("jds"), "{reason}"),
        _ => unreachable!(),
    }
    assert!(
        c.ev.recv().await.is_none(),
        "the stream ends after Disconnected"
    );
    assert!(c.h.declare_job(job(&info, &sim.tip(), &[], T0)).is_err());
}

#[tokio::test]
async fn pool_disconnect_after_shares() {
    let mut cfg = sim_cfg();
    cfg.faults.disconnect = Some(DisconnectAt::AfterShares(2));
    let (sim, mut c) = start(cfg).await;
    let info = c.info();
    let req = job(&info, &sim.tip(), &[], T0);
    let (id, _, _) = c.activate(req.clone()).await;
    let mut nonce = 0;
    for tag in 0..2 {
        let (s, _) = grind(&req, &info.extranonce_prefix, &EASY, &mut nonce, 1, true);
        c.h.submit_share(id, s, tag).unwrap();
    }
    let evs = c.until(|e| matches!(e, Event::Disconnected { .. })).await;
    match evs.last().unwrap() {
        Event::Disconnected { reason } => assert!(reason.contains("pool"), "{reason}"),
        _ => unreachable!(),
    }
    assert!(evs.contains(&Event::SharesUnconfirmed {
        shares: vec![(0, 1), (1, 2)]
    }));
}

#[tokio::test]
async fn set_target_binds_to_later_jobs() {
    let (sim, mut c) = start(sim_cfg()).await;
    let info = c.info();
    let tip = sim.tip();
    let req1 = job(&info, &tip, &[], T0);
    let (j1, _, t1) = c.activate(req1.clone()).await;
    assert_eq!(t1, EASY);
    sim.set_target(HARDER);
    assert_eq!(c.next().await, Event::TargetChanged { target: HARDER });
    assert_eq!(c.info().target, HARDER);
    let req2 = job(&info, &tip, &[], T0);
    let (j2, _, t2) = c.activate(req2.clone()).await;
    assert_eq!(t2, HARDER);
    // A share meeting only EASY is still good on job 1, not on job 2.
    let mut nonce = 0;
    let (s, h) = loop {
        let (s, h) = grind(&req1, &info.extranonce_prefix, &EASY, &mut nonce, 5, true);
        if !sv2_link::coinbase::meets_target(&h, &HARDER) {
            break (s, h);
        }
    };
    let _ = h;
    c.h.submit_share(j1, s, 1).unwrap();
    assert!(matches!(
        c.next().await,
        Event::ShareSubmitted { tag: 1, .. }
    ));
    let (s2, _) = loop {
        let (s, h) = grind(&req2, &info.extranonce_prefix, &EASY, &mut nonce, 5, true);
        if !sv2_link::coinbase::meets_target(&h, &HARDER) {
            break (s, h);
        }
    };
    c.h.submit_share(j2, s2, 2).unwrap();
    assert_eq!(
        c.next().await,
        Event::ShareDropped {
            tag: 2,
            job: j2,
            reason: "below-target".into()
        }
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(sim.log().accepted_shares(), 1);
}

#[tokio::test]
async fn update_channel_is_answered_with_set_target() {
    let (sim, mut c) = start(sim_cfg()).await;
    c.h.update_channel(1.0e9, [0xff; 32]).unwrap();
    let ev = c.next().await;
    let Event::TargetChanged { target } = ev else {
        panic!("{ev:?}")
    };
    assert_ne!(target, EASY, "recomputed from 1 GH/s at 6 shares/min");
    assert_eq!(sim.log().update_channels, 1);
}

#[tokio::test]
async fn stale_tip_wrong_height_and_missing_witness_commitment() {
    let (sim, mut c) = start(sim_cfg()).await;
    let info = c.info();
    let tip = sim.tip();
    // BIP-34 height for another tip: invalid-job at declaration.
    let mut bad = job(&info, &tip, &[], T0);
    bad.coinbase = coinbase_for(&info, tip.height + 2, &[], 20);
    let id = c.h.declare_job(bad).unwrap();
    assert_eq!(
        c.until(|e| matches!(e, Event::JobFailed { .. }))
            .await
            .pop()
            .unwrap(),
        Event::JobFailed {
            job: id,
            stage: JobStage::Declare,
            code: "invalid-job".into()
        }
    );
    // A coinbase witness with no commitment.
    let mut bad = job(&info, &tip, &[tx(9)], T0);
    bad.coinbase.outputs.pop();
    sim.add_to_mempool(&tx(9).data).unwrap();
    let id = c.h.declare_job(bad).unwrap();
    assert_eq!(
        c.until(|e| matches!(e, Event::JobFailed { .. }))
            .await
            .pop()
            .unwrap(),
        Event::JobFailed {
            job: id,
            stage: JobStage::Declare,
            code: "invalid-job".into()
        }
    );
    // The hub's prev_hash differs from the JDS's tip: stale-chain-tip when
    // the pool cross-checks the custom job.
    let other = SimTip {
        prev_hash: [0x22; 32],
        ..tip
    };
    let id = c.h.declare_job(job(&info, &other, &[], T0)).unwrap();
    assert_eq!(
        c.until(|e| matches!(e, Event::JobFailed { .. }))
            .await
            .pop()
            .unwrap(),
        Event::JobFailed {
            job: id,
            stage: JobStage::CustomJob,
            code: "stale-chain-tip".into()
        }
    );
    no_reuse(&sim);
}

#[tokio::test]
async fn a_custom_job_with_another_min_ntime_stales_older_jobs() {
    // channels_sv2 8.0.0 treats a change of min_ntime (or nbits) like a new
    // tip: every earlier job on the channel goes stale. Keeping min_ntime
    // constant per tip keeps them valid.
    let (sim, mut c) = start(sim_cfg()).await;
    let info = c.info();
    let tip = sim.tip();
    let req1 = job(&info, &tip, &[], T0);
    let (j1, _, _) = c.activate(req1.clone()).await;
    let req2 = job(&info, &tip, &[tx(1)], T0); // same min_ntime, new template
    sim.add_to_mempool(&tx(1).data).unwrap();
    c.activate(req2).await;
    let mut nonce = 0;
    let (s, _) = grind(&req1, &info.extranonce_prefix, &EASY, &mut nonce, 1, true);
    c.h.submit_share(j1, s, 1).unwrap();
    let req3 = job(&info, &tip, &[], T0 + 30); // a refresh with a later min_ntime
    c.activate(req3).await;
    let (s, _) = grind(&req1, &info.extranonce_prefix, &EASY, &mut nonce, 1, true);
    c.h.submit_share(j1, s, 2).unwrap();
    let evs = c.until(|e| matches!(e, Event::ShareRejected { .. })).await;
    assert_eq!(
        evs.last().unwrap(),
        &Event::ShareRejected {
            tag: 2,
            seq: 2,
            code: "stale-share".into()
        }
    );
    let log = sim.log();
    assert_eq!(
        log.shares[0].result,
        Ok(false),
        "same min_ntime: the old job still takes shares"
    );
}

#[tokio::test]
async fn push_solution_is_sent_for_the_latest_declared_job() {
    let mut cfg = sim_cfg();
    cfg.tip.nbits = 0x207f_ffff; // regtest: every share is a block
    let (sim, mut c) = start(cfg).await;
    let info = c.info();
    let req = job(&info, &sim.tip(), &[tx(4)], T0);
    sim.add_to_mempool(&tx(4).data).unwrap();
    let (id, _, _) = c.activate(req.clone()).await;
    let (s, h) = grind(&req, &info.extranonce_prefix, &EASY, &mut 0, 1, true);
    // bitcoind first (the hub), then PushSolution, then the share.
    c.h.push_solution(id, s.clone()).unwrap();
    assert_eq!(c.next().await, Event::SolutionPushed { job: id });
    c.h.submit_share(id, s, 1).unwrap();
    let evs = c.until(|e| matches!(e, Event::SharesAccepted { .. })).await;
    assert!(
        matches!(evs.last().unwrap(), Event::SharesAccepted { shares, .. } if shares == &vec![(1, 1)]),
        "a block is acknowledged at once: {evs:?}"
    );
    let log = sim.log();
    assert_eq!(log.shares[0].result, Ok(true));
    assert_eq!(log.solutions.len(), 1);
    assert!(log.solutions[0].valid_pow && log.solutions[0].prev_hash_matches);
    assert_eq!(log.solutions[0].block_hash, h, "the JDS rebuilt our block");
    // An older job does not qualify.
    let req2 = job(&info, &sim.tip(), &[tx(4)], T0);
    c.activate(req2).await;
    c.h.push_solution(
        id,
        grind(&req, &info.extranonce_prefix, &EASY, &mut 5, 1, true).0,
    )
    .unwrap();
    assert!(matches!(c.next().await, Event::SolutionNotPushed { job, .. } if job == id));
}

#[tokio::test]
async fn timeouts_fail_jobs() {
    let mut cfg = sim_cfg();
    cfg.faults.slow_custom_job = Some(Duration::from_secs(2));
    let sim = sv2_link::sim::Sim::start(cfg).await.unwrap();
    let mut ccfg = client_cfg(&sim);
    ccfg.custom_job_timeout = Duration::from_millis(300);
    let mut c = client_with(&sim, ccfg).await;
    let info = c.info();
    let req = job(&info, &sim.tip(), &[], T0);
    let id = c.h.declare_job(req.clone()).unwrap();
    let (s, _) = grind(&req, &info.extranonce_prefix, &EASY, &mut 0, 1, true);
    c.h.submit_share(id, s, 3).unwrap();
    let evs = c.until(|e| matches!(e, Event::ShareDropped { .. })).await;
    assert!(evs.contains(&Event::JobFailed {
        job: id,
        stage: JobStage::CustomJob,
        code: "timeout".into()
    }));
    // The late success is ignored.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(c.ev.try_recv().is_err());
}

#[tokio::test]
async fn handshake_and_setup_failures() {
    // Another authority key: the certificate does not verify.
    let sim = sv2_link::sim::Sim::start(sim_cfg()).await.unwrap();
    let mut cfg = client_cfg(&sim);
    cfg.authority =
        sv2_link::parse_authority_pubkey("9baBkAbwfo13xEdZQ8gtrnEc6crZfSQDK63fcBibBDwgayLMcrM")
            .unwrap();
    let err = sv2_link::connect(cfg).await.err().expect("must fail");
    assert!(matches!(err, Error::Handshake(_)), "{err}");

    // A certificate minted two hours ago (validity one hour).
    let mut scfg = sim_cfg();
    scfg.faults.certificate_age_secs = Some(7200);
    let sim = sv2_link::sim::Sim::start(scfg).await.unwrap();
    let err = sv2_link::connect(client_cfg(&sim))
        .await
        .err()
        .expect("must fail");
    assert!(
        matches!(err, Error::Handshake(ref m) if m.contains("Invalid Certificate")),
        "{err}"
    );

    // SetupConnection refused by the JDS, as SRI does without DECLARE_TX_DATA.
    let mut scfg = sim_cfg();
    scfg.faults.refuse_setup = Some((Conn::Jds, "missing-declare-tx-data-flag".into()));
    let sim = sv2_link::sim::Sim::start(scfg).await.unwrap();
    let err = sv2_link::connect(client_cfg(&sim))
        .await
        .err()
        .expect("must fail");
    assert!(
        matches!(err, Error::SetupRefused { conn: Conn::Jds, ref code } if code == "missing-declare-tx-data-flag"),
        "{err}"
    );

    // The channel refused.
    let scfg = sv2_link::sim::SimConfig {
        faults: Faults {
            refuse_channel: Some("invalid-user-identity".into()),
            ..Default::default()
        },
        ..sim_cfg()
    };
    let sim = sv2_link::sim::Sim::start(scfg).await.unwrap();
    let err = sv2_link::connect(client_cfg(&sim))
        .await
        .err()
        .expect("must fail");
    assert!(
        matches!(err, Error::ChannelRefused(ref c) if c == "invalid-user-identity"),
        "{err}"
    );

    // Nothing listening.
    let mut cfg = client_cfg(&sim);
    cfg.pool_addr = "127.0.0.1:1".into();
    assert!(sv2_link::connect(cfg).await.is_err());
}

/// P-H14: Bounded command queue returns `Error::QueueFull` under saturation
/// while `Sv2Handle::close()` still marks the handle closed, and a non-reading
/// TCP peer triggers `write_timeout` disconnect so failover runs instead of
/// wedging the SV2 session forever.
#[tokio::test]
async fn p_h14_bounded_command_queue_and_stalled_peer_disconnect() {
    use tokio::net::TcpListener;

    // Spin up a mock pool TCP peer that completes Noise + SetupConnection +
    // OpenExtendedMiningChannel, then stops reading forever so writes back up.
    let sim = sv2_link::sim::Sim::start(sim_cfg()).await.unwrap();
    let pool_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool_addr = pool_listener.local_addr().unwrap().to_string();
    let _stalled_pool = tokio::spawn(async move {
        let (sock, _) = pool_listener.accept().await.unwrap();
        let pubkey =
            sv2_link::parse_authority_pubkey(sv2_link::key::SRI_EXAMPLE_AUTHORITY.0).unwrap();
        let secret =
            sv2_link::key::parse_authority_secret(sv2_link::key::SRI_EXAMPLE_AUTHORITY.1).unwrap();
        let resp =
            noise_sv2::Responder::from_authority_kp(&pubkey, &secret, Duration::from_secs(3600))
                .unwrap();
        let (mut r, mut w) = sv2_link::noise::accept(sock, resp, None, Duration::from_secs(5))
            .await
            .unwrap();
        let _setup = r.read_message().await.unwrap();
        w.send(sv2_link::msg::common(
            sv2_link::common_messages_sv2::SetupConnectionSuccess {
                used_version: 2,
                flags: 0,
            },
        ))
        .await
        .unwrap();
        let open = r.read_message().await.unwrap();
        let req_id = match open {
            parsers_sv2::AnyMessageOwned::Mining(
                parsers_sv2::MiningOwned::OpenExtendedMiningChannel(o),
            ) => o.request_id,
            other => panic!("expected OpenExtendedMiningChannel, got {other:?}"),
        };
        w.send(sv2_link::msg::mining(
            parsers_sv2::MiningOwned::OpenExtendedMiningChannelSuccess(
                mining_sv2::OpenExtendedMiningChannelSuccessOwned {
                    request_id: req_id,
                    channel_id: 1,
                    target: sv2_link::msg::u256(&EASY),
                    extranonce_size: 16,
                    extranonce_prefix: sv2_link::msg::b032(vec![1, 2, 3, 4]).unwrap(),
                    group_channel_id: 0,
                },
            ),
        ))
        .await
        .unwrap();
        // Hold `r` and `w` open without reading another byte so the TCP window
        // collapses to zero once the client writes enough frames.
        let _keep = (r, w);
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    let mut cfg = client_cfg(&sim);
    cfg.pool_addr = pool_addr;
    cfg.write_timeout = Duration::from_millis(80);
    let (h, mut ev) = sv2_link::connect(cfg).await.unwrap();

    // Flood `UpdateChannel` frames (each writes directly to `self.pool.send`).
    // Because the peer never reads, the kernel TCP buffer fills, `NoiseWriter`
    // blocks, the bounded command queue hits `Error::QueueFull`, and
    // `write_timeout` tears down the session with `Event::Disconnected`.
    let mut saw_queue_full = false;
    let mut disconnected_reason = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        for _ in 0..2_048 {
            match h.update_channel(1.0, EASY) {
                Ok(()) => {}
                Err(Error::QueueFull) => {
                    saw_queue_full = true;
                    break;
                }
                Err(Error::SessionEnded) => break,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        if let Ok(Some(Event::Disconnected { reason })) =
            tokio::time::timeout(Duration::from_millis(20), ev.recv()).await
        {
            disconnected_reason = Some(reason);
            break;
        }
    }
    assert!(
        saw_queue_full,
        "saturated bounded command queue must return Error::QueueFull"
    );
    let reason =
        disconnected_reason.expect("stalled pool peer must trigger write_timeout disconnect");
    assert!(
        reason.contains("timed out") || reason.contains("socket write"),
        "expected write timeout disconnect, got: {reason}"
    );
}

/// Shares that fill the command queue keep out neither a block's `PushSolution` and share nor the
/// next declaration, and all of them leave in the order they were queued. What the reserve holds is
/// bounded too.
#[tokio::test]
async fn a_burst_of_shares_leaves_room_for_a_block_and_a_declaration() {
    let sim = sv2_link::sim::Sim::start(sim_cfg()).await.unwrap();
    let mut cfg = client_cfg(&sim);
    cfg.check_share_target = false; // what the pool says of the shares is no matter here
    let mut c = client_with(&sim, cfg).await;
    let info = c.info();
    let tip = sim.tip();
    let id = c.h.declare_job(job(&info, &tip, &[], T0)).unwrap();
    c.until(|e| matches!(e, Event::JobActive { .. })).await;

    // This test's one thread never yields here: the session takes nothing off the queue meanwhile.
    let share = |n: u32| sv2_link::client::Share {
        nonce: n,
        ntime: T0,
        version: 0x2000_0000,
        extranonce: vec![0; X],
    };
    let mut queued = 0u32;
    let burst = loop {
        match c.h.submit_share(id, share(queued), u64::from(queued)) {
            Ok(()) => queued += 1,
            Err(e) => break e,
        }
        assert!(queued < 100_000, "not bounded");
    };
    assert!(matches!(burst, Error::QueueFull), "{burst}");
    let clone = c.h.clone();
    assert!(matches!(
        clone.submit_share(id, share(0), 0),
        Err(Error::QueueFull)
    ));
    assert!(matches!(
        clone.update_channel(1.0, EASY),
        Err(Error::QueueFull)
    ));

    const BLOCK: u64 = 1 << 40;
    c.h.push_solution(id, share(queued)).unwrap();
    c.h.submit_block_share(id, share(queued), BLOCK).unwrap();
    let next = c.h.declare_job(job(&info, &tip, &[], T0)).unwrap();
    let mut more = 0;
    while c.h.push_solution(id, share(0)).is_ok() {
        more += 1;
        assert!(more < 1_000, "the reserve is not bounded");
    }

    let evs = c
        .until(|e| matches!(e, Event::JobActive { job, .. } if *job == next))
        .await;
    let at = |what: &dyn Fn(&Event) -> bool| evs.iter().position(what);
    let last = u64::from(queued) - 1;
    let last = at(&|e| matches!(e, Event::ShareSubmitted { tag, .. } if *tag == last));
    let pushed = at(&|e| matches!(e, Event::SolutionPushed { job } if *job == id));
    let block = at(&|e| matches!(e, Event::ShareSubmitted { tag: BLOCK, .. }));
    let declared = at(&|e| matches!(e, Event::JobDeclared { job, .. } if *job == next));
    let order = [last, pushed, block, declared];
    assert!(order.iter().all(Option::is_some), "{order:?}");
    assert!(order.is_sorted(), "{order:?}");
}

/// P-M6d (disproof/verification): Under single-writer FIFO SV2 TCP stream
/// ordering (as in SRI `pool_sv2`, where `SetTarget` and
/// `SetCustomMiningJobSuccess` are written to the mining stream in the order
/// the pool applied them; a pool emitting vardiff updates asynchronously from a
/// separate writer task after releasing its channel lock could reorder them),
/// when `SetTarget(HARDER)` arrives before `SetCustomMiningJobSuccess`, SRI's
/// `ExtendedChannel` binds the new job to `HARDER`, NOT the pre-send `EASY`
/// target. Capturing `self.ch.target` at `SetCustomMiningJobSuccess` arrival
/// matches SRI 100%.
#[tokio::test]
async fn p_m6_set_target_before_custom_job_success_binds_new_target() {
    let (sim, mut c) = start(sim_cfg()).await;
    let info = c.info();
    assert_eq!(info.target, EASY);
    let tip = sim.tip();
    let req = job(&info, &tip, &[], T0);

    // Send UpdateChannel clamping max_target to HARDER AND declare_job
    // back-to-back without waiting for SetTarget to arrive first:
    // SetCustomMiningJob is sent while `c.info().target` is still EASY, yet
    // the pool processes UpdateChannel (emitting SetTarget(HARDER)) BEFORE
    // SetCustomMiningJob.
    c.h.update_channel(1.0, HARDER).unwrap();
    let id = c.h.declare_job(req.clone()).unwrap();

    let mut new_target = None;
    let mut job_target = None;
    while job_target.is_none() {
        match c.next().await {
            Event::TargetChanged { target } => new_target = Some(target),
            Event::JobActive { job, target, .. } if job == id => job_target = Some(target),
            Event::JobDeclared { .. } => {}
            other => panic!("unexpected event: {other:?}"),
        }
    }
    assert_eq!(new_target, Some(HARDER));
    assert_eq!(
        job_target,
        Some(HARDER),
        "JobActive must bind the target in force at SetCustomMiningJobSuccess (matching SRI)"
    );

    // Prove SRI actually enforces `HARDER` (not `EASY`) on that job:
    // a share meeting EASY but not HARDER is dropped locally, while one meeting
    // HARDER is accepted by SRI.
    let mut nonce = 0;
    let (weak, _) = loop {
        let (s, h) = grind(&req, &info.extranonce_prefix, &EASY, &mut nonce, 5, true);
        if !sv2_link::coinbase::meets_target(&h, &HARDER) {
            break (s, h);
        }
    };
    c.h.submit_share(id, weak, 1).unwrap();
    assert_eq!(
        c.next().await,
        Event::ShareDropped {
            tag: 1,
            job: id,
            reason: "below-target".into(),
        }
    );
    let (good, _) = grind(&req, &info.extranonce_prefix, &HARDER, &mut nonce, 5, true);
    c.h.submit_share(id, good, 2).unwrap();
    assert!(matches!(
        c.next().await,
        Event::ShareSubmitted { tag: 2, .. }
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(sim.log().accepted_shares(), 1);
}

/// H1: Calling `Sv2Handle::close()` immediately after queueing shares and a
/// `PushSolution` (as during a make-before-break failback) must drain and write
/// all already-queued commands before closing so the peer receives every share
/// and the `PushSolution`.
#[tokio::test]
async fn h1_close_drains_queued_shares_and_push_solution() {
    let (sim, mut c) = start(sim_cfg()).await;
    let info = c.info();
    let tip = sim.tip();
    let req = job(&info, &tip, &[], T0);
    let (j, _, _) = c.activate(req.clone()).await;

    let mut nonce = 0u32;
    let mut shares = Vec::new();
    for _ in 0..8 {
        let (s, _) = grind(&req, &info.extranonce_prefix, &EASY, &mut nonce, 5, true);
        shares.push(s);
    }
    let (sol, _) = grind(&req, &info.extranonce_prefix, &EASY, &mut nonce, 5, true);

    // Queue all 8 shares and a PushSolution, then close immediately with no await in between.
    for (i, s) in shares.into_iter().enumerate() {
        c.h.submit_share(j, s, i as u64 + 1).unwrap();
    }
    c.h.push_solution(j, sol).unwrap();
    c.h.close();

    // Drain events until Disconnected.
    let mut submitted = 0usize;
    let mut pushed = false;
    let mut disconnected = false;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(5), c.ev.recv()).await {
        match ev {
            Event::ShareSubmitted { .. } => submitted += 1,
            Event::SolutionPushed { job } if job == j => pushed = true,
            Event::Disconnected { .. } => {
                disconnected = true;
                break;
            }
            _ => {}
        }
    }
    assert!(disconnected, "session must emit Disconnected");
    assert_eq!(
        submitted, 8,
        "all 8 queued shares must be drained before close"
    );
    assert!(pushed, "queued PushSolution must be drained before close");

    // Wait briefly for the simulator tasks to process the final frames before FIN.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let log = sim.log();
        if log.accepted_shares() >= 8 && !log.solutions.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let log = sim.log();
    assert_eq!(
        log.accepted_shares(),
        8,
        "peer must receive and accept all 8 shares queued before close()"
    );
    assert_eq!(
        log.solutions.len(),
        1,
        "peer JDS must receive PushSolution queued before close()"
    );
}
