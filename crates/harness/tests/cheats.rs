//! Phase plan 1.8 / gate 2: an honest federation passes every rule for every
//! miner, and each cheat flag is caught by the auditor.

use harness::{Devnet, DevnetConfig};
use hub_api::config::CheatFlags;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn test_cfg(cheat: Option<CheatFlags>) -> DevnetConfig {
    DevnetConfig {
        hubs: 2,
        miners_per_hub: 3,
        local_difficulty: 1.0 / 16384.0,
        federation_difficulty: 1.0 / 2048.0,
        bitcoin_difficulty: 1.0 / 256.0,
        window_shares: 40,
        coinbase_maturity: 2,
        external_block_secs: 1.0,
        cheats: cheat.map(|c| vec![(0, c)]).unwrap_or_default(),
        ..Default::default()
    }
}

/// Mine until hub 0 has been paid by at least one matured federation block and has
/// distributed it, then stop, let the chain pass the grace period, and audit hub 0's miners.
async fn run(cheat: Option<CheatFlags>) -> (Devnet, Vec<auditor::Report>) {
    run_until(cheat, 1).await
}

/// [`run`], until hub 0 has made `distributions` in all.
async fn run_until(
    cheat: Option<CheatFlags>,
    distributions: usize,
) -> (Devnet, Vec<auditor::Report>) {
    let pays_twice = cheat.as_ref().is_some_and(|c| c.double_settle);
    let net = Devnet::start(test_cfg(cheat)).await.expect("devnet starts");
    if pays_twice {
        // It pays more than it receives, so it needs money of its own to go on.
        let script = net.hubs[0].engine.lock().unwrap().payout_script().to_vec();
        net.chain.pay_external(&script, 100_000_000_000);
    }
    net.start_mining();
    let hub0 = net.hubs[0].key.pubkey();
    // Every audited miner in the ledger first, then a paid block found after
    // that, whose snapshots hold them all: a miner whose first share came
    // after the last paid window has no leaf to check (rules 4 and 5 not
    // applicable), which eight devnets on one machine made happen.
    let mined = net
        .wait_for(Duration::from_secs(120), |n| {
            n.miners
                .iter()
                .filter(|m| m.hub == 0)
                .all(|m| m.stats.accepted.load(Ordering::Relaxed) >= 3)
        })
        .await;
    assert!(mined, "a miner of hub 0 had no shares accepted");
    let hub0_miners: Vec<hubledger::Key32> = net
        .miners
        .iter()
        .filter(|m| m.hub == 0)
        .map(|m| m.key.pubkey())
        .collect();
    let from = net.chain.height();
    let paid = net
        .wait_for(Duration::from_secs(240), |n| {
            let mut e = n.hubs[0].engine.lock().unwrap();
            let blocks: Vec<(hubledger::Key32, u64)> = e
                .state
                .window_payouts
                .iter()
                .filter(|w| w.height > from)
                .map(|w| (w.block_hash, w.received_ms))
                .collect();
            let mut latest_ms: Option<u64> = None;
            let mut seqs: Vec<u32> = Vec::new();
            for (b, ms) in &blocks {
                latest_ms = Some(latest_ms.map_or(*ms, |cur| cur.max(*ms)));
                seqs.extend(
                    e.store()
                        .payout_shares(b)
                        .unwrap()
                        .into_iter()
                        .map(|p| p.snapshot_seq),
                );
            }
            seqs.sort_unstable();
            seqs.dedup();
            let all_miners_in_paid_snapshot = !seqs.is_empty()
                && hub0_miners.iter().all(|id| {
                    seqs.iter().any(|&q| {
                        e.proof_body(hubledger::types::Path::Federation, q, id)
                            .is_ok()
                    })
                });
            all_miners_in_paid_snapshot
                && e.state.distributions.len() >= distributions
                && latest_ms
                    .is_some_and(|t| e.state.distributions.iter().any(|d| d.created_ms >= t))
        })
        .await;
    if !paid {
        let e = net.hubs[0].engine.lock().unwrap();
        panic!(
            "hub 0 was not paid by a matured federation block and {distributions} distributions \
             in time: height {} (mining from {from}), {} window payouts, {} distributions, \
             frozen {:?}, alerts {:?}",
            net.chain.height(),
            e.state.window_payouts.len(),
            e.state.distributions.len(),
            e.store().frozen(),
            e.alerts,
        );
    }
    net.stop_mining();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let h = net.chain.height();
    assert!(
        net.wait_for(Duration::from_secs(30), |n| n.chain.height() >= h + 4)
            .await
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(net
        .fed
        .lock()
        .unwrap()
        .blocks()
        .iter()
        .any(|b| b.hubs.iter().any(|p| p.hub_npub == hub0)));

    let mut reports = Vec::new();
    for i in 0..net.miners.len() {
        if net.miners[i].hub == 0 {
            reports.push(net.audit(i, 1).await.expect("audit runs"));
        }
    }
    (net, reports)
}

fn describe(reports: &[auditor::Report]) -> String {
    reports
        .iter()
        .map(|r| {
            format!(
                "{:?} {:?}",
                r.rules,
                r.failures
                    .iter()
                    .map(|f| &f.detail)
                    .take(3)
                    .collect::<Vec<_>>()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

async fn expect_caught(cheat: CheatFlags, rules: &[u8]) {
    let (net, reports) = run(Some(cheat)).await;
    let caught = reports
        .iter()
        .any(|r| r.failed_rules().iter().any(|x| rules.contains(x)));
    assert!(
        caught,
        "cheat not caught by rules {rules:?}:\n{}",
        describe(&reports)
    );
    // Evidence was signed and reached the relay.
    let ev = net.relay.lock().unwrap().clone();
    assert!(!ev.is_empty(), "no evidence published");
    assert!(ev
        .iter()
        .all(|e| e.verify() && e.kind == hubledger::nostr::kinds::EVIDENCE));
    // The honest hub's miners are unaffected.
    for i in 0..net.miners.len() {
        if net.miners[i].hub == 1 {
            let r = net.audit(i, 1).await.unwrap();
            assert!(
                r.ok(),
                "honest hub flagged: failures={:?} rules={:?} notes={:?}",
                r.failures,
                r.rules,
                r.notes
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn honest_federation_passes_every_rule() {
    let (net, reports) = run(None).await;
    for r in &reports {
        assert!(r.ok(), "honest hub flagged:\n{}", describe(&reports));
        assert!(r.receipts > 0);
        assert!(r.snapshots_checked > 0);
    }
    assert!(reports.iter().any(|r| r.blocks_checked > 0
        && r.expected_sats > 0
        && r.received_sats >= r.expected_sats));
    for rule in 1..=5u8 {
        assert!(
            reports
                .iter()
                .any(|r| r.rules[&rule] == auditor::Status::Pass),
            "rule {rule} never exercised:\n{}",
            describe(&reports)
        );
    }
    // Every coinbase output in every block matches what the federation recomputed.
    let blocks = net.chain.blocks();
    let fed = net.fed.lock().unwrap();
    for b in fed.blocks() {
        let onchain = blocks
            .iter()
            .find(|x| x.hash == b.block_hash)
            .expect("block on chain");
        assert_eq!(&onchain.coinbase_outputs[..b.outputs.len()], &b.outputs[..]);
    }
    drop(fed);

    // ADR-004: hub 0 charged each miner its own donation rate, credited the project
    // account, and paid it to the project address in a distribution.
    use hub_api::engine::PROJECT_ACCOUNT;
    use hub_api::state::EntryKind;
    let e = net.hubs[0].engine.lock().unwrap();
    let donated = |npub: &hubledger::Key32| -> i64 {
        e.state
            .ledger_entries
            .iter()
            .filter(|x| &x.npub == npub && x.kind == EntryKind::Donation)
            .map(|x| x.sats)
            .sum()
    };
    let credited = donated(&PROJECT_ACCOUNT);
    assert!(credited > 0, "no donation credited to the project");
    let by_miners: i64 = net
        .miners
        .iter()
        .filter(|m| m.hub == 0)
        .map(|m| donated(&m.key.pubkey()))
        .sum();
    assert_eq!(
        by_miners, -credited,
        "miners' donations equal the project's credit"
    );
    for m in net
        .miners
        .iter()
        .filter(|m| m.hub == 0 && m.donation_bps == Some(0))
    {
        assert_eq!(donated(&m.key.pubkey()), 0, "a 0 bps miner was charged");
    }
    let paid: u64 = e
        .state
        .distributions
        .iter()
        .flat_map(|d| &d.outputs)
        .filter(|o| o.npub == PROJECT_ACCOUNT)
        .map(|o| o.sats)
        .sum();
    assert!(paid > 0, "the project was never paid");
    assert!(paid as i64 <= credited);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_drop_share() {
    expect_caught(
        CheatFlags {
            drop_share: true,
            ..Default::default()
        },
        &[1, 2],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_wrong_work_decay() {
    expect_caught(
        CheatFlags {
            wrong_work_decay: true,
            ..Default::default()
        },
        &[7],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_falsified_work_clock() {
    expect_caught(
        CheatFlags {
            falsified_work_clock: true,
            ..Default::default()
        },
        &[7],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_undercount() {
    expect_caught(
        CheatFlags {
            undercount: true,
            ..Default::default()
        },
        &[2],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_underpay() {
    expect_caught(
        CheatFlags {
            underpay: true,
            ..Default::default()
        },
        &[5],
    )
    .await;
}

/// B9, amendment 62: a hub that pays and does not debit pays the same obligation again, as one
/// restored from an old database would. The sums only show that it paid too much.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_double_settle() {
    let cheat = CheatFlags {
        double_settle: true,
        ..Default::default()
    };
    // The first and third are not debited: what each paid, the next one pays again.
    let (net, reports) = run_until(Some(cheat), 4).await;
    assert!(
        reports.iter().any(|r| r
            .failures
            .iter()
            .any(|f| f.rule == 5 && f.detail.contains("was settled 2 times"))),
        "{}",
        describe(&reports)
    );
    assert!(
        reports
            .iter()
            .any(|r| r.notes.iter().any(|n| n.contains("paid more than is due"))),
        "{:?}",
        reports.iter().map(|r| &r.notes).collect::<Vec<_>>()
    );
    assert!(net
        .relay
        .lock()
        .unwrap()
        .iter()
        .any(|e| e.content.contains("settled_twice")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_substitute_script() {
    expect_caught(
        CheatFlags {
            substitute_script: true,
            ..Default::default()
        },
        &[5],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_withhold_receipt() {
    expect_caught(
        CheatFlags {
            withhold_receipt: true,
            ..Default::default()
        },
        &[2],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_stale_proof() {
    expect_caught(
        CheatFlags {
            stale_proof: true,
            ..Default::default()
        },
        &[3],
    )
    .await;
}

/// Amendment 15: a leaf that commits another donation rate than the miner's
/// fails rule 5, even though the hub pays exactly what that rate gives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catches_wrong_rate() {
    let (net, reports) = run(Some(CheatFlags {
        wrong_rate: true,
        ..Default::default()
    }))
    .await;
    for r in &reports {
        assert_eq!(r.failed_rules(), vec![5], "{}", describe(&reports));
        assert!(
            r.failures
                .iter()
                .all(|f| f.detail.contains("donation rate") && f.snapshot_seq.is_some()),
            "{}",
            describe(&reports)
        );
        assert!(r
            .evidence
            .iter()
            .any(|e| e.verify() && e.tag("rule") == Some("5")));
    }
    for i in 0..net.miners.len() {
        if net.miners[i].hub == 1 {
            let r = net.audit(i, 1).await.unwrap();
            assert!(
                r.ok(),
                "honest hub flagged: failures={:?} rules={:?} notes={:?}",
                r.failures,
                r.rules,
                r.notes
            );
        }
    }
}
