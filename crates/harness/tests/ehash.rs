//! B#8 mode B (amendment 54): miners bound mode B mint eHash from their balance at
//! the hub's mint, send and receive it, redeem it on chain, and recover a request
//! whose answer was lost; a balance left unminted past the hold is paid by mode A;
//! the mint refuses spent inputs, signed outputs, NUT-10 secrets and mints past its
//! cap; rules 1 to 5 and 12 pass on an honest hub, and each eHash cheat is caught.

use harness::{Devnet, DevnetConfig};
use hb_miner::ehash::{self as wallet, MintAmount, Session};
use hub_api::config::{CheatFlags, EhashCfg};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn cfg(hold_days: f64, cheat: Option<CheatFlags>) -> DevnetConfig {
    DevnetConfig {
        hubs: 1,
        miners_per_hub: 3,
        local_difficulty: 1.0 / 16384.0,
        federation_difficulty: 1.0 / 2048.0,
        bitcoin_difficulty: 1.0 / 256.0,
        window_shares: 40,
        coinbase_maturity: 2,
        external_block_secs: 1.0,
        cheats: cheat.map(|c| vec![(0, c)]).unwrap_or_default(),
        // A devnet block pays 50 BTC: no cap short of all the money.
        ehash: Some(EhashCfg {
            hold_days,
            max_outstanding_sats: hub_api::config::MAX_MONEY_SATS,
            ..EhashCfg::default()
        }),
        mode_b_miners: vec![0, 1],
        ..Default::default()
    }
}

/// A fresh wallet path, in a directory of its own.
fn wallet_path(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hb-ehash-test-{}-{}-{tag}",
        std::process::id(),
        hubledger::util::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("wallet.json")
}

/// An address of the regtest chain no miner is paid to, and its script.
fn redeem_address(n: u8) -> (String, Vec<u8>) {
    let mut script = vec![0x00, 0x14];
    script.extend([0xa0 + n; 20]);
    (
        hubledger::btc::script_to_address(&script, "regtest").unwrap(),
        script,
    )
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

/// Mine until each mode B miner has `min` sats to mint, then stop and let every
/// block found mature into the ledger.
async fn mine_balances(net: &Devnet, min: u64) {
    net.start_mining();
    let ok = net
        .wait_for(Duration::from_secs(240), |n| {
            let e = n.hubs[0].engine.lock().unwrap();
            n.cfg
                .mode_b_miners
                .iter()
                .all(|i| e.ehash_mintable(&n.miners[*i].key.pubkey()) >= min)
                && n.miners[2].stats.accepted.load(Ordering::Relaxed) >= 3
        })
        .await;
    assert!(ok, "the mode B miners never had {min} sats to mint");
    settle(net).await;
}

/// Stop mining and wait until the ledger stops changing.
async fn settle(net: &Devnet) {
    net.stop_mining();
    let h = net.chain.height();
    assert!(
        net.wait_for(Duration::from_secs(30), |n| n.chain.height() >= h + 4)
            .await
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
}

fn mint_all(net: &Devnet, miner: usize, path: &std::path::Path) -> u64 {
    let mut s = Session::open(path, Some(&net.hubs[0].api_url), None).unwrap();
    wallet::mint(&mut s, &net.miners[miner].key, MintAmount::All).unwrap()
}

/// `POST` `body` to the hub: its status and JSON answer.
fn post(url: &str, body: &Value) -> (u16, Value) {
    match ureq::post(url).send_json(body) {
        Ok(r) => (r.status(), r.into_json().unwrap_or(Value::Null)),
        Err(ureq::Error::Status(c, r)) => (c, r.into_json().unwrap_or(Value::Null)),
        Err(e) => panic!("POST {url}: {e}"),
    }
}

fn blinded(outs: &[wallet::PendingOutput], keyset: &str) -> Vec<Value> {
    outs.iter()
        .map(|o| json!({ "amount": o.amount, "id": keyset, "B_": o.b }))
        .collect()
}

fn audit_cfg(net: &Devnet, miner: usize, wallet: Option<PathBuf>) -> auditor::AuditConfig {
    let mut c = net.audit_config(&net.miners[miner], 1);
    c.ehash_wallet_file = wallet;
    // The miners minted everything they were credited: rule 5 waits no hold.
    c.max_ehash_hold_days = Some(0.0);
    c
}

async fn audit(net: &Devnet, miner: usize, wallet: Option<PathBuf>) -> auditor::Report {
    let c = audit_cfg(net, miner, wallet);
    let src = net.sources(0);
    blocking(move || auditor::audit(&c, &src)).await.unwrap()
}

fn describe(r: &auditor::Report) -> String {
    format!(
        "{:?} {:?}",
        r.rules,
        r.failures.iter().map(|f| &f.detail).collect::<Vec<_>>()
    )
}

/// Wait until `script` is paid at least `sats` and `blocks` more blocks are on it.
async fn wait_paid(net: &Devnet, script: &[u8], sats: u64, blocks: u32) {
    let ok = net
        .wait_for(Duration::from_secs(120), |n| {
            let tip = n.chain.height();
            n.chain
                .payments_to(script)
                .iter()
                .any(|p| p.sats >= sats && tip >= p.height + blocks)
        })
        .await;
    assert!(ok, "{} was never paid {sats} sats", hex::encode(script));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mode_b_mint_send_receive_redeem_and_audit() {
    let net = Devnet::start(cfg(1.0, None)).await.expect("devnet starts");
    mine_balances(&net, 4_000).await;
    let api = net.hubs[0].api_url.clone();
    let hub_hex = net.hubs[0].key.pubkey().hex();

    // /hub names the mint.
    let hub: Value = ureq::get(&format!("{api}/hub"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(hub["body"]["payout_modes"], json!(["A", "B"]));
    assert_eq!(hub["body"]["ehash"]["experimental"], true);

    // Both mode B miners mint all they are owed; the mode A miner cannot.
    let (wa, wb) = (wallet_path("a"), wallet_path("b"));
    let netr = &net;
    let minted_a = mint_all(netr, 0, &wa);
    let minted_b = mint_all(netr, 1, &wb);
    assert!(minted_a >= 4_000 && minted_b >= 4_000);
    {
        let e = net.hubs[0].engine.lock().unwrap();
        assert_eq!(e.ehash_mintable(&net.miners[0].key.pubkey()), 0);
        assert_eq!(e.ehash_outstanding(), minted_a + minted_b);
    }
    let wc = wallet_path("c");
    let refused = {
        let mut s = Session::open(&wc, Some(&api), None).unwrap();
        wallet::mint(&mut s, &net.miners[2].key, MintAmount::Sats(8))
    };
    assert!(refused.is_err(), "a mode A miner minted");

    // A sends B a token; B receives it.
    let token = {
        let mut s = Session::open(&wa, None, None).unwrap();
        wallet::send(&mut s, 1_000, None).unwrap()
    };
    let got = {
        let mut s = Session::open(&wb, None, None).unwrap();
        wallet::receive(&mut s, &token).unwrap()
    };
    assert_eq!(got, 1_000);
    // A token received twice is refused: its proofs are spent (11001).
    {
        let mut s = Session::open(&wb, None, None).unwrap();
        assert!(wallet::receive(&mut s, &token).is_err());
    }

    // Refusals, by raw request: a spent input (11001), outputs already signed
    // (10002, and nothing spent), a NUT-10 secret.
    {
        let mut s = Session::open(&wa, None, None).unwrap();
        let (ks, _) = s.active_keyset().unwrap();
        let ka: Vec<u64> = s
            .wallet
            .keyset_keys(&ks)
            .unwrap()
            .iter()
            .map(|k| k.0)
            .collect();
        s.wallet.proofs.sort_by_key(|p| p.amount);
        let p = s.wallet.proofs.remove(0);
        let q = s.wallet.proofs.pop().unwrap();
        s.save().unwrap();
        let outs = wallet::new_outputs(&[p.amount]).unwrap();
        let swap = format!("{api}/ehash/v1/swap");
        let (st, _) = post(
            &swap,
            &json!({ "inputs": [p], "outputs": blinded(&outs, &ks) }),
        );
        assert_eq!(st, 200);
        let outs2 = wallet::new_outputs(&[p.amount]).unwrap();
        let (st, v) = post(
            &swap,
            &json!({ "inputs": [p], "outputs": blinded(&outs2, &ks) }),
        );
        assert_eq!((st, v["code"].as_u64()), (400, Some(11001)), "{v}");
        // q's value, in the outputs the hub already signed and fresh ones for the rest.
        let mut again = blinded(&outs, &ks);
        if q.amount > p.amount {
            let rest = wallet::decompose(q.amount - p.amount, &ka, 64).unwrap();
            again.extend(blinded(&wallet::new_outputs(&rest).unwrap(), &ks));
        }
        let (st, v) = post(&swap, &json!({ "inputs": [q.clone()], "outputs": again }));
        assert_eq!((st, v["code"].as_u64()), (400, Some(10002)), "{v}");
        let y = hex::encode(q.y().unwrap());
        let (_, v) = post(&format!("{api}/ehash/v1/checkstate"), &json!({ "Ys": [y] }));
        assert_eq!(
            v["states"][0]["state"], "UNSPENT",
            "a refused swap spent its input: {v}"
        );
        s.wallet.proofs.push(q);
        s.save().unwrap();
        let r = s.wallet.proofs.pop().unwrap();
        let mut nut10 = serde_json::to_value(&r).unwrap();
        nut10["secret"] = json!(format!(
            "[\"P2PK\",{{\"nonce\":\"00\",\"data\":\"{}\"}}]",
            hex::encode(net.miners[0].key.pubkey().0)
        ));
        let outs3 = wallet::new_outputs(&[r.amount]).unwrap();
        let (st, v) = post(
            &swap,
            &json!({ "inputs": [nut10], "outputs": blinded(&outs3, &ks) }),
        );
        assert_eq!(st, 400, "a NUT-10 secret was taken: {v}");
        s.wallet.proofs.push(r);
        s.save().unwrap();
    }

    // A request whose answer was lost (the wallet stopped after the hub took it) is
    // finished by ehash-restore from the hub's NUT-09 restore.
    {
        let mut s = Session::open(&wa, None, None).unwrap();
        let (ks, keys) = s.active_keyset().unwrap();
        let p = s.wallet.proofs.pop().unwrap();
        let ka: Vec<u64> = keys.iter().map(|(a, _)| *a).collect();
        let outs = wallet::new_outputs(&wallet::decompose(p.amount, &ka, 64).unwrap()).unwrap();
        let body = json!({ "inputs": [p.clone()], "outputs": blinded(&outs, &ks) }).to_string();
        s.wallet.pending_swaps.push(wallet::PendingSwap {
            id: hex::encode(hubledger::sha256(body.as_bytes())),
            purpose: "split".into(),
            keyset_id: ks.clone(),
            inputs: vec![p.clone()],
            outputs: outs,
            body: body.clone(),
            created_ms: hubledger::util::now_ms(),
        });
        s.save().unwrap();
        let (st, _) = post(
            &format!("{api}/ehash/v1/swap"),
            &serde_json::from_str(&body).unwrap(),
        );
        assert_eq!(st, 200);
        drop(s);
        let mut s = Session::open(&wa, None, None).unwrap();
        let before = s.wallet.balance();
        let rep = wallet::restore(&mut s, None).unwrap();
        assert_eq!(rep.swaps_finished, 1, "{:?}", rep.left);
        assert_eq!(s.wallet.balance(), before + p.amount as u128);
        assert!(s.wallet.pending_swaps.is_empty());
    }

    // B redeems everything it holds; the hub pays it at its next distribution.
    let (addr, script) = redeem_address(1);
    let red = {
        let mut s = Session::open(&wb, None, None).unwrap();
        wallet::redeem(&mut s, &addr, None).unwrap()
    };
    assert_eq!(red.script, hex::encode(&script));
    wait_paid(&net, &script, red.sats, 3).await;
    // ehash-restore fills in the redemption's txid from the hub.
    {
        let mut s = Session::open(&wb, None, None).unwrap();
        let rep = wallet::restore(&mut s, None).unwrap();
        assert_eq!(rep.txids_found, 1, "{:?}", rep.left);
        // In display order, as every other txid the hub serves.
        let txid = s.wallet.redemptions[0].txid.clone().unwrap();
        assert!(
            net.chain
                .payments_to(&script)
                .iter()
                .any(|p| hubledger::btc::display_hex(&p.txid.0) == txid),
            "{txid}"
        );
    }
    let r: Value = ureq::get(&format!("{api}/ehash/redeem/{}", red.redeem_id))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(r["body"]["status"], "paid", "{r}");
    let txid = r["body"]["txid"].as_str().unwrap().to_string();
    assert!(
        net.chain
            .payments_to(&script)
            .iter()
            .any(|p| hubledger::btc::display_hex(&p.txid.0) == txid),
        "{txid}"
    );

    // The public lists add up, and every miner passes rules 1 to 5 and 12.
    let liab: Value = ureq::get(&format!("{api}/ehash/liabilities?hub={hub_hex}"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    assert!(liab["body"]["total_burned_sats"].as_u64().unwrap() >= red.sats);
    for (i, w) in [(0, Some(wa)), (1, Some(wb)), (2, None)] {
        let rep = audit(&net, i, w).await;
        assert!(
            rep.failed_rules().is_empty(),
            "miner {i}: {}",
            describe(&rep)
        );
        assert_eq!(
            rep.rules.get(&12),
            Some(&auditor::Status::Pass),
            "{}",
            describe(&rep)
        );
        assert_eq!(
            rep.rules.get(&5),
            Some(&auditor::Status::Pass),
            "{}",
            describe(&rep)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unminted_balance_is_paid_after_the_hold_and_the_cap_holds() {
    // A 17 s hold, and a cap of 1 sat.
    let mut c = cfg(0.0002, None);
    c.ehash.as_mut().unwrap().max_outstanding_sats = 1;
    let net = Devnet::start(c).await.expect("devnet starts");
    net.start_mining();
    let npub1 = net.miners[1].key.pubkey();
    assert!(
        net.wait_for(Duration::from_secs(240), |n| {
            n.hubs[0].engine.lock().unwrap().ehash_mintable(&npub1) >= 8
        })
        .await
    );
    // Past the cap: refused (11005).
    let (api, key) = (net.hubs[0].api_url.clone(), net.miners[1].key.clone());
    let w = wallet_path("cap");
    let err = blocking(move || {
        let mut s = Session::open(&w, Some(&api), None).unwrap();
        wallet::mint(&mut s, &key, MintAmount::Sats(8)).unwrap_err()
    })
    .await;
    let err = format!("{err:#}");
    assert!(err.contains("11005") || err.contains("cap"), "{err}");
    // The balances nobody minted are paid on chain once they have waited the hold.
    for i in [0usize, 1] {
        let script = net.miners[i].payout_script.clone();
        assert!(
            net.wait_for(Duration::from_secs(240), |n| !n
                .chain
                .payments_to(&script)
                .is_empty())
                .await,
            "mode B miner {i} was never paid after the hold"
        );
    }
    settle(&net).await;
    for i in 0..3 {
        let mut c = net.audit_config(&net.miners[i], 1);
        c.max_ehash_hold_days = None;
        let src = net.sources(0);
        let rep = blocking(move || auditor::audit(&c, &src)).await.unwrap();
        assert!(
            rep.failed_rules().is_empty(),
            "miner {i}: {}",
            describe(&rep)
        );
    }
}

/// Mine, mint (and redeem, for `redeem`) as an honest wallet does, and audit.
async fn caught(cheat: CheatFlags, rule: u8, redeem: bool) {
    let net = Devnet::start(cfg(1.0, Some(cheat.clone())))
        .await
        .expect("devnet starts");
    mine_balances(&net, 4_000).await;
    let wa = wallet_path("cheat");
    let mut wallet_file = None;
    if !cheat.ehash_refuse {
        // The hub signs with keys it does not publish under ehash_bad_sig, which the
        // wallet's own DLEQ check refuses: mint through the API without it then.
        let (api, key, w) = (
            net.hubs[0].api_url.clone(),
            net.miners[0].key.clone(),
            wa.clone(),
        );
        let r = blocking(move || {
            let mut s = Session::open(&w, Some(&api), None).unwrap();
            wallet::mint(&mut s, &key, MintAmount::All)
        })
        .await;
        if cheat.ehash_bad_sig {
            assert!(r.is_err(), "the wallet took signatures it cannot check");
        } else {
            r.unwrap();
        }
        if redeem {
            let (addr, script) = redeem_address(2);
            let w = wa.clone();
            let red = blocking(move || {
                let mut s = Session::open(&w, None, None).unwrap();
                wallet::redeem(&mut s, &addr, None).unwrap()
            })
            .await;
            // Paid (short), and past the grace: rule 12(d) reads the chain's own time,
            // its median time past, which runs some blocks behind.
            wait_paid(&net, &script, red.sats * 8 / 10, 15).await;
            wallet_file = Some(wa.clone());
        }
    }
    let rep = audit(&net, 0, wallet_file).await;
    assert!(
        rep.failed_rules().contains(&rule),
        "{cheat:?} not caught by rule {rule}: {}",
        describe(&rep)
    );
    // The mode A miner is paid as before. (Rule 12(c) reads the hub's whole mint,
    // so its audit catches a hidden issuance too.)
    let rep = audit(&net, 2, None).await;
    assert!(
        !rep.failed_rules().contains(&5),
        "mode A miner: {}",
        describe(&rep)
    );
    if cheat.ehash_hide_issuance {
        assert!(rep.failed_rules().contains(&12), "{}", describe(&rep));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_refusing_mints_fails_rule_5() {
    let c = CheatFlags {
        ehash_refuse: true,
        ..Default::default()
    };
    caught(c, 5, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signatures_under_unpublished_keys_fail_rule_12b() {
    let c = CheatFlags {
        ehash_bad_sig: true,
        ..Default::default()
    };
    caught(c, 12, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_issuance_fails_rule_12c() {
    let c = CheatFlags {
        ehash_hide_issuance: true,
        ..Default::default()
    };
    caught(c, 12, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_redemption_fails_rule_12d() {
    let c = CheatFlags {
        ehash_short_redeem: true,
        ..Default::default()
    };
    caught(c, 12, true).await;
}
