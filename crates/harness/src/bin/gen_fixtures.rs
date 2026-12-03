//! Regenerate `fixtures/v1/*.json` (Phase plan 1.1, 1.2, 2.2). Deterministic:
//! running it twice gives byte-identical files. `tools/pyledger` must reproduce
//! every hash, signature, score, payout, terms event, daily rate and upstream
//! obligation in them.
//!
//!   scripts/cargo.sh run -p harness --bin gen-fixtures -- fixtures/v1

use anyhow::Result;
use fed_sidecar::payout::fixture_cases;
use hubledger::due::{miner_due, weighted_donation_bps};
use hubledger::merkle;
use hubledger::scoring::ScoreLedger;
use hubledger::target::share_weight;
use hubledger::types::{
    LedgerLeaf, Path, Receipt, Rescale, SnapshotHeader, SNAPSHOT_V1, SNAPSHOT_V2,
};
use hubledger::{Key32, SigningKey};
use serde_json::{json, Value};

fn write(dir: &str, name: &str, v: &Value) -> Result<()> {
    let s = serde_json::to_string_pretty(v)? + "\n";
    std::fs::write(format!("{dir}/{name}"), s)?;
    println!("wrote {dir}/{name}");
    Ok(())
}

fn main() -> Result<()> {
    let dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "fixtures/v1".into());
    std::fs::create_dir_all(&dir)?;

    let hub = SigningKey::from_seed("fixture-hub");
    let miners: Vec<SigningKey> = (0..4)
        .map(|i| SigningKey::from_seed(&format!("fixture-miner-{i}")))
        .collect();
    let scripts: Vec<Vec<u8>> = (0..4u8)
        .map(|i| {
            let mut s = vec![0x00, 0x14];
            s.extend_from_slice(&hubledger::sha256(&[i])[..20]);
            s
        })
        .collect();

    // ---- scoring trace: 1,000 shares, alpha 0.97, rescale at 2^32 ----
    let alpha = (97u128 << 64) / 100;
    let mut ledger = ScoreLedger::new(alpha, 32);
    let compacts = [
        0x1f00ffffu32,
        0x1e7fffff,
        0x1e00ffff,
        0x1d7fffff,
        0x1f3fffff,
    ];
    let mut trace = Vec::new();
    let mut receipts_out = Vec::new();
    let mut snapshots_out = Vec::new();
    let mut rescale_out = Value::Null;
    let mut snapshot_seq = 0u32;
    for i in 0..1000u64 {
        let m = (i * 7 % 4) as usize;
        let compact = compacts[(i * 3 % 5) as usize];
        let w = share_weight(compact);
        let o = ledger.credit(miners[m].pubkey(), w);
        trace.push(json!({
            "miner": m,
            "local_target": compact,
            "weight": w,
            "d_fp_after": o.d_fp_after.to_string(),
            "credit": o.credit.to_string(),
            "stored_after": o.stored_after.to_string(),
            "total_after": o.total_after.to_string(),
            "scale_gen": o.scale_gen,
            "rescale_factor": o.rescale.map(|r| r.factor_fp.to_string()),
        }));
        if let (Some(r), Value::Null) = (o.rescale, &rescale_out) {
            let mut ev = Rescale {
                hub_npub: hub.pubkey(),
                path: Path::Federation,
                scale_gen_old: r.scale_gen_old,
                scale_gen_new: r.scale_gen_new,
                factor_fp: r.factor_fp,
                at_snapshot_seq: snapshot_seq + 1,
                sig: [0; 64],
            };
            ev.sign(&hub);
            rescale_out = json!({
                "fields": ev,
                "body_hex": hex::encode(ev.body_bytes()),
                "digest": hex::encode(ev.digest()),
                "sig": hex::encode(ev.sig),
            });
        }
        // 20 receipts from the first 20 shares.
        if i < 20 {
            let mut r = Receipt {
                hub_npub: hub.pubkey(),
                path: Path::Federation,
                miner_npub: miners[m].pubkey(),
                share_hash: Key32(hubledger::sha256d(&i.to_le_bytes())),
                local_target: compact,
                snapshot_seq,
                scale_gen: o.scale_gen,
                d_fp_after: o.d_fp_after,
                stored_score_after: o.stored_after,
                total_stored_after: o.total_after,
                unix_ms: 1_761_600_000_000 + i * 1000,
                sig: [0; 64],
            };
            r.sign(&hub);
            receipts_out.push(json!({
                "fields": r,
                "body_hex": hex::encode(r.body_bytes()),
                "digest": hex::encode(r.digest()),
                "sig": hex::encode(r.sig),
            }));
        }
        // Snapshots after shares 6, 13 and 19. The first is version 1, as
        // every snapshot was before amendment 15, so both layouts stay pinned;
        // the others are version 2 and commit each leaf's donation rate.
        if [6u64, 13, 19].contains(&i) {
            snapshot_seq += 1;
            let version = if snapshot_seq == 1 {
                SNAPSHOT_V1
            } else {
                SNAPSHOT_V2
            };
            let mut leaves: Vec<LedgerLeaf> = ledger
                .scores
                .iter()
                .map(|(k, s)| {
                    let idx = miners.iter().position(|m| m.pubkey() == *k).unwrap();
                    LedgerLeaf {
                        miner_npub: *k,
                        payout_script: if idx == 3 {
                            vec![]
                        } else {
                            scripts[idx].clone()
                        },
                        stored_score: s.0,
                        donation_bps: None,
                    }
                })
                .collect();
            // Rates by sorted position.
            leaves.sort_by(|a, b| a.miner_npub.cmp(&b.miner_npub));
            let rates: Vec<u16> = (0..leaves.len())
                .map(|j| [100u16, 0, 250, 100][j % 4])
                .collect();
            if version == SNAPSHOT_V2 {
                for (l, b) in leaves.iter_mut().zip(&rates) {
                    l.donation_bps = Some(*b);
                }
            }
            let (hashes, root) = merkle::build(&mut leaves);
            let bps: Vec<(u128, u16)> = leaves
                .iter()
                .zip(&rates)
                .map(|(l, b)| (l.stored_score, *b))
                .collect();
            let header = SnapshotHeader {
                hub_npub: hub.pubkey(),
                path: Path::Federation,
                snapshot_seq,
                scale_gen: ledger.scale_gen,
                d_at_snapshot: ledger.d_fp,
                total_stored: ledger.total_stored,
                leaf_count: leaves.len() as u32,
                tree_root: Key32(root),
                donation_bps_committed: weighted_donation_bps(bps.clone()),
                taken_at_ms: 1_761_600_000_000 + i * 1000 + 500,
                version,
            };
            let proofs: Vec<Value> = (0..leaves.len())
                .map(|j| json!(merkle::proof(&hashes, j)))
                .collect();
            let dues: Vec<Value> = leaves
                .iter()
                .zip(&bps)
                .map(|(l, (_, b))| {
                    let d = miner_due(312_499_999, l.stored_score, header.total_stored, *b, header.donation_bps_committed, 150);
                    json!({ "v_s": 312_499_999u64, "miner_bps": b, "fee_bps": 150, "gross": d.gross, "fee": d.fee, "net": d.net })
                })
                .collect();
            snapshots_out.push(json!({
                "leaves": leaves.iter().map(|l| json!({ "fields": l, "hex": hex::encode(l.to_bytes()), "hash": hex::encode(l.hash()) })).collect::<Vec<_>>(),
                "miner_bps": bps.iter().map(|b| b.1).collect::<Vec<_>>(),
                "tree_root": hex::encode(root),
                "proofs": proofs,
                "header": header,
                "header_hex": hex::encode(header.to_bytes()),
                "hub_ledger_root": hex::encode(header.hub_ledger_root()),
                "dues": dues,
            }));
        }
    }

    // ADR-006 §6: a miner that mines as its address is identified by the
    // tagged hash of the address's script. P2WPKH, P2WSH and P2TR.
    let address_scripts = [
        scripts[0].clone(),
        [&[0x00, 0x20][..], &hubledger::sha256(b"fixture-p2wsh")].concat(),
        [&[0x51, 0x20][..], &hubledger::sha256(b"fixture-p2tr")].concat(),
    ];
    let address_miners: Vec<Value> = address_scripts
        .iter()
        .map(|s| {
            json!({
                "script": hex::encode(s),
                "address": hubledger::btc::script_to_address(s, "signet").expect("segwit"),
                "miner_id": hubledger::keys::address_miner_id(s),
            })
        })
        .collect();
    let keys = json!({
        "hub": { "secret": hex::encode(hub.secret_bytes()), "pubkey": hub.pubkey(), "npub": hub.npub() },
        "miners": miners.iter().map(|m| json!({ "secret": hex::encode(m.secret_bytes()), "pubkey": m.pubkey(), "npub": m.npub() })).collect::<Vec<_>>(),
        "seed_rule": "secret = SHA256(seed), seeds 'fixture-hub' and 'fixture-miner-<i>'",
        "address_miners": address_miners,
        "address_miner_rule": "miner_id = TaggedHash(\"hashbridge/address-miner\", script); address on signet",
    });
    write(&dir, "keys.json", &keys)?;
    write(&dir, "receipts.json", &json!({ "receipts": receipts_out }))?;
    write(
        &dir,
        "snapshots.json",
        &json!({ "snapshots": snapshots_out }),
    )?;
    write(&dir, "rescale.json", &rescale_out)?;
    write(
        &dir,
        "scoring.json",
        &json!({
            "alpha_fp": alpha.to_string(),
            "rescale_log2_threshold": 32,
            "miners": miners.iter().map(|m| m.pubkey()).collect::<Vec<_>>(),
            "trace": trace,
            "final_scores": ledger.scores.iter().map(|(k, s)| json!([k, s.0.to_string()])).collect::<Vec<_>>(),
            "final_total": ledger.total_stored.to_string(),
            "final_d_fp": ledger.d_fp.to_string(),
            "compact": compact_vectors(),
        }),
    )?;

    // Segwit windows; then every script a share's miner address can be, legacy
    // ones sorted among bech32 by their base58 strings; then windows refused.
    let cases: Vec<Value> = fixture_cases(0x4842_5030, 100)
        .into_iter()
        .chain(fed_sidecar::payout::address_cases(0x4842_5033, 40))
        .chain(fed_sidecar::payout::refusal_cases())
        .map(|c| {
            let r = c.run();
            json!({ "input": c, "output": r })
        })
        .collect();
    write(
        &dir,
        "payout.json",
        &json!({ "seed": 0x4842_5030u64, "address_seed": 0x4842_5033u64, "cases": cases }),
    )?;

    // TDR 05: payee lists, the dust fold and the output cap, how a hub derives
    // its list from a snapshot, and which lists the node takes.
    let windows: Vec<Value> = fed_sidecar::payee::list_cases(0x4842_5031, 40)
        .into_iter()
        .chain(fed_sidecar::payee::address_list_cases(0x4842_5034, 20))
        .map(|c| {
            let r = c.run();
            json!({ "input": c, "output": r })
        })
        .collect();
    let checks: Vec<Value> = fed_sidecar::payee::check_cases()
        .into_iter()
        .map(|c| {
            let output = match c.run() {
                Ok(()) => json!({ "ok": true }),
                Err(e) => json!({ "error": e.to_string() }),
            };
            json!({ "input": c, "output": output })
        })
        .collect();
    let derive: Vec<Value> = fed_sidecar::payee::derive_cases(0x4842_5032, 60)
        .into_iter()
        .map(|c| {
            let list = fed_sidecar::payee::derive_list(
                &c.leaves,
                c.total,
                c.fee_bps,
                Some(&c.project_script),
                c.max_payees,
            );
            let output = match list {
                Ok(list) => json!({
                    "list": list,
                    "payee_root": hex::encode(fed_sidecar::payee::payee_root(&list)),
                }),
                Err(e) => json!({ "error": e.to_string() }),
            };
            json!({ "input": c, "output": output })
        })
        .collect();
    write(
        &dir,
        "payout-lists.json",
        &json!({
            "seeds": [0x4842_5031u64, 0x4842_5032u64, 0x4842_5034u64],
            "windows": windows,
            "derive": derive,
            "checks": checks,
        }),
    )?;

    write(&dir, "upstream-fpps.json", &upstream_fpps(&hub, &miners))?;
    write(&dir, "split-auto.json", &split_auto(&hub))?;
    write(&dir, "key-rotation.json", &key_rotation())?;
    write(&dir, "network-params.json", &network_params())?;
    Ok(())
}

/// TDR 06 §5.6 and §5.7 (method `hb-fpps-1`): a chain over six UTC days,
/// the rates its days take (the first day without blocks, a day after a gap,
/// a retarget day, a day without blocks, a day not final yet), a terms chain
/// of three versions and a late one, and the obligations of three miners'
/// receipts across the days and versions.
/// Kind 1382: a chain of two rotations, which key signs which snapshot, and chains
/// every implementation must refuse.
/// `from_compact` and the share weight at the edges of the compact encoding: a
/// zero mantissa at every exponent, negative targets, mantissas pushed to and past
/// 256 bits, exponents below three, and the targets in use.
fn compact_vectors() -> Vec<Value> {
    let mut bits = vec![
        0x0000_0000u32,
        0x0100_0000,
        0x0112_3456,
        0x0212_3456,
        0x0312_3456,
        0x0412_3456,
        0x0180_0001,
        0x0480_0001,
        0x2080_0000,
        0x1d00_ffff,
        0x1b38_4bd7,
        0x1e03_77ae,
        0x207f_ffff,
        0x2100_ffff,
        0x2101_0000,
        0x2200_0001,
        0x2200_00ff,
        0x2200_0100,
        0x2200_ffff,
        0x2300_0001,
        0x2300_0000,
        0x2200_0000,
        0x2400_0000,
        0xff00_0000,
        0xff7f_ffff,
        0xff80_0000,
    ];
    bits.extend((0..=0x24u32).map(|e| (e << 24) | 0x7f_ffff));
    bits.into_iter()
        .map(|b| {
            let mut target = [0u8; 32];
            hubledger::target::from_compact(b).to_big_endian(&mut target);
            json!({
                "bits": b,
                "target": hex::encode(target),
                "weight": share_weight(b),
            })
        })
        .collect()
}

/// A parameter file and the federation's id. The id leaves its seeds out.
fn network_params() -> Value {
    let params = fed_sidecar::network::NetworkParams::parse(
        r#"
        schema = 1
        chain = "testnet4"
        share_interval_secs = 10
        asert_halflife_secs = 600
        window_shares = 120960
        maturity_skip = 6048
        uncle_depth = 3
        max_payees = 256
        max_outputs = 500
        dust_sats = 546
        floor_bits = "1b384bd7"
        genesis_time = 1792472400
        genesis_share_hash = "5eed11544b09db64134a92f5fc53c5f63198274bfad8537d581d9303921a1184"
        seeds = ["/dns4/seed.example/tcp/6884"]
        "#,
    )
    .expect("the fixture's parameter file");
    serde_json::json!({
        "params": params,
        "federation_id": params.federation_id(),
    })
}

fn key_rotation() -> Value {
    use hubledger::keyrot::{confirmation_event, rotation_event, HubKeys};
    use hubledger::types::Path;
    let (a, b, c) = (
        SigningKey::from_seed("fixture-rotation-a"),
        SigningKey::from_seed("fixture-rotation-b"),
        SigningKey::from_seed("fixture-rotation-c"),
    );
    let mallory = SigningKey::from_seed("fixture-rotation-mallory");
    let t = 1_800_000_000;
    let link = |old: &SigningKey, new: &SigningKey, eff: [u32; 2]| {
        let r = rotation_event(old, &new.pubkey(), eff, "signet", t);
        let c = confirmation_event(new, &r, t + 1);
        (r, c)
    };
    let pair_json = |p: &(hubledger::nostr::Event, hubledger::nostr::Event)| json!({ "rotation": p.0, "confirmation": p.1 });
    let chain = vec![link(&a, &b, [10, 4]), link(&b, &c, [20, 9])];
    let keys = HubKeys::from_pairs(&a.pubkey(), &chain).unwrap();
    let mut key_at = Vec::new();
    for (path, seqs) in [
        (Path::Federation, [0u32, 9, 10, 19, 20, 1000]),
        (Path::Upstream, [0, 3, 4, 8, 9, 1000]),
    ] {
        for seq in seqs {
            key_at.push(json!({
                "path": path.as_str(),
                "seq": seq,
                "key": keys.key_at(path, seq).hex(),
            }));
        }
    }
    let unconfirmed = {
        let r = rotation_event(&a, &b.pubkey(), [10, 4], "signet", t);
        (r.clone(), confirmation_event(&mallory, &r, t + 1))
    };
    let other_event = {
        let r = rotation_event(&a, &b.pubkey(), [10, 4], "signet", t);
        let other = rotation_event(&a, &b.pubkey(), [11, 4], "signet", t);
        (r, confirmation_event(&b, &other, t + 1))
    };
    let tampered = {
        let (mut r, c) = link(&a, &b, [10, 4]);
        r.tags[1][1] = "0".into();
        (r, c)
    };
    let refused: Vec<(
        &str,
        Vec<(hubledger::nostr::Event, hubledger::nostr::Event)>,
    )> = vec![
        ("confirmed by another key", vec![unconfirmed]),
        ("the confirmation names another event", vec![other_event]),
        ("a tampered rotation", vec![tampered]),
        (
            "rotated by a key already rotated out",
            vec![link(&a, &b, [10, 4]), link(&a, &c, [20, 9])],
        ),
        (
            "takes effect before the last",
            vec![link(&a, &b, [10, 4]), link(&b, &c, [5, 9])],
        ),
        (
            "a key comes back",
            vec![link(&a, &b, [10, 4]), link(&b, &a, [20, 9])],
        ),
    ];
    let refused: Vec<Value> = refused
        .iter()
        .map(|(why, pairs)| {
            assert!(HubKeys::from_pairs(&a.pubkey(), pairs).is_err(), "{why}");
            json!({ "why": why, "chain": pairs.iter().map(pair_json).collect::<Vec<_>>() })
        })
        .collect();
    json!({
        "keys": { "a": a.pubkey().hex(), "b": b.pubkey().hex(), "c": c.pubkey().hex(), "stranger": mallory.pubkey().hex() },
        "chain": chain.iter().map(pair_json).collect::<Vec<_>>(),
        "current": keys.current().hex(),
        "key_at": key_at,
        "refused": refused,
    })
}

fn upstream_fpps(hub: &SigningKey, miners: &[SigningKey]) -> Value {
    use hubledger::fpps::{self as hf, MemChain, PoolTerms, Terms, DAY_S};
    const D: u64 = 20_400;
    const SUB: u64 = 312_500_000;
    let (easy, hard) = (0x1703_a30cu32, 0x1703_4219u32);
    let at = |day: u64, s: u64| (day * DAY_S + s) as u32;
    let fee = |i: u64| 1_000_000 + (i * 7_919) % 50_000;
    let mut b = Vec::new();
    let mut push = |day: u64, n: u64, bits: &dyn Fn(u64) -> u32| {
        for i in 0..n {
            b.push((at(day, 300 + i * 600), bits(i), SUB, fee(day * 1_000 + i)));
        }
    };
    push(D - 1, 144, &|_| easy);
    // D: no blocks (the first day). D+1 follows a day-long gap.
    push(D + 1, 144, &|_| easy);
    // D+2 retargets at noon.
    push(D + 2, 144, &|i| if i < 72 { easy } else { hard });
    // D+3: no blocks.
    push(D + 4, 144, &|_| hard);
    // D+5: the morning only, so it is not final.
    push(D + 5, 30, &|_| hard);
    let mut chain = MemChain::from_times(&b);
    let mut memo = std::collections::BTreeMap::new();
    let rates: Vec<Value> = (D..=D + 5)
        .map(|d| json!({ "day": d, "rate": hf::rate_for(&mut chain, d, D, &mut memo).expect("chain") }))
        .collect();

    // Terms: version 1 in force at once, 2 and 3 a day after publication,
    // and a version 2 that took effect an hour after it.
    let pools = |fee: u16| {
        vec![PoolTerms {
            name: "pool.example".into(),
            mining_url: "pool.example:33333".into(),
            jds_url: "pool.example:33334".into(),
            authority_pubkey: "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72".into(),
            user_identity: "hub1".into(),
            scheme: "fpps".into(),
            pool_fee_bps: fee,
            protocol: None,
        }]
    };
    let terms = |seq: u32,
                 prev: Option<&hubledger::nostr::Event>,
                 eff: u64,
                 fee: u16,
                 hub_fee: u16| Terms {
        seq,
        prev: prev.map(|e| e.id.clone()),
        effective_from: eff,
        pools: pools(fee),
        arrangements: vec![1],
        hub_fee_bps: hub_fee,
        donation_bps: 100,
        settle_days: 1,
        fpps_method: hf::METHOD.into(),
        payout_address: "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7".into(),
        split: None,
    };
    let t1 = D * DAY_S + 3_600;
    let v1 = terms(1, None, t1, 200, 100).to_event(hub, t1, "signet");
    let c2 = t1 + 7_200;
    let v2 = terms(2, Some(&v1), c2 + hf::TERMS_DELAY_S, 250, 150).to_event(hub, c2, "signet");
    let c3 = (D + 2) * DAY_S + 100;
    let v3 =
        terms(3, Some(&v2), c3 + hf::TERMS_DELAY_S + 600, 300, 150).to_event(hub, c3, "signet");
    let late = terms(2, Some(&v1), c2 + 3_600, 250, 150).to_event(hub, c2, "signet");
    let events = vec![v1.clone(), v2.clone(), v3.clone()];
    let (versions, problems) = hf::check_terms_chain(&hub.pubkey(), &events);
    assert!(problems.is_empty(), "{problems:?}");
    let (_, late_problems) = hf::check_terms_chain(&hub.pubkey(), &[v1.clone(), late.clone()]);
    assert!(!late_problems.is_empty());

    // SV1 terms chain (`protocol: "sv1"`, empty `jds_url`/`authority_pubkey`) and invalid cases.
    let sv1_terms_pools =
        |seq: u32, prev: Option<&hubledger::nostr::Event>, eff: u64, pools: Vec<PoolTerms>| Terms {
            seq,
            prev: prev.map(|e| e.id.clone()),
            effective_from: eff,
            pools,
            arrangements: vec![1],
            hub_fee_bps: 100,
            donation_bps: 100,
            settle_days: 1,
            fpps_method: hf::METHOD.into(),
            payout_address: "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7".into(),
            split: None,
        };
    let sv1_pool = |fee: u16| PoolTerms {
        name: "sv1.example".into(),
        mining_url: "sv1.example:3333".into(),
        jds_url: String::new(),
        authority_pubkey: String::new(),
        user_identity: "hub1".into(),
        scheme: "fpps".into(),
        pool_fee_bps: fee,
        protocol: Some("sv1".into()),
    };
    let sv1_v1 = sv1_terms_pools(1, None, t1, vec![sv1_pool(200)]).to_event(hub, t1, "signet");
    let sv1_v2 = sv1_terms_pools(
        2,
        Some(&sv1_v1),
        c2 + hf::TERMS_DELAY_S,
        vec![sv1_pool(250)],
    )
    .to_event(hub, c2, "signet");
    let sv1_events = vec![sv1_v1, sv1_v2];
    let (sv1_versions, sv1_problems) = hf::check_terms_chain(&hub.pubkey(), &sv1_events);
    assert!(sv1_problems.is_empty(), "{sv1_problems:?}");
    assert_eq!(sv1_versions.len(), 2);

    let sv1_invalid_cases: [(&str, Vec<PoolTerms>); 9] = [
        (
            "sv1_with_jds_url",
            vec![PoolTerms {
                jds_url: "sv1.example:3334".into(),
                ..sv1_pool(200)
            }],
        ),
        (
            "sv2_without_authority_pubkey",
            vec![PoolTerms {
                name: "pool.example".into(),
                mining_url: "pool.example:33333".into(),
                jds_url: "pool.example:33334".into(),
                authority_pubkey: String::new(),
                user_identity: "hub1".into(),
                scheme: "fpps".into(),
                pool_fee_bps: 200,
                protocol: Some("sv2".into()),
            }],
        ),
        (
            "unknown_protocol",
            vec![PoolTerms {
                protocol: Some("sv3".into()),
                ..sv1_pool(200)
            }],
        ),
        (
            "empty_mining_url",
            vec![PoolTerms {
                mining_url: String::new(),
                ..sv1_pool(200)
            }],
        ),
        (
            "empty_user_identity",
            vec![PoolTerms {
                user_identity: String::new(),
                ..sv1_pool(200)
            }],
        ),
        (
            "fee_above_10000",
            vec![PoolTerms {
                pool_fee_bps: 10_001,
                ..sv1_pool(200)
            }],
        ),
        (
            "primary_non_fpps",
            vec![PoolTerms {
                scheme: "pps".into(),
                ..sv1_pool(200)
            }],
        ),
        (
            "backup_non_fpps",
            vec![
                sv1_pool(200),
                PoolTerms {
                    name: "backup.example".into(),
                    scheme: "pps".into(),
                    ..sv1_pool(200)
                },
            ],
        ),
        (
            "invalid_pool_name",
            vec![PoolTerms {
                name: "bad pool/ñ".into(),
                ..sv1_pool(200)
            }],
        ),
    ];
    let sv1_invalid: Vec<Value> = sv1_invalid_cases
        .into_iter()
        .map(|(case, pools)| {
            let ev = sv1_terms_pools(1, None, t1, pools).to_event(hub, t1, "signet");
            let (_, probs) = hf::check_terms_chain(&hub.pubkey(), std::slice::from_ref(&ev));
            assert!(!probs.is_empty(), "expected problem for {case}");
            if case == "primary_non_fpps" {
                assert_eq!(probs, vec![(1, "names no FPPS pool".into())]);
            }
            json!({
                "case": case,
                "event": ev,
                "problems": probs.iter().map(|p| json!({ "seq": p.0, "why": p.1 })).collect::<Vec<_>>(),
            })
        })
        .collect();

    // Receipts: local targets 2^8, 2^16 and 2^24 times the block target's,
    // through the days and versions; one before version 1.
    let targets = [0x1803_4219u32, 0x1903_4219, 0x1a03_4219, 0x1903_a30c];
    let rates_bps = [100u16, 0, 250];
    let mut receipts = Vec::new();
    let mut ms = t1 * 1000 - 5_000;
    let mut k = 0u64;
    while ms < (D + 5) * DAY_S * 1000 {
        let m = (k % 3) as usize;
        receipts.push((m, ms, targets[(k * 7 % 4) as usize]));
        k += 1;
        ms += 2_345_678 + (k * 104_729) % 1_000_000;
    }
    let mut rows = Vec::new();
    let mut early = 0;
    for (m, key) in miners.iter().take(3).enumerate() {
        let mine: Vec<(u64, u32)> = receipts
            .iter()
            .filter(|r| r.0 == m)
            .map(|r| (r.1, r.2))
            .collect();
        let (groups, e) = hf::group_work(mine, &versions);
        early += e;
        for ((day, seq), (work, n)) in groups {
            let v = &versions[seq as usize - 1].terms;
            let Some(rate) = memo.get(&day) else {
                continue; // not final
            };
            let o = hf::day_obligation(work, rate, v, rates_bps[m]);
            rows.push(json!({
                "day": day,
                "miner": key.pubkey(),
                "terms_seq": seq,
                "work": work.to_string(),
                "receipts": n,
                "donation_bps": rates_bps[m],
                "obligation": o,
            }));
        }
    }
    assert_eq!(early, 1);
    let values: Vec<Value> = [
        (0u128, 0x1d00_ffffu32, SUB, 0u16),
        (65_536, 0x1d00_ffff, SUB, 0),
        (65_536, 0x1d00_ffff, SUB, 200),
        (1 << 80, hard, 330_123_456, 250),
        (u128::MAX >> 1, hard, 5_000_000_000, 9_999),
        (u128::MAX, 0x207f_ffff, u64::MAX, 0),
        (12_345_678_901, 0x1d00_ffff, SUB, 10_000),
    ]
    .iter()
    .map(|&(w, bits, r, fee)| {
        json!({ "work": w.to_string(), "bits": bits, "reward_sats": r, "pool_fee_bps": fee,
                "value": hf::fpps_value(w, bits, r, fee) })
    })
    .collect();
    json!({
        "method": hf::METHOD,
        "rules": {
            "day": "[day * 86400, (day + 1) * 86400), UTC",
            "blocks": "header time in the day, among heights from the first whose median time past >= start - 7200 to the first whose median time past >= end (the day is final once that one exists)",
            "rate": "R = floor(sum(subsidy + totalfee) / n); T = the hardest block's bits",
            "no_blocks": "the previous day's R and T (source previous); on the first day, the newest block whose header time is before the day's end (source tip)",
            "first_day": "the UTC day terms version 1 takes effect",
            "value": "V = floor(W * T * R * (10^4 - pool_fee_bps) / (2^16 * T_1 * 10^4))",
            "obligation": "miner_due(V, 1, 1, donation_bps, 0, hub_fee_bps): donation V - gross, fee, net",
            "terms": "version 1 effective no sooner than published, later versions no sooner than 86400 s after; receipts valued under the latest version with effective_from <= unix_ms / 1000",
        },
        "chain": chain.blocks,
        "first_day": D,
        "rates": rates,
        "terms": {
            "hub": hub.pubkey(),
            "events": events,
            "late": { "events": [v1, late], "problems": late_problems.iter().map(|p| json!({ "seq": p.0, "why": p.1 })).collect::<Vec<_>>() },
            "sv1": { "events": sv1_events, "invalid": sv1_invalid },
        },
        "receipts": receipts.iter().map(|r| json!({ "miner": miners[r.0].pubkey(), "unix_ms": r.1, "local_target": r.2 })).collect::<Vec<_>>(),
        "early_receipts": early,
        "obligations": rows,
        "values": values,
    })
}

/// TDR 06 §5.4 (method `hb-auto-1`): a share chain over eight UTC days and
/// the `split=auto` fraction each day takes from the day before: a day with
/// no shares (the floor), a mid-range day (ADR-006's 1 EH/s on a 1 ZH/s
/// network), a day whose Bitcoin target retargets at noon while the share
/// target drifts, a day with one share carrying a regtest's Bitcoin bits
/// (left out of the mean), a day far below the floor with a share dated in
/// the next day but below its range (counted nowhere), a day with a gap, a
/// day whose every share carries a regtest's bits (all kept: clamped at 1),
/// and a day not final; the share ratios, the Bitcoin-target filter at its
/// edges, the integer rounding at the boundaries, and the terms that carry
/// the parameters.
fn split_auto(hub: &SigningKey) -> Value {
    use hubledger::fpps::{self as hf, PoolTerms, Terms};
    use hubledger::split_auto::{self as sa, AutoParams, MemShares, ShareFacts, SplitTerms, U512};
    use hubledger::target::{target_from_difficulty, to_compact};
    const D: u64 = 20_500;
    const REGTEST: u32 = 0x207f_ffff;
    let day = |d: u64, s: u64| d * sa::DAY_S + s;
    let c = |d: f64| to_compact(target_from_difficulty(d));
    // A 1 ZH/s network and 10-second shares at 1 EH/s.
    let (btc, btc_hard) = (c(1.397e14), c(1.397e14 * 1.05));
    let share = |ehs: f64| c(ehs * 1e18 * 10.0 / 4_294_967_296.0);
    let mut list: Vec<(u32, u32, u32)> = Vec::new();
    let mut push = |t: u64, bits: u32, btc_bits: u32| list.push((t as u32, bits, btc_bits));
    // D: from 06:00, a share every 120 s.
    let mut t = day(D, 21_600);
    while t < day(D + 1, 0) {
        push(t, share(1.0), btc);
        t += 120;
    }
    // D + 1: every 60 s; the Bitcoin target 5% harder from noon, the share
    // target drifting up 0.03% a share.
    let mut d_share = 1.0;
    while t < day(D + 2, 0) {
        let b = if t < day(D + 1, 43_200) {
            btc
        } else {
            btc_hard
        };
        push(t, share(d_share), b);
        d_share *= 1.0003;
        t += 60;
    }
    // D + 2: every 120 s, one share at 15:00 with a regtest's Bitcoin bits.
    while t < day(D + 3, 0) {
        let b = if t == day(D + 2, 54_000) {
            REGTEST
        } else {
            btc_hard
        };
        push(t, share(d_share), b);
        t += 120;
    }
    // D + 3: a federation of 10 PH/s, far below the floor. At 21:00 a share
    // three hours ahead, dated D + 4 but below D + 4's range: it counts in
    // no day.
    while t < day(D + 4, 0) {
        if t == day(D + 3, 75_600) {
            push(day(D + 4, 60), share(0.01), btc_hard);
        }
        push(t, share(0.01), btc_hard);
        t += 120;
    }
    // D + 4: to 02:00, then nothing to 20:00.
    while t < day(D + 5, 0) {
        if (day(D + 4, 7_200)..day(D + 4, 72_000)).contains(&t) {
            t = day(D + 4, 72_000);
        }
        push(t, share(0.5), btc_hard);
        t += 120;
    }
    // D + 5: every share with a regtest's bits, as on a regtest devnet.
    while t < day(D + 6, 0) {
        push(t, share(0.5), REGTEST);
        t += 120;
    }
    // D + 6: to 12:00, so the day is not final.
    while t < day(D + 6, 43_200) {
        push(t, share(0.5), btc_hard);
        t += 120;
    }
    let mut chain = MemShares::from_list(&list);
    let a = AutoParams {
        share_interval_s: 10,
        target_blocks_per_month: 10,
        floor_bps: 1_000,
    };
    let b = AutoParams {
        share_interval_s: 30,
        target_blocks_per_month: 3,
        floor_bps: 0,
    };
    let mut days = Vec::new();
    for (p, ts) in [(a, (D - 1)..=(D + 7)), (b, (D + 1)..=(D + 6))] {
        for t in ts {
            let v = sa::compute(&mut chain, t, &p).expect("the chain reads");
            days.push(json!({ "day": t, "params": p, "value": v }));
        }
    }
    let all = chain.shares.clone();
    let mut value = |t: u64| sa::compute(&mut chain, t, &a).unwrap();
    let kinds = |f: Option<u16>| f.map(|f| (f == a.floor_bps, f == 10_000));
    let a_days: Vec<Option<u16>> = ((D - 1)..=(D + 7))
        .map(|t| value(t).map(|v| v.f_bps))
        .collect();
    assert!(
        a_days.iter().any(|f| kinds(*f) == Some((true, false))),
        "a floor day"
    );
    assert!(
        a_days.iter().any(|f| kinds(*f) == Some((false, true))),
        "a clamped day"
    );
    assert!(
        a_days.iter().any(|f| kinds(*f) == Some((false, false))),
        "a mid-range day"
    );
    assert_eq!(a_days.last(), Some(&None), "a day not final");
    let cheap = value(D + 3).unwrap();
    assert_eq!(cheap.left_out, 1, "the regtest-bits share is left out");
    assert!(cheap.f_bps < 10_000);
    let regtest = value(D + 6).unwrap();
    assert_eq!(
        (regtest.left_out, regtest.f_bps),
        (0, 10_000),
        "all regtest: all kept"
    );
    // The share three hours ahead is in D + 3's range but not dated in it,
    // and dated in D + 4 but below its range.
    let ahead = day(D + 4, 60) as u32;
    let next = value(D + 5).unwrap();
    assert!(
        !all[next.lo as usize..=next.hi as usize]
            .iter()
            .any(|s| s.time == ahead),
        "counted nowhere"
    );

    // The Bitcoin-target filter: a regtest share among honest ones, a day of
    // regtest shares, targets at exactly 4x above and below the median (kept)
    // and just past it (left out), and an even count (the upper middle
    // median).
    let fs = |btcs: &[u32]| -> Vec<ShareFacts> {
        btcs.iter()
            .enumerate()
            .map(|(i, &b)| ShareFacts {
                height: i as u32,
                time: 0,
                bits: share(1.0),
                btc_bits: b,
            })
            .collect()
    };
    let (base, four, quarter) = (0x1803_0000u32, 0x180c_0000u32, 0x1800_c000u32);
    assert_eq!(
        hubledger::target::from_compact(four),
        hubledger::target::from_compact(base) * 4
    );
    assert_eq!(
        hubledger::target::from_compact(quarter) * 4,
        hubledger::target::from_compact(base)
    );
    let filters: Vec<Value> = [
        [vec![btc; 9], vec![REGTEST]].concat(),
        vec![REGTEST; 5],
        [vec![base; 5], vec![four, quarter]].concat(),
        [vec![base; 5], vec![four, quarter, 0x180c_0001, 0x1800_bfff]].concat(),
        vec![base, base, 0x1703_0000, 0x1703_0000],
    ]
    .iter()
    .map(|btcs| {
        let shares = fs(btcs);
        let (kept, left_out) = sa::kept_shares(&shares);
        let mean = sa::mean_q64(&kept);
        json!({
            "shares": shares.iter().map(|s| json!({ "bits": s.bits, "btc_bits": s.btc_bits })).collect::<Vec<_>>(),
            "left_out": left_out,
            "mean_q64": mean.map(|m| m.to_string()),
            "f_bps": sa::f_bps(&a, mean),
        })
    })
    .collect();

    // The ratios: exact powers of two, a floor, a zero share target, a
    // Bitcoin target far above the share target.
    let ratios: Vec<Value> = [
        (0x2000_ffffu32, 0x2100_ffffu32),
        (0x1703_4219, 0x1b0f_ffff),
        (btc, share(1.0)),
        (0x1d00_ffff, 0x1d00_fffe),
        (0x0300_0001, 0),
        (0x207f_ffff, 0x0300_0001),
    ]
    .iter()
    .map(
        |&(b, s)| json!({ "btc_bits": b, "bits": s, "ratio_q64": sa::ratio_q64(b, s).to_string() }),
    )
    .collect();

    // The rounding: means at and one below each boundary `k` (the least
    // mean giving raw >= k), the floor's and the clamp's, with intervals that
    // do not divide 30 days evenly; no shares; a mean past 2^256.
    let mut fractions = Vec::new();
    let params = [
        a,
        b,
        AutoParams {
            share_interval_s: 7,
            target_blocks_per_month: 13,
            floor_bps: 2_500,
        },
    ];
    for p in params {
        for k in [1u64, 999, 1_000, 2_500, 4_321, 9_999, 10_000, 10_001] {
            let den = U512::from(sa::PERIOD_S) * U512::from(10_000u64);
            let num = (U512::from(k)
                * U512::from(p.share_interval_s)
                * U512::from(p.target_blocks_per_month))
                << 64;
            let m = (num + den - U512::one()) / den;
            for mean in [m, m - U512::one()] {
                assert_eq!(sa::raw_bps(&p, mean) >= k, mean == m);
                fractions.push(json!({
                    "params": p,
                    "mean_q64": mean.to_string(),
                    "raw_bps": sa::raw_bps(&p, mean),
                    "f_bps": sa::f_bps(&p, Some(mean)),
                    "expected_milli": sa::expected_milli(&p, mean),
                }));
            }
        }
        fractions.push(json!({ "params": p, "mean_q64": null, "f_bps": sa::f_bps(&p, None) }));
        let huge = U512::one() << 300;
        fractions.push(json!({
            "params": p,
            "mean_q64": huge.to_string(),
            "raw_bps": sa::raw_bps(&p, huge),
            "f_bps": sa::f_bps(&p, Some(huge)),
            "expected_milli": sa::expected_milli(&p, huge),
        }));
    }

    // The terms carry the parameters: version 1 in force from 01:00 on D
    // (its first day uses it), version 2 (target 20) published on D + 1 and
    // in force a day later, from 00:01:40 on D + 2, so D + 3 is its first
    // day; a version with unusable split terms, and one with none.
    let split = |target: u32, floor: u16| SplitTerms {
        default: "auto".into(),
        share_interval_s: 10,
        target_blocks_per_month: target,
        floor_bps: floor,
    };
    let terms =
        |seq: u32, prev: Option<&hubledger::nostr::Event>, eff: u64, s: Option<SplitTerms>| Terms {
            seq,
            prev: prev.map(|e| e.id.clone()),
            effective_from: eff,
            pools: vec![PoolTerms {
                name: "pool.example".into(),
                mining_url: "pool.example:33333".into(),
                jds_url: "pool.example:33334".into(),
                authority_pubkey: "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72".into(),
                user_identity: "hub1".into(),
                scheme: "fpps".into(),
                pool_fee_bps: 200,
                protocol: None,
            }],
            arrangements: vec![1],
            hub_fee_bps: 100,
            donation_bps: 100,
            settle_days: 1,
            fpps_method: hf::METHOD.into(),
            payout_address: "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7".into(),
            split: s,
        };
    let t1 = day(D, 3_600);
    let v1 = terms(1, None, t1, Some(split(10, 1_000))).to_event(hub, t1, "signet");
    let c2 = day(D + 1, 100);
    let v2 = terms(2, Some(&v1), c2 + hf::TERMS_DELAY_S, Some(split(20, 1_000)))
        .to_event(hub, c2, "signet");
    let events = vec![v1.clone(), v2.clone()];
    let (versions, problems) = hf::check_terms_chain(&hub.pubkey(), &events);
    assert!(problems.is_empty(), "{problems:?}");
    let bad = terms(1, None, t1, Some(split(10, 10_001))).to_event(hub, t1, "signet");
    let (_, bad_problems) = hf::check_terms_chain(&hub.pubkey(), std::slice::from_ref(&bad));
    assert_eq!(bad_problems.len(), 1);
    let legacy = terms(1, None, t1, None).to_event(hub, t1, "signet");
    let (legacy_versions, _) = hf::check_terms_chain(&hub.pubkey(), std::slice::from_ref(&legacy));
    let by_day: Vec<Value> = ((D - 1)..=(D + 4))
        .map(|d| {
            let got = sa::params_for_day(&versions, d);
            json!({ "day": d, "terms_seq": got.map(|g| g.0), "params": got.map(|g| g.1) })
        })
        .collect();
    assert!(sa::params_for_day(&legacy_versions, D + 1).is_none());

    json!({
        "method": sa::METHOD,
        "rules": {
            "day": "[day * 86400, (day + 1) * 86400), UTC; a share is dated by its own time",
            "mtp": "the share chain's median time past at height h: the median (sorted, index len / 2) of the share times of heights max(0, h - 10) ..= h",
            "range": "a day's shares: those dated in it, among heights from the first whose median time past >= start - 7200 to the first (hi) whose median time past >= end",
            "kept": "the day's shares whose Bitcoin target T satisfies T <= 4 * M and 4 * T >= M, M the median Bitcoin target of the day's shares (sorted, index len / 2); the others are left out of the mean",
            "final": "a day is final once the share chain's tip is at least hi + 10",
            "ratio": "r = floor(T_btc * 2^64 / max(T_share, 1)), the targets from compact bits",
            "mean": "m = floor(sum(r) / n) over the kept shares",
            "fraction": "raw = floor(2592000 * m * 10^4 / (share_interval_s * target_blocks_per_month * 2^64)); f_bps = clamp(raw, floor_bps, 10^4); no shares: floor_bps; upstream_bps = 10^4 - f_bps",
            "expected": "expected_milli = floor(2592000 * m * 1000 / (share_interval_s * 2^64)), saturated at 2^64 - 1, as raw is",
            "day_t": "day t routes by day t - 1's shares, under the split terms in force at day t's start, or version 1's on the day it takes effect",
        },
        "chain": chain.shares,
        "days": days,
        "ratios": ratios,
        "filters": { "params": a, "cases": filters },
        "fractions": fractions,
        "terms": {
            "hub": hub.pubkey(),
            "events": events,
            "params_for_day": by_day,
            "bad": { "event": bad, "problems": bad_problems.iter().map(|p| json!({ "seq": p.0, "why": p.1 })).collect::<Vec<_>>() },
            "legacy": legacy,
        },
    })
}
