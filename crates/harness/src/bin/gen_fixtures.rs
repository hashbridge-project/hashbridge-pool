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
                clock: None,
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
            "work_v2":work_vectors(),
            "work_v2_production": production_work_vectors(),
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
        .chain(fed_sidecar::payee::fallback_cap_cases())
        // Ruleset 2 (amendment 61). Those above are ruleset 1's, and stay.
        .chain(fed_sidecar::payee::ruleset_2_cases(0x4842_5035, 20))
        .map(|c| {
            let r = c.run();
            json!({ "input": c, "output": r })
        })
        .collect();
    let checks: Vec<Value> = fed_sidecar::payee::check_cases()
        .into_iter()
        .chain(fed_sidecar::payee::ruleset_2_checks())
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
        .chain(fed_sidecar::payee::ruleset_2_derive_cases(0x4842_5036, 20))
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
    // What a window gives one hub, down to nothing for the 501st (B1).
    let attributions: Vec<Value> = fed_sidecar::payee::attribution_cases()
        .into_iter()
        .map(|c| {
            let r = c.run().expect("the fixture's windows pay");
            json!({ "input": c, "output": r })
        })
        .collect();
    write(
        &dir,
        "payout-lists.json",
        &json!({
            "seeds": [0x4842_5031u64, 0x4842_5032u64, 0x4842_5034u64, 0x4842_5035u64, 0x4842_5036u64],
            "windows": windows,
            "attributions": attributions,
            "derive": derive,
            "checks": checks,
        }),
    )?;

    write(&dir, "upstream-fpps.json", &upstream_fpps(&hub, &miners))?;
    write(&dir, "split-auto.json", &split_auto(&hub))?;
    write(&dir, "key-rotation.json", &key_rotation())?;
    write(&dir, "network-params.json", &network_params())?;
    write(&dir, "ehash.json", &ehash())?;
    write(
        &dir,
        "account-receipt.json",
        &account_receipt(&hub, &miners),
    )?;
    Ok(())
}

/// B#6 (`hubledger::account`): pool users, account ids, and arrangement 2's
/// signed receipts, with the bytes and JSON every implementation must refuse.
fn account_receipt(hub: &SigningKey, miners: &[SigningKey]) -> Value {
    use hubledger::account::{self as ac, AccountReceipt, ACCOUNT_RECEIPT_BODY_LEN};
    use hubledger::btc::{any_address_to_script, script_to_address};
    use hubledger::target::from_compact;

    let ids: Vec<Value> = [
        ("pool.example", "alice.s19"),
        ("pool.example", "Alice.s19"),
        ("pool.example", "ALICE.S19"),
        ("pool.example", "bob"),
        ("sv1.example", "alice.s19"),
        ("[2001:db8::1]:3333", "rig-01_b"),
        ("pool.example", &"Z".repeat(64)),
    ]
    .iter()
    .map(|(p, u)| {
        assert!(hubledger::fpps::valid_pool_name(p) && ac::valid_pool_user(u));
        json!({ "pool_name": p, "pool_user": u, "account_id": ac::pool_account_id(p, u) })
    })
    .collect();
    assert_ne!(ids[0]["account_id"], ids[1]["account_id"]);
    assert_ne!(ids[0]["account_id"], ids[4]["account_id"]);

    // Every kind of address, on every network, that fits in 64 bytes.
    let h20: Vec<u8> = hubledger::sha256(b"fixture-account-h20")[..20].to_vec();
    let h32 = hubledger::sha256(b"fixture-account-h32").to_vec();
    let scripts = [
        [&[0x00, 0x14][..], &h20].concat(),
        [&[0x00, 0x20][..], &h32].concat(),
        [&[0x51, 0x20][..], &h32].concat(),
        [&[0x76, 0xa9, 0x14][..], &h20, &[0x88, 0xac]].concat(),
        [&[0xa9, 0x14][..], &h20, &[0x87]].concat(),
    ];
    let mut addresses = Vec::new();
    for chain in ["mainnet", "signet", "regtest"] {
        for s in &scripts {
            let a = script_to_address(s, chain).expect("standard script");
            if a.len() <= ac::POOL_USER_MAX && !addresses.contains(&a) {
                addresses.push(a);
            }
        }
    }
    // A test-network P2PKH starting with n (and m above), segwit v1 and v16
    // with 2-byte programs, and every network's segwit in upper case.
    let n_p2pkh = (0u32..)
        .map(|i| {
            let h = &hubledger::sha256(format!("fixture-account-n-{i}").as_bytes())[..20];
            script_to_address(
                &[&[0x76, 0xa9, 0x14][..], h, &[0x88, 0xac]].concat(),
                "signet",
            )
            .unwrap()
        })
        .find(|a| a.starts_with('n'))
        .unwrap();
    addresses.push(n_p2pkh);
    for chain in ["mainnet", "signet", "regtest"] {
        for s in [[0x51u8, 0x02, 0xbe, 0xef], [0x60, 0x02, 0xbe, 0xef]] {
            addresses.push(script_to_address(&s, chain).expect("short witness program"));
        }
    }
    let uppers: Vec<String> = addresses
        .iter()
        .filter(|a| a.starts_with("bc1q") || a.starts_with("tb1q") || a.starts_with("bcrt1q"))
        .map(|a| a.to_uppercase())
        .filter(|a| a.len() <= ac::POOL_USER_MAX)
        .collect();
    addresses.extend(uppers);
    for a in &addresses {
        assert!(any_address_to_script(a).is_ok(), "{a}");
    }
    let flip = |s: &str, i: usize| {
        let mut c: Vec<char> = s.chars().collect();
        c[i] = if c[i] == 'q' || c[i] == 'Q' { 'p' } else { 'q' };
        c.into_iter().collect::<String>()
    };
    let bech = addresses[0].clone();
    let legacy = addresses
        .iter()
        .find(|a| a.starts_with('1'))
        .unwrap()
        .clone();
    let mixed: String = bech
        .chars()
        .enumerate()
        .map(|(i, c)| if i == 1 { c.to_ascii_uppercase() } else { c })
        .collect();
    let mut valid_users: Vec<String> = [
        "alice.s19",
        "Alice.s19",
        "a",
        "Z",
        "0",
        "9rig",
        "rig-01_b.c",
        "bc1",
        "tb1q",
        "bcrt1qrig",
        "sri",
        "x",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    valid_users.extend([
        "a".repeat(64),
        flip(&bech, bech.len() - 1),
        flip(&legacy, legacy.len() - 1),
        mixed,
        format!("{bech}0"),
        bech.replacen("bc1", "ltc1", 1),
        format!("alice.{bech}"),
        format!("{}.s19", flip(&bech, bech.len() - 1)),
    ]);
    for u in &valid_users {
        assert!(ac::valid_pool_user(u), "{u}");
    }
    let mut invalid_users: Vec<Value> = [
        ("", "empty"),
        (".alice", "first byte not alphanumeric"),
        ("_alice", "first byte not alphanumeric"),
        ("-alice", "first byte not alphanumeric"),
        ("alice s19", "byte outside [A-Za-z0-9._-]"),
        ("alice/s19", "byte outside [A-Za-z0-9._-]"),
        ("sri/donate", "byte outside [A-Za-z0-9._-]"),
        ("alice,split=50", "byte outside [A-Za-z0-9._-]"),
        ("alice+1", "byte outside [A-Za-z0-9._-]"),
        ("alice\u{0}", "byte outside [A-Za-z0-9._-]"),
        ("ålice", "byte outside [A-Za-z0-9._-]"),
        ("alice\n", "byte outside [A-Za-z0-9._-]"),
    ]
    .iter()
    .map(|(u, why)| json!({ "user": u, "why": why }))
    .collect();
    invalid_users.push(json!({ "user": "a".repeat(65), "why": "longer than 64 bytes" }));
    for a in &addresses {
        invalid_users.push(json!({ "user": a, "why": "a Bitcoin address" }));
    }
    // SRI's solo mode reads <address>[.<worker>], split at the first '.'.
    let tb = addresses.iter().find(|a| a.starts_with("tb1q")).unwrap();
    for u in [
        format!("{bech}.s19"),
        format!("{tb}.w"),
        format!("{legacy}.rig1"),
        format!("{legacy}."),
        format!("{bech}.a.b"),
    ] {
        assert!(ac::is_bitcoin_address(u.split('.').next().unwrap()), "{u}");
        invalid_users.push(json!({ "user": u, "why": "a Bitcoin address and a worker" }));
    }
    for v in &invalid_users {
        assert!(!ac::valid_pool_user(v["user"].as_str().unwrap()), "{v}");
    }
    // One case in the HRP and the other in the data: whatever rust-bitcoin's
    // parser makes of it, every implementation must agree.
    for odd in [
        format!("bc1{}", bech[3..].to_uppercase()),
        format!("BC1{}", &bech[3..]),
    ] {
        if ac::valid_pool_user(&odd) {
            valid_users.push(odd);
        } else {
            invalid_users.push(json!({ "user": odd, "why": "a Bitcoin address" }));
        }
    }

    // Receipts at local target 0x1e00ffff into a pool target of 0x1d00ffff
    // (0xffff << 208), the share hash read as a little-endian number.
    let account = ac::pool_account_id("pool.example", "alice.s19");
    let le = |t: hubledger::target::U256| {
        let mut b = [0u8; 32];
        t.to_little_endian(&mut b);
        Key32(b)
    };
    let pool_t = from_compact(0x1d00_ffff);
    let random = Key32(hubledger::sha256(b"fixture-account-share-0"));
    let mut low = hubledger::sha256(b"fixture-account-share-1");
    low[26..].fill(0);
    let mut be_low = [0u8; 32];
    be_low[31] = 0x01; // 1 read big-endian, 2^248 read little-endian
    let base_cases: [(&str, Key32, u32, u32, bool); 9] = [
        (
            "above the pool target, kept",
            random,
            0x1e00_ffff,
            0x1d00_ffff,
            false,
        ),
        (
            "meets the pool target, sent",
            Key32(low),
            0x1e00_ffff,
            0x1d00_ffff,
            true,
        ),
        (
            "exactly the pool target, sent",
            le(pool_t),
            0x1e00_ffff,
            0x1d00_ffff,
            true,
        ),
        (
            "one above the pool target, kept",
            le(pool_t + 1),
            0x1e00_ffff,
            0x1d00_ffff,
            false,
        ),
        (
            "small only read big-endian, kept",
            Key32(be_low),
            0x1e00_ffff,
            0x1d00_ffff,
            false,
        ),
        (
            "meets the pool target, kept (rule 11 fails it)",
            Key32(low),
            0x1e00_ffff,
            0x1d00_ffff,
            false,
        ),
        (
            "above the pool target, sent anyway",
            random,
            0x1e00_ffff,
            0x1d00_ffff,
            true,
        ),
        (
            "negative pool target",
            Key32(low),
            0x1e00_ffff,
            0x0480_0001,
            true,
        ),
        ("zero local target", random, 0x0000_0000, 0x1d00_ffff, false),
    ];
    let mut cases: Vec<(&str, Key32, u32, u32, bool, u64)> = base_cases
        .iter()
        .enumerate()
        .map(|(i, &(w, h, l, p, s))| (w, h, l, p, s, 1_762_563_600_000 + i as u64 * 61_007))
        .collect();
    cases.extend([
        (
            "unix_ms at u64::MAX",
            random,
            0x1e00_ffff,
            0x1d00_ffff,
            false,
            u64::MAX,
        ),
        (
            "pool target past 256 bits (0x23010000)",
            Key32(low),
            0x1e00_ffff,
            0x2301_0000,
            true,
            1_762_563_700_000,
        ),
        (
            "pool target past 256 bits (0x22000100)",
            Key32(low),
            0x1e00_ffff,
            0x2200_0100,
            true,
            1_762_563_700_001,
        ),
        (
            "local target 1, weight saturated",
            random,
            0x0101_0000,
            0x1d00_ffff,
            false,
            1_762_563_700_002,
        ),
    ]);
    let mut signed = Vec::new();
    let receipts: Vec<Value> = cases
        .iter()
        .enumerate()
        .map(|(i, &(why, share, local, pool, sent, ms))| {
            let mut r = AccountReceipt::new(
                hub.pubkey(),
                miners[i % 2].pubkey(),
                share,
                local,
                account,
                pool,
                sent,
                ms,
            );
            r.sign(hub);
            assert!(r.verify());
            let bytes = r.to_bytes();
            assert_eq!(AccountReceipt::from_bytes(&bytes).unwrap(), r);
            let text = serde_json::to_string(&r).unwrap();
            assert_eq!(serde_json::from_str::<AccountReceipt>(&text).unwrap(), r);
            signed.push(r.clone());
            json!({
                "why": why,
                "fields": r,
                "json": text,
                "body_hex": hex::encode(r.body_bytes()),
                "digest": hex::encode(r.digest()),
                "sig": hex::encode(r.sig),
                "hex": hex::encode(bytes),
                "meets_pool_target": r.meets_pool_target(),
                "share_weight": r.share_weight().map(|w| w.to_string()),
            })
        })
        .collect();
    let meets: Vec<Option<bool>> = signed.iter().map(|r| r.meets_pool_target()).collect();
    assert_eq!(
        meets,
        [
            Some(false),
            Some(true),
            Some(true),
            Some(false),
            Some(false),
            Some(true),
            Some(false),
            None,
            Some(false),
            Some(false),
            None,
            None,
            Some(false),
        ]
    );
    assert_eq!(signed[0].share_weight(), Some(65_536 / 256));
    assert_eq!(signed[8].share_weight(), None);
    assert_eq!(signed[12].share_weight(), Some(u64::MAX));

    // Bytes that decode but do not verify, and bytes that do not decode.
    let base = signed[1].to_bytes();
    let tweak = |i: usize, x: u8| {
        let mut b = base;
        b[i] ^= x;
        b.to_vec()
    };
    let mut tampered = Vec::new();
    for (why, b) in [
        ("share_hash byte changed", tweak(1 + 64, 0x01)),
        ("pool_target changed", tweak(1 + 96 + 4 + 32, 0x01)),
        ("sent flipped", tweak(ACCOUNT_RECEIPT_BODY_LEN - 9, 0x01)),
        ("unix_ms changed", tweak(ACCOUNT_RECEIPT_BODY_LEN - 1, 0x80)),
        (
            "signature changed",
            tweak(ACCOUNT_RECEIPT_BODY_LEN + 5, 0x01),
        ),
    ] {
        let r = AccountReceipt::from_bytes(&b).expect("decodes");
        assert!(!r.verify(), "{why}");
        tampered.push(json!({ "why": why, "hex": hex::encode(&b) }));
    }
    let set = |i: usize, v: u8| {
        let mut b = base;
        b[i] = v;
        b.to_vec()
    };
    let ledger_receipt = {
        let mut r = Receipt {
            hub_npub: hub.pubkey(),
            path: Path::Upstream,
            miner_npub: miners[0].pubkey(),
            share_hash: Key32(low),
            local_target: 0x1e00_ffff,
            snapshot_seq: 1,
            scale_gen: 0,
            d_fp_after: 1 << 64,
            stored_score_after: 1,
            total_stored_after: 1,
            unix_ms: 1_762_563_600_000,
            sig: [0; 64],
        };
        r.sign(hub);
        r.to_bytes()
    };
    let mut refused_bytes = Vec::new();
    for (why, b) in [
        ("version 0", set(0, 0)),
        ("version 2", set(0, 2)),
        ("version 255", set(0, 0xff)),
        ("sent 2", set(ACCOUNT_RECEIPT_BODY_LEN - 9, 2)),
        ("sent 255", set(ACCOUNT_RECEIPT_BODY_LEN - 9, 0xff)),
        ("one byte short", base[..209].to_vec()),
        ("body only", base[..ACCOUNT_RECEIPT_BODY_LEN].to_vec()),
        ("one byte over", [&base[..], &[0]].concat()),
        ("empty", vec![]),
        ("a ledger receipt", ledger_receipt),
    ] {
        assert!(AccountReceipt::from_bytes(&b).is_err(), "{why}");
        refused_bytes.push(json!({ "why": why, "hex": hex::encode(&b) }));
    }

    // JSON: the serde form, and what it refuses.
    let good = serde_json::to_value(&signed[1]).unwrap();
    let with = |k: &str, v: Value| {
        let mut o = good.clone();
        o[k] = v;
        o
    };
    let without = |k: &str| {
        let mut o = good.clone();
        o.as_object_mut().unwrap().remove(k);
        o
    };
    let mut refused_json = Vec::new();
    for (why, v) in [
        ("version 2", with("version", json!(2))),
        ("version 0", with("version", json!(0))),
        ("version as a string", with("version", json!("1"))),
        ("sent as a number", with("sent", json!(1))),
        ("sent as a string", with("sent", json!("true"))),
        ("sent null", with("sent", Value::Null)),
        ("an unknown field", with("path", json!("upstream"))),
        ("no sig", without("sig")),
        ("no account_id", without("account_id")),
        (
            "share_hash of 31 bytes",
            with("share_hash", json!("00".repeat(31))),
        ),
        (
            "account_id not hex",
            with("account_id", json!("zz".repeat(32))),
        ),
        ("sig of 63 bytes", with("sig", json!("00".repeat(63)))),
        (
            "local_target above u32",
            with("local_target", json!(1u64 << 32)),
        ),
        ("pool_target negative", with("pool_target", json!(-1))),
        ("unix_ms a float", with("unix_ms", json!(1.5))),
    ] {
        let text = serde_json::to_string(&v).unwrap();
        assert!(
            serde_json::from_str::<AccountReceipt>(&text).is_err(),
            "{why}"
        );
        refused_json.push(json!({ "why": why, "json": text }));
    }
    let good_text = serde_json::to_string(&good).unwrap();
    let num = |k: &str| format!("\"{k}\":{}", good[k]);
    let order = [
        "version",
        "hub_npub",
        "miner_npub",
        "share_hash",
        "local_target",
        "account_id",
        "pool_target",
        "sent",
        "unix_ms",
        "sig",
    ];
    let positional = Value::Array(order.iter().map(|k| good[*k].clone()).collect());
    for (why, text) in [
        ("not an object", "[]".to_string()),
        (
            "the ten fields as a positional array",
            positional.to_string(),
        ),
        (
            "version -0",
            good_text.replacen(&num("version"), "\"version\":-0", 1),
        ),
        (
            "local_target -0",
            good_text.replacen(&num("local_target"), "\"local_target\":-0", 1),
        ),
        (
            "unix_ms -0",
            good_text.replacen(&num("unix_ms"), "\"unix_ms\":-0", 1),
        ),
        (
            "unix_ms 1e3",
            good_text.replacen(&num("unix_ms"), "\"unix_ms\":1e3", 1),
        ),
        (
            "deeply nested",
            format!("{}{}", "[".repeat(3000), "]".repeat(3000)),
        ),
        (
            "a nested field",
            good_text.replacen('{', "{\"x\":{\"y\":[1]},", 1),
        ),
        (
            "a duplicate field",
            serde_json::to_string(&good)
                .unwrap()
                .replacen('{', "{\"sent\":true,", 1),
        ),
    ] {
        assert!(
            serde_json::from_str::<AccountReceipt>(&text).is_err(),
            "{why}"
        );
        refused_json.push(json!({ "why": why, "json": text }));
    }
    for t in &refused_json {
        assert_ne!(t["json"], json!(good_text), "{t}");
    }

    // JSON a loose reader might take for a receipt and verify: fields shifted
    // across a boundary, integers out of range, a sent that is no boolean, hex
    // with a space. Each is refused as JSON, and none verifies as an object.
    let shift = {
        let (m, s) = (
            good["miner_npub"].as_str().unwrap(),
            good["share_hash"].as_str().unwrap(),
        );
        let mut o = good.clone();
        o["miner_npub"] = json!(format!("{m}{}", &s[..2]));
        o["share_hash"] = json!(&s[2..]);
        o
    };
    let spaced = |k: &str| {
        let h = good[k].as_str().unwrap();
        with(k, json!(format!("{} {}", &h[..2], &h[2..])))
    };
    let lt = good["local_target"].as_u64().unwrap();
    let pt = good["pool_target"].as_u64().unwrap();
    let ms = good["unix_ms"].as_u64().unwrap();
    let mut forged = Vec::new();
    for (why, text) in [
        (
            "miner_npub one byte long, share_hash one short",
            shift.to_string(),
        ),
        (
            "local_target plus 2^32",
            with("local_target", json!(lt + (1 << 32))).to_string(),
        ),
        (
            "local_target minus 2^32",
            with("local_target", json!(lt as i64 - (1i64 << 32))).to_string(),
        ),
        (
            "pool_target plus 2^32",
            with("pool_target", json!(pt + (1 << 32))).to_string(),
        ),
        (
            "unix_ms plus 2^64",
            good_text.replacen(
                &num("unix_ms"),
                &format!("\"unix_ms\":{}", ms as u128 + (1u128 << 64)),
                1,
            ),
        ),
        (
            "sent the string false",
            with("sent", json!("false")).to_string(),
        ),
        ("sent 2", with("sent", json!(2)).to_string()),
        ("sent 1", with("sent", json!(1)).to_string()),
        ("version true", with("version", json!(true)).to_string()),
        ("version 257", with("version", json!(257)).to_string()),
        ("hub_npub with a space", spaced("hub_npub").to_string()),
        ("sig with a space", spaced("sig").to_string()),
        (
            "sig of 63 bytes",
            with("sig", json!(&good["sig"].as_str().unwrap()[2..])).to_string(),
        ),
    ] {
        assert!(
            serde_json::from_str::<AccountReceipt>(&text).is_err(),
            "{why}"
        );
        forged.push(json!({ "why": why, "json": text }));
    }

    // JSON that reads as receipt 1: upper-case hex, and whitespace.
    let upper_hex = {
        let mut o = good.clone();
        for k in ["hub_npub", "miner_npub", "share_hash", "account_id", "sig"] {
            o[k] = json!(o[k].as_str().unwrap().to_uppercase());
        }
        o.to_string()
    };
    let mut accepted_json = Vec::new();
    for (why, text) in [
        ("upper-case hex", upper_hex),
        (
            "pretty-printed",
            serde_json::to_string_pretty(&good).unwrap(),
        ),
    ] {
        assert_eq!(
            serde_json::from_str::<AccountReceipt>(&text).unwrap(),
            signed[1],
            "{why}"
        );
        accepted_json.push(json!({ "why": why, "json": text, "fields": good }));
    }

    json!({
        "rules": {
            "pool_user": "1 to 64 bytes of [A-Za-z0-9._-], the first ASCII alphanumeric, case kept, and neither a Bitcoin address on any network nor one followed by '.' and a worker (SRI's solo mode splits at the first '.'). An address is segwit (BIP-173 v0, BIP-350 v1 to v16, HRP bc, tb or bcrt, one case, programs of 2 to 40 bytes and 20 or 32 for v0) or base58check of version 0x00, 0x05, 0x6f or 0xc4 and 20 bytes; a string that is segwit only under another HRP is still read as base58check",
            "account_id": "TaggedHash(\"hashbridge/pool-account\", pool_name || 0x00 || pool_user)",
            "body": "version u8 (1) || hub_npub(32) || miner_npub(32) || share_hash(32) || local_target u32 LE || account_id(32) || pool_target u32 LE || sent u8 (0 or 1) || unix_ms u64 LE: 146 bytes",
            "wire": "body || BIP-340 signature by hub_npub over TaggedHash(\"hubledger/account-receipt\", body): 210 bytes",
            "meets_pool_target": "share_hash read as a little-endian number <= the pool target; null when pool_target is negative, past 256 bits or zero",
            "share_weight": "floor(2^16 * T_diff1 / local target), saturated at u64::MAX; null when local_target is negative, past 256 bits or zero",
        },
        "hub": hub.pubkey(),
        "account_ids": ids,
        "pool_users": { "valid": valid_users, "invalid": invalid_users },
        "receipts": receipts,
        "tampered": tampered,
        "refused_bytes": refused_bytes,
        "refused_json": refused_json,
        "forged_fields": forged,
        "accepted_json": accepted_json,
    })
}

/// A little CBOR, for the tokens `ehash.json` holds that `encode_token_v4` refuses to write.
enum Cbor {
    U(u64),
    T(String),
    B(Vec<u8>),
    A(Vec<Cbor>),
    M(Vec<(&'static str, Cbor)>),
    /// Bytes written as they are: tags, floats, indefinite lengths, long heads.
    Raw(Vec<u8>),
}

impl Cbor {
    fn head(out: &mut Vec<u8>, major: u8, n: u64) {
        let m = major << 5;
        match n {
            0..=23 => out.push(m | n as u8),
            24..=0xff => out.extend_from_slice(&[m | 24, n as u8]),
            0x100..=0xffff => {
                out.push(m | 25);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                out.push(m | 26);
                out.extend_from_slice(&(n as u32).to_be_bytes());
            }
            _ => {
                out.push(m | 27);
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Cbor::U(n) => Self::head(out, 0, *n),
            Cbor::B(b) => {
                Self::head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            Cbor::T(s) => {
                Self::head(out, 3, s.len() as u64);
                out.extend_from_slice(s.as_bytes());
            }
            Cbor::A(a) => {
                Self::head(out, 4, a.len() as u64);
                a.iter().for_each(|v| v.write(out));
            }
            Cbor::Raw(b) => out.extend_from_slice(b),
            Cbor::M(m) => {
                Self::head(out, 5, m.len() as u64);
                for (k, v) in m {
                    Cbor::T(k.to_string()).write(out);
                    v.write(out);
                }
            }
        }
    }

    fn token(&self, tail: &[u8]) -> String {
        let mut out = Vec::new();
        self.write(&mut out);
        out.extend_from_slice(tail);
        format!("cashuB{}", b64url(&out))
    }
}

/// Padded `base64_urlsafe`, as `encode_token_v4` writes it.
fn b64url(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// B#8 (`hubledger::ehash`): the published NUT-00, NUT-02 and NUT-12 vectors, RFC
/// 4231 HMAC, two hub keysets, a mint-unblind-verify flow on one with its DLEQ
/// proofs and tampered copies, tokens every implementation parses (and the V4
/// bytes it re-encodes them to) or refuses, the issuance and redemption ids, and
/// the binding's payout mode tag, the swap origins, the eHash account and each keyset's
/// `keys_hash`.
fn ehash() -> Value {
    use hubledger::ehash::{self as eh, vectors as v, Point, Proof, ProofDleq, Token};
    use hubledger::nostr::PayoutMode;
    let hx = |p: &eh::PublicKey| hex::encode(p.serialize());
    let keys_obj = |ks: &[(u64, &str)]| -> Value {
        Value::Object(ks.iter().map(|(a, p)| (a.to_string(), json!(p))).collect())
    };

    let hmac: Vec<Value> = v::HMAC_RFC4231
        .iter()
        .map(|(k, d, m)| json!({ "key": k, "data": d, "mac": m }))
        .collect();
    let mut htc: Vec<Value> = v::HASH_TO_CURVE
        .iter()
        .map(|(m, p)| json!({ "secret_hex": m, "point": p }))
        .collect();
    for s in [
        "",
        "test",
        "407915bc212be61a77e3e6d2aeb4c727980bda51cd06a6afc29e2861768a7837",
    ] {
        let p = eh::hash_to_curve(s.as_bytes()).unwrap();
        htc.push(json!({ "secret_hex": hex::encode(s), "point": hx(&p) }));
    }

    // Two hub keysets, and a flow on the first.
    let seed: [u8; 32] = hubledger::sha256(b"fixture-ehash-seed");
    let ks = [
        eh::derive_keyset(&seed, "signet", 20_425),
        eh::derive_keyset(&seed, "testnet4", 20_426),
    ];
    let keysets: Vec<Value> = ks
        .iter()
        .zip(["signet", "testnet4"])
        .map(|(k, chain)| {
            json!({
                "seed": hex::encode(seed),
                "chain": chain,
                "day": k.day,
                "id": k.id,
                "keys": Value::Object(k.keys.iter().map(|m| (m.amount.to_string(), json!(hx(&m.public)))).collect()),
                "keys_hash": hex::encode(eh::keys_hash(&k.public_keys())),
            })
        })
        .collect();

    let k = &ks[0];
    let mut flows = Vec::new();
    let mut dleq = Vec::new();
    let mut dleq_proofs = Vec::new();
    let mut hub_proofs = Vec::new();
    let mut outputs = Vec::new();
    for (i, amount) in [1u64, 64, 2_147_483_648].into_iter().enumerate() {
        let key = k.key(amount).unwrap();
        let secret = hex::encode(hubledger::sha256(
            format!("fixture-ehash-secret-{i}").as_bytes(),
        ));
        let r = eh::parse_scalar(&hubledger::sha256(
            format!("fixture-ehash-r-{i}").as_bytes(),
        ))
        .unwrap();
        let b = eh::blind_message(secret.as_bytes(), &r).unwrap();
        let (c_blind, proof) = eh::sign_blinded(&key.secret, &b).unwrap();
        let c = eh::unblind_signature(&c_blind, &r, &key.public).unwrap();
        assert!(eh::verify_proof(&key.secret, secret.as_bytes(), &c));
        let pd = ProofDleq {
            e: proof.e,
            s: proof.s,
            r: r.secret_bytes(),
        };
        assert!(eh::dleq_verify_proof(
            &key.public,
            secret.as_bytes(),
            &c,
            &pd
        ));
        flows.push(json!({
            "keyset": k.id, "amount": amount, "A": hx(&key.public),
            "secret": secret, "r": hex::encode(r.secret_bytes()),
            "Y": hex::encode(eh::secret_y(&secret).unwrap()),
            "B_": hx(&b), "C_": hx(&c_blind),
            "e": hex::encode(proof.e), "s": hex::encode(proof.s), "C": hx(&c),
        }));
        dleq.push(
            json!({ "A": hx(&key.public), "B_": hx(&b), "C_": hx(&c_blind),
            "e": hex::encode(proof.e), "s": hex::encode(proof.s), "valid": true }),
        );
        dleq_proofs.push(json!({ "A": hx(&key.public), "secret": secret, "C": hx(&c),
            "e": hex::encode(proof.e), "s": hex::encode(proof.s), "r": hex::encode(r.secret_bytes()), "valid": true }));
        hub_proofs.push(Proof {
            amount,
            id: eh::KeysetIdStr::parse(&k.id).unwrap(),
            secret,
            c: Point(c),
            dleq: Some(pd),
            witness: None,
        });
        outputs.push((amount, b.serialize()));
    }

    // NUT-12's own: the deterministic nonce (implementations sign with "a"), a
    // blind signature and a proof.
    let [a, big_a, b, c, e, s] = v::DLEQ_DETERMINISTIC;
    dleq.insert(
        0,
        json!({ "a": a, "A": big_a, "B_": b, "C_": c, "e": e, "s": s, "valid": true }),
    );
    let [big_a, b, c, e, s] = v::DLEQ_BLIND_SIGNATURE;
    dleq.insert(
        1,
        json!({ "A": big_a, "B_": b, "C_": c, "e": e, "s": s, "valid": true }),
    );
    let [big_a, secret, c, e, s, r] = v::DLEQ_PROOF;
    dleq_proofs.insert(
        0,
        json!({ "A": big_a, "secret": secret, "C": c, "e": e, "s": s, "r": r, "valid": true }),
    );
    // Tampered copies of a hub signature's proof: e, s, B_, C_ and A each changed.
    let flip = |h: &Value| {
        let mut b = hex::decode(h.as_str().unwrap()).unwrap();
        b[31] ^= 1;
        json!(hex::encode(b))
    };
    let base = dleq[2].clone();
    let other = json!(hx(&k.key(2).unwrap().public));
    for (field, val) in [
        ("e", flip(&base["e"])),
        ("s", flip(&base["s"])),
        ("B_", other.clone()),
        ("C_", other.clone()),
        ("A", other.clone()),
        ("e", json!("00".repeat(32))),
        ("s", json!("ff".repeat(32))),
    ] {
        let mut t = base.clone();
        t[field] = val;
        t["valid"] = json!(false);
        dleq.push(t);
    }
    let pbase = dleq_proofs[1].clone();
    for (field, val) in [
        ("r", flip(&pbase["r"])),
        ("secret", json!("not the secret")),
        ("C", other.clone()),
        ("A", other.clone()),
    ] {
        let mut t = pbase.clone();
        t[field] = val;
        t["valid"] = json!(false);
        dleq_proofs.push(t);
    }

    // Boundary scalars and lengths: e or s of 0 or n, R1 at infinity (A = G and
    // e = s = 1), and e, s or r one byte long or short. Rust's types hold exactly
    // 32 bytes; Python and JS read hex of any length and must refuse these.
    let n_hex = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    let one_hex = format!("{}01", "00".repeat(31));
    let published = dleq[1].clone();
    let (pe, ps) = (
        published["e"].as_str().unwrap().to_string(),
        published["s"].as_str().unwrap().to_string(),
    );
    for (e, s) in [
        (n_hex.to_string(), ps.clone()),
        ("00".repeat(32), ps.clone()),
        (pe.clone(), n_hex.to_string()),
        (pe.clone(), "00".repeat(32)),
        (one_hex.clone(), one_hex.clone()),
        (format!("00{pe}"), ps.clone()),
        (pe.clone(), format!("00{ps}")),
        (pe[2..].to_string(), ps.clone()),
    ] {
        let mut t = published.clone();
        t["e"] = json!(e);
        t["s"] = json!(s);
        t["valid"] = json!(false);
        dleq.push(t);
    }
    let b32 = |v: &Value| <[u8; 32]>::try_from(hex::decode(v.as_str().unwrap()).unwrap()).ok();
    let point = |v: &Value| eh::parse_point_hex(v.as_str().unwrap()).unwrap();
    for t in &dleq {
        if let (Some(e), Some(s)) = (b32(&t["e"]), b32(&t["s"])) {
            let ok = eh::dleq_verify(
                &point(&t["A"]),
                &point(&t["B_"]),
                &point(&t["C_"]),
                &eh::DleqProof { e, s },
            );
            assert_eq!(json!(ok), t["valid"], "{t}");
        }
    }
    let published = dleq_proofs[0].clone();
    let pr_hex = published["r"].as_str().unwrap().to_string();
    for r in [
        "00".repeat(32),
        n_hex.to_string(),
        format!("00{pr_hex}"),
        pr_hex[2..].to_string(),
    ] {
        let mut t = published.clone();
        t["r"] = json!(r);
        t["valid"] = json!(false);
        dleq_proofs.push(t);
    }
    for t in &dleq_proofs {
        if let (Some(e), Some(s), Some(r)) = (b32(&t["e"]), b32(&t["s"]), b32(&t["r"])) {
            let ok = eh::dleq_verify_proof(
                &point(&t["A"]),
                t["secret"].as_str().unwrap().as_bytes(),
                &point(&t["C"]),
                &ProofDleq { e, s, r },
            );
            assert_eq!(json!(ok), t["valid"], "{t}");
        }
    }
    // Unblinding r·A with r: the point at infinity, which no implementation
    // may turn into a point.
    let unblind_infinity: Vec<Value> = flows
        .iter()
        .map(|f| {
            let a = point(&f["A"]);
            let r = eh::parse_scalar(&b32(&f["r"]).unwrap()).unwrap();
            let ra = a.mul_tweak(eh::secp(), &r.into()).unwrap();
            assert_eq!(
                eh::unblind_signature(&ra, &r, &a),
                Err(eh::EhashError::Infinity)
            );
            json!({ "A": f["A"], "r": f["r"], "C_": hex::encode(ra.serialize()) })
        })
        .collect();

    let keyset_ids = json!([
        { "version": 1, "keys": keys_obj(&v::KEYSET_V1.0), "id": v::KEYSET_V1.1 },
        { "version": 2, "keys": keys_obj(&v::KEYSET_V2_FEE_EXPIRY.0), "unit": "sat",
          "input_fee_ppk": 100, "final_expiry": v::FINAL_EXPIRY, "id": v::KEYSET_V2_FEE_EXPIRY.1 },
        { "version": 2, "keys": keys_obj(&v::KEYSET_V2_64), "unit": "sat",
          "input_fee_ppk": 0, "final_expiry": v::FINAL_EXPIRY, "id": v::KEYSET_V2_64_EXPIRY_ID },
        { "version": 2, "keys": keys_obj(&v::KEYSET_V2_64), "unit": "sat",
          "input_fee_ppk": 0, "final_expiry": null, "id": v::KEYSET_V2_64_ID },
    ]);

    // Tokens.
    let proof_json = |p: &Proof| serde_json::to_value(p).unwrap();
    let valid_token = |token: String| -> Value {
        let t = eh::parse_token(&token).unwrap();
        json!({
            "token": token,
            "mint": t.mint, "unit": t.unit, "memo": t.memo,
            "proofs": t.proofs.iter().map(proof_json).collect::<Vec<_>>(),
            "v4": eh::encode_token_v4(&t).unwrap(),
        })
    };
    let hub_token = Token {
        mint: "https://hub.example/ehash".into(),
        unit: "sat".into(),
        memo: Some("hub-shares".into()),
        proofs: hub_proofs.clone(),
    };
    let mut witnessed = hub_proofs[0].clone();
    witnessed.dleq = None;
    witnessed.witness = Some("{\"signatures\":[]}".into());
    let mut short_id = hub_proofs[1].clone();
    short_id.id = eh::KeysetIdStr::parse(&k.id[..16]).unwrap();
    let mixed = Token {
        mint: "http://127.0.0.1:8080/ehash".into(),
        unit: "sat".into(),
        memo: None,
        proofs: vec![witnessed, short_id, hub_proofs[2].clone()],
    };
    let valid = vec![
        valid_token(v::TOKEN_V3.into()),
        valid_token(v::TOKEN_V3_PADDED.into()),
        valid_token(v::TOKEN_V3_UNPADDED.into()),
        valid_token(v::TOKEN_V4_SINGLE.into()),
        valid_token(v::TOKEN_V4_MULTI.into()),
        valid_token(eh::encode_token_v4(&hub_token).unwrap()),
        valid_token(eh::encode_token_v4(&mixed).unwrap()),
    ];

    let c_bytes = hub_proofs[0].c.0.serialize().to_vec();
    let id_bytes = hex::decode(&k.id).unwrap();
    let p = |a: u64, s: &str, c: &[u8]| {
        Cbor::M(vec![
            ("a", Cbor::U(a)),
            ("s", Cbor::T(s.into())),
            ("c", Cbor::B(c.to_vec())),
        ])
    };
    let tok = |id: &[u8], proofs: Vec<Cbor>, extra: Vec<(&'static str, Cbor)>| {
        let mut m = vec![
            (
                "t",
                Cbor::A(vec![Cbor::M(vec![
                    ("i", Cbor::B(id.to_vec())),
                    ("p", Cbor::A(proofs)),
                ])]),
            ),
            ("m", Cbor::T("https://hub.example/ehash".into())),
            ("u", Cbor::T("sat".into())),
        ];
        m.extend(extra);
        Cbor::M(m)
    };
    let ok = |s: &str| tok(&id_bytes, vec![p(1, s, &c_bytes)], vec![]);
    let mut bad_c = c_bytes.clone();
    bad_c[0] = 4;
    let v3 = |body: Value| format!("cashuA{}", b64url(body.to_string().as_bytes()));
    let v3_proof = proof_json(&hub_proofs[0]);
    let mut v3_structured = v3_proof.clone();
    v3_structured["secret"] = json!("  [\"P2PK\",{\"nonce\":\"00\",\"data\":\"02\"}]");
    let mut invalid = vec![
        json!({ "why": "wrong prefix", "token": v::TOKEN_V3_BAD_PREFIX }),
        json!({ "why": "no prefix", "token": &v::TOKEN_V3["cashuA".len()..] }),
        json!({ "why": "unknown version", "token": format!("cashuC{}", &v::TOKEN_V4_SINGLE["cashuB".len()..]) }),
        json!({ "why": "not base64", "token": "cashuB!!!!" }),
        json!({ "why": "a valid token, CBOR plus one more byte", "token": ok("a").token(&[0]) }),
        json!({ "why": "NUT-10 secret (P2PK)", "token": ok("[\"P2PK\",{\"nonce\":\"00\",\"data\":\"02\"}]").token(&[]) }),
        json!({ "why": "NUT-10 secret after whitespace", "token": ok(" \n[\"HTLC\",{}]").token(&[]) }),
        json!({ "why": "NUT-10 secret in V3", "token": v3(json!({ "token": [{ "mint": "https://hub.example/ehash", "proofs": [v3_structured] }] })) }),
        json!({ "why": "empty secret", "token": ok("").token(&[]) }),
        json!({ "why": "secret of 513 bytes", "token": ok(&"s".repeat(513)).token(&[]) }),
        json!({ "why": "amount 0", "token": tok(&id_bytes, vec![p(0, "a", &c_bytes)], vec![]).token(&[]) }),
        json!({ "why": "amount 3", "token": tok(&id_bytes, vec![p(3, "a", &c_bytes)], vec![]).token(&[]) }),
        json!({ "why": "C not a compressed point", "token": tok(&id_bytes, vec![p(1, "a", &bad_c)], vec![]).token(&[]) }),
        json!({ "why": "C of 32 bytes", "token": tok(&id_bytes, vec![p(1, "a", &c_bytes[1..])], vec![]).token(&[]) }),
        json!({ "why": "keyset id of 7 bytes", "token": tok(&id_bytes[..7], vec![p(1, "a", &c_bytes)], vec![]).token(&[]) }),
        json!({ "why": "keyset id version 02", "token": tok(&[2, 0, 0, 0, 0, 0, 0, 0], vec![p(1, "a", &c_bytes)], vec![]).token(&[]) }),
        json!({ "why": "no proofs", "token": tok(&id_bytes, vec![], vec![]).token(&[]) }),
        json!({ "why": "257 proofs", "token": tok(&id_bytes, (0..257).map(|_| p(1, "a", &c_bytes)).collect(), vec![]).token(&[]) }),
        json!({ "why": "mint twice", "token": tok(&id_bytes, vec![p(1, "a", &c_bytes)], vec![("m", Cbor::T("https://other.example".into()))]).token(&[]) }),
        json!({ "why": "no mint", "token": Cbor::M(vec![("t", Cbor::A(vec![Cbor::M(vec![("i", Cbor::B(id_bytes.clone())), ("p", Cbor::A(vec![p(1, "a", &c_bytes)]))])])), ("u", Cbor::T("sat".into()))]).token(&[]) }),
        json!({ "why": "amount as text", "token": tok(&id_bytes, vec![Cbor::M(vec![("a", Cbor::T("1".into())), ("s", Cbor::T("a".into())), ("c", Cbor::B(c_bytes.clone()))])], vec![]).token(&[]) }),
        json!({ "why": "V3 from two mints", "token": v3(json!({ "token": [
            { "mint": "https://hub.example/ehash", "proofs": [v3_proof.clone()] },
            { "mint": "https://other.example", "proofs": [v3_proof.clone()] }] })) }),
        json!({ "why": "V3 without entries", "token": v3(json!({ "token": [] })) }),
    ];
    let unknown = tok(
        &id_bytes,
        vec![p(1, "a", &c_bytes)],
        vec![("x", Cbor::U(7))],
    )
    .token(&[]);
    let mut valid = valid;
    valid.push(valid_token(unknown));

    // What two reviews of the readers found, and the edges of CBOR and JSON
    // where the three implementations must agree (ciborium and serde_json set
    // what is accepted).
    let raw = |b: &[u8]| Cbor::Raw(b.to_vec());
    let pr = |a: Cbor, s: Cbor, c: Cbor| Cbor::M(vec![("a", a), ("s", s), ("c", c)]);
    let cb = || Cbor::B(c_bytes.clone());
    let one = |a: Cbor| tok(&id_bytes, vec![pr(a, Cbor::T("a".into()), cb())], vec![]);
    let with_x = |x: Cbor| tok(&id_bytes, vec![p(1, "a", &c_bytes)], vec![("x", x)]);
    let arrays = |k: usize, mid: &[u8]| {
        let mut b = vec![0x81; k - 1];
        b.extend_from_slice(mid);
        b.push(0x80);
        raw(&b)
    };
    let short = hex::decode(&k.id[..16]).unwrap();
    let group =
        |id: &[u8], ps: Vec<Cbor>| Cbor::M(vec![("i", Cbor::B(id.to_vec())), ("p", Cbor::A(ps))]);
    let interleaved = Cbor::M(vec![
        (
            "t",
            Cbor::A(vec![
                group(&id_bytes, vec![p(1, "first", &c_bytes)]),
                group(&short, vec![p(2, "second", &c_bytes)]),
                group(&id_bytes, vec![p(4, "third", &c_bytes)]),
            ]),
        ),
        ("m", Cbor::T("https://hub.example/ehash".into())),
        ("u", Cbor::T("sat".into())),
    ]);
    let c_hex = hex::encode(&c_bytes);
    let mut zoo = vec![0xbf, 0x62, b'i', b'a', 0x9f, 0x01, 0x20, 0xf9, 0x3c, 0x00];
    zoo.extend_from_slice(&[0xfa, 0x3f, 0x80, 0, 0, 0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0]);
    zoo.extend_from_slice(&[0xf7, 0xf6, 0xf5, 0xc6, 0x01, 0xc2, 0x51]);
    zoo.extend_from_slice(&[1; 17]);
    zoo.extend_from_slice(&[
        0x7f, 0x61, b'a', 0x61, b'b', 0xff, 0x5f, 0x41, 0x01, 0xff, 0xff,
    ]);
    zoo.extend_from_slice(&[0x01, 0x02, 0xa1, 0x01, 0x02, 0x80, 0xff]);
    let mut indef_c = vec![0x5f, 0x41, c_bytes[0], 0x58, 32];
    indef_c.extend_from_slice(&c_bytes[1..]);
    indef_c.push(0xff);
    let mut big17 = vec![0xc2, 0x51];
    big17.extend_from_slice(&[0; 16]);
    big17.push(1);
    let mut tagged_top = vec![0xc6];
    ok("a").write(&mut tagged_top);
    let mut tagged_c = vec![0xd8, 0x40, 0x58, 33];
    tagged_c.extend_from_slice(&c_bytes);

    let pj = serde_json::to_string(&hub_proofs[0]).unwrap();
    let pj1 = serde_json::to_string(&hub_proofs[1]).unwrap();
    let mut short_p = hub_proofs[1].clone();
    short_p.id = eh::KeysetIdStr::parse(&k.id[..16]).unwrap();
    let pj_short = serde_json::to_string(&short_p).unwrap();
    let v3s = |s: &str| format!("cashuA{}", b64url(s.as_bytes()));
    let entry = |proofs: &str| {
        format!(r#"{{"token":[{{"mint":"https://hub.example/ehash","proofs":[{proofs}]}}]}}"#)
    };
    let top_with = |extra: &str| {
        format!(r#"{{{extra}"token":[{{"mint":"https://hub.example/ehash","proofs":[{pj}]}}]}}"#)
    };
    let in_proof = |extra: &str| entry(&pj.replacen('{', &format!("{{{extra}"), 1));
    let upper = pj.replace(&c_hex, &c_hex.to_uppercase()).replace(
        &hex::encode(hub_proofs[0].dleq.unwrap().e),
        &hex::encode(hub_proofs[0].dleq.unwrap().e).to_uppercase(),
    );
    let mut two_big = proof_json(&hub_proofs[0]);
    two_big["amount"] = json!(1u64 << 63);
    let two_big = serde_json::to_string(&two_big).unwrap();

    valid.extend([
        valid_token(interleaved.token(&[])),
        valid_token(v3s(&entry(&format!("{pj},{pj_short},{pj1}")))),
        valid_token(v3s(&top_with(
            r#""__proto__":{"unit":"evil","memo":"spoofed"},"#,
        ))),
        valid_token(with_x(raw(&zoo)).token(&[])),
        valid_token(with_x(arrays(eh::MAX_CBOR_DEPTH - 1, &[])).token(&[])),
        valid_token(with_x(arrays(eh::MAX_CBOR_DEPTH - 2, &[0xc6])).token(&[])),
        valid_token(v3s(&top_with(&format!(
            r#""x":{}{},"#,
            "[".repeat(eh::MAX_JSON_DEPTH - 1),
            "]".repeat(eh::MAX_JSON_DEPTH - 1)
        )))),
        valid_token(one(raw(&[0xc2, 0x49, 0, 0, 0, 0, 0, 0, 0, 0, 1])).token(&[])),
        valid_token(one(raw(&[0x18, 0x01])).token(&[])),
        valid_token(
            tok(
                &id_bytes,
                vec![pr(
                    Cbor::U(1),
                    raw(&[0x7f, 0x61, b'a', 0x61, b'b', 0xff]),
                    raw(&indef_c),
                )],
                vec![],
            )
            .token(&[]),
        ),
        valid_token(tok(&id_bytes, vec![p(1 << 63, "a", &c_bytes)], vec![]).token(&[])),
        valid_token(
            tok(
                &id_bytes,
                vec![p(1, "a", &c_bytes)],
                vec![("x", Cbor::U(1)), ("x", Cbor::U(2))],
            )
            .token(&[]),
        ),
        valid_token(v3s(&top_with(r#""x":1,"x":{"k":1,"k":2},"#))),
        valid_token(v3s(&in_proof(r#""q":0,"q":1,"#))),
        valid_token(v3s(&top_with(
            r#""x":"\ud800","y":{"\udc00":[1.5e400,123456789012345678901234567890,-0]},"#,
        ))),
        valid_token(v3s(&entry(&upper))),
        valid_token(v3s(&top_with(r#""unit":null,"memo":null,"#))),
        // A byte order mark is a character of the secret (JS's TextDecoder drops
        // a leading one unless told not to).
        valid_token(tok(&id_bytes, vec![p(1, "\u{feff}a", &c_bytes)], vec![]).token(&[])),
        valid_token(v3s(&top_with("\"memo\":\"\u{feff}m\","))),
    ]);
    let dleq_ws = pj.replacen(
        &format!(r#""e":"{}""#, hex::encode(hub_proofs[0].dleq.unwrap().e)),
        &format!(r#""e":"{}""#, " ".repeat(64)),
        1,
    );
    invalid.extend([
        json!({ "why": "amounts sum to 2^64", "token": tok(&id_bytes, vec![p(1 << 63, "a", &c_bytes), p(1 << 63, "b", &c_bytes)], vec![]).token(&[]) }),
        json!({ "why": "amounts sum to 2^64 in V3", "token": v3s(&entry(&format!("{two_big},{two_big}"))) }),
        json!({ "why": "V3 proof under __proto__", "token": v3s(&entry(&format!(r#"{{"__proto__":{pj}}}"#))) }),
        json!({ "why": "V3 C padded with whitespace", "token": v3s(&entry(&pj.replace(&c_hex, &format!(" {c_hex}\n")))) }),
        json!({ "why": "V3 dleq e of 64 spaces", "token": v3s(&entry(&dleq_ws)) }),
        json!({ "why": "the token under a CBOR tag", "token": Cbor::Raw(tagged_top.clone()).token(&[]) }),
        json!({ "why": "s under a tag", "token": tok(&id_bytes, vec![pr(Cbor::U(1), raw(&[0xc0, 0x61, b'a']), cb())], vec![]).token(&[]) }),
        json!({ "why": "c under a tag", "token": tok(&id_bytes, vec![pr(Cbor::U(1), Cbor::T("a".into()), raw(&tagged_c))], vec![]).token(&[]) }),
        json!({ "why": "CBOR nested 65 deep", "token": with_x(arrays(eh::MAX_CBOR_DEPTH, &[])).token(&[]) }),
        json!({ "why": "CBOR nested 65 deep, a tag counting", "token": with_x(arrays(eh::MAX_CBOR_DEPTH - 1, &[0xc6])).token(&[]) }),
        json!({ "why": "JSON nested 65 deep", "token": v3s(&top_with(&format!(r#""x":{}{},"#, "[".repeat(eh::MAX_JSON_DEPTH), "]".repeat(eh::MAX_JSON_DEPTH)))) }),
        json!({ "why": "a as a bignum of 2^64", "token": one(raw(&[0xc2, 0x49, 1, 0, 0, 0, 0, 0, 0, 0, 0])).token(&[]) }),
        json!({ "why": "a as a 17-byte bignum", "token": one(raw(&big17)).token(&[]) }),
        json!({ "why": "a as a bignum tag on an integer", "token": one(raw(&[0xc2, 0x01])).token(&[]) }),
        json!({ "why": "a as a negative bignum", "token": one(raw(&[0xc3, 0x41, 0x00])).token(&[]) }),
        json!({ "why": "a as a bignum of indefinite bytes", "token": one(raw(&[0xc2, 0x5f, 0x41, 0x01, 0xff])).token(&[]) }),
        json!({ "why": "a as a float", "token": one(raw(&[0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0])).token(&[]) }),
        json!({ "why": "a negative", "token": one(raw(&[0x20])).token(&[]) }),
        json!({ "why": "simple value 0 in an unknown field", "token": with_x(raw(&[0xe0])).token(&[]) }),
        json!({ "why": "simple value 32 in an unknown field", "token": with_x(raw(&[0xf8, 0x20])).token(&[]) }),
        json!({ "why": "a break outside an indefinite item", "token": with_x(raw(&[0xff])).token(&[]) }),
        json!({ "why": "V3 unit twice", "token": v3s(&top_with(r#""unit":"sat","unit":"sat","#)) }),
        json!({ "why": "V3 secret twice", "token": v3s(&in_proof(r#""secret":"a","#)) }),
        json!({ "why": "V3 NaN", "token": v3s(&top_with(r#""x":NaN,"#)) }),
        json!({ "why": "V3 number with a leading zero", "token": v3s(&top_with(r#""x":01,"#)) }),
        json!({ "why": "V3 lone surrogate in the memo", "token": v3s(&top_with(r#""memo":"\ud800","#)) }),
        json!({ "why": "V3 lone low surrogate in a key of the token", "token": v3s(&top_with(r#""\udc00":1,"#)) }),
        json!({ "why": "V3 lone surrogate in a key of a proof", "token": v3s(&in_proof(r#""\ud800":1,"#)) }),
        json!({ "why": "V3 control character in a string", "token": v3s(&top_with("\"x\":\"a\u{1}b\",")) }),
        json!({ "why": "V3 invalid escape", "token": v3s(&top_with(r#""x":"\q","#)) }),
        json!({ "why": "V3 amount 1.0", "token": v3s(&entry(&pj.replacen(r#""amount":1,"#, r#""amount":1.0,"#, 1))) }),
        json!({ "why": "V3 uppercase keyset id", "token": v3s(&entry(&pj.replace(&k.id, &k.id.to_uppercase()))) }),
        json!({ "why": "V3 byte order mark", "token": v3s(&format!("\u{feff}{}", entry(&pj))) }),
    ]);
    for t in &invalid {
        assert!(
            eh::parse_token(t["token"].as_str().unwrap()).is_err(),
            "{}",
            t["why"]
        );
    }

    let npub = SigningKey::from_seed("fixture-miner-0").pubkey();
    let issuance = |o: &[(u64, [u8; 33])], id: &str| {
        json!({
            "npub": npub.hex(), "keyset_id": id,
            "outputs": o.iter().map(|(a, b)| json!({ "amount": a, "B_": hex::encode(b) })).collect::<Vec<_>>(),
            "id": eh::issuance_id(&npub, id, o).hex(),
        })
    };
    let mut rev = outputs.clone();
    rev.reverse();
    let issuance_ids = json!([
        issuance(&outputs, &k.id),
        issuance(&rev, &k.id),
        issuance(&outputs[..1], &k.id),
        issuance(&outputs, &k.id[..16]),
    ]);
    let ys: Vec<[u8; 33]> = hub_proofs.iter().map(|p| p.y().unwrap()).collect();
    let redeem = |ys: &[[u8; 33]], script: &[u8]| {
        let id = eh::redeem_id(ys, script);
        json!({
            "ys": ys.iter().map(hex::encode).collect::<Vec<_>>(),
            "script": hex::encode(script),
            "id": id.hex(),
            "account": eh::redemption_account(&id).hex(),
        })
    };
    let p2wpkh = [&[0x00, 0x14][..], &[0x11; 20]].concat();
    let p2tr = [&[0x51, 0x20][..], &[0x22; 32]].concat();
    let mut ys_rev = ys.clone();
    ys_rev.reverse();
    let redeem_ids = json!([
        redeem(&ys, &p2wpkh),
        redeem(&ys_rev, &p2wpkh),
        redeem(&ys, &p2tr),
        redeem(&ys[..1], &p2wpkh)
    ]);

    let swap = |ys: &[[u8; 33]], o: &[(u64, [u8; 33])]| {
        json!({
            "ys": ys.iter().map(hex::encode).collect::<Vec<_>>(),
            "outputs": o.iter().map(|(a, b)| json!({ "amount": a, "B_": hex::encode(b) })).collect::<Vec<_>>(),
            "origin": eh::swap_origin(ys, o).hex(),
        })
    };
    let swap_origins = json!([
        swap(&ys, &outputs),
        swap(&ys_rev, &rev),
        swap(&ys[..1], &outputs),
        swap(&ys, &outputs[..1]),
    ]);

    let structured: Vec<Value> = [
        "[\"P2PK\",{}]",
        " [",
        "\t\r\n\u{c}[x",
        "\u{b}[x",
        "\u{a0}[x",
        "x[",
        "",
        "daf4dd00",
    ]
    .iter()
    .map(|s| json!({ "secret": s, "structured": eh::is_structured_secret(s) }))
    .collect();

    let modes: Vec<Value> = [
        json!([["d", "any"], ["script", "0014"]]),
        json!([["mode", "A"]]),
        json!([["d", "any"], ["mode", "B"]]),
        json!([["mode", "B", "extra"]]),
        json!([["mode", "b"]]),
        json!([["mode", "C"]]),
        json!([["mode"]]),
        json!([["mode", "A"], ["mode", "B"]]),
    ]
    .into_iter()
    .map(|tags| {
        let t: Vec<Vec<String>> = serde_json::from_value(tags.clone()).unwrap();
        match PayoutMode::from_tags(&t) {
            Ok(m) => json!({ "tags": tags, "mode": m.as_str() }),
            Err(_) => json!({ "tags": tags, "error": true }),
        }
    })
    .collect();

    let (hash_e_points, hash_e_value) = v::HASH_E;
    json!({
        "hmac_sha256": hmac,
        "hash_to_curve": htc,
        "blind": v::BLIND.iter().map(|(x, r, b)| json!({ "secret_hex": x, "r": r, "B_": b })).collect::<Vec<_>>(),
        "sign": v::SIGN.iter().map(|(k, b, c)| json!({ "k": k, "B_": b, "C_": c })).collect::<Vec<_>>(),
        "hash_e": { "points": hash_e_points, "e": hash_e_value },
        "dleq": dleq,
        "dleq_proofs": dleq_proofs,
        "keyset_ids": keyset_ids,
        "keysets": keysets,
        "flows": flows,
        "unblind_infinity": unblind_infinity,
        "tokens": { "valid": valid, "invalid": invalid },
        "issuance_ids": issuance_ids,
        "redeem_ids": redeem_ids,
        "swap_origins": swap_origins,
        "ehash_account": eh::ehash_account().hex(),
        "structured_secrets": structured,
        "binding_modes": modes,
    })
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

/// A parameter file and the federation's id, which leaves its seeds out: one from before
/// rulesets, and under `rulesets` ones that name theirs, which the id then commits.
fn network_params() -> Value {
    let legacy = r#"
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
        "#;
    let of = |text: &str| {
        let params =
            fed_sidecar::network::NetworkParams::parse(text).expect("the fixture's parameter file");
        json!({ "params": params, "federation_id": params.federation_id() })
    };
    let ruleset_2 = |max_uncles: usize| {
        let rules = format!("ruleset_version = 2\nmax_uncles = {max_uncles}\nmax_payees = 16");
        of(&legacy.replace("max_payees = 256", &rules))
    };
    let mut out = of(legacy);
    out["rulesets"] = json!([ruleset_2(3), ruleset_2(0)]);
    out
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

    // Arrangement 2 (B#6): a version 2 that turns on miner accounts, in force a
    // day after it is published, and arrangement lists no version may hold.
    let accounts_v2 = Terms {
        arrangements: vec![1, 2],
        ..terms(2, Some(&v1), c2 + hf::TERMS_DELAY_S, 200, 100)
    }
    .to_event(hub, c2, "signet");
    let arrangement_events = vec![v1.clone(), accounts_v2];
    let (arrangement_versions, arrangement_problems) =
        hf::check_terms_chain(&hub.pubkey(), &arrangement_events);
    assert!(arrangement_problems.is_empty(), "{arrangement_problems:?}");
    assert!(!arrangement_versions[0].terms.allows_miner_accounts());
    assert!(arrangement_versions[1].terms.allows_miner_accounts());
    assert!(!arrangement_versions[1]
        .terms
        .same_policy(&arrangement_versions[0].terms));
    let arrangement_invalid: Vec<Value> = [
        vec![],
        vec![0],
        vec![3],
        vec![1, 3],
        vec![1, 1],
        vec![2, 1],
        vec![2],
        vec![1, 2, 2],
        vec![255],
    ]
    .into_iter()
    .map(|a: Vec<u8>| {
        let ev = Terms {
            arrangements: a.clone(),
            ..terms(1, None, t1, 200, 100)
        }
        .to_event(hub, t1, "signet");
        let (vs, probs) = hf::check_terms_chain(&hub.pubkey(), std::slice::from_ref(&ev));
        assert_eq!((vs.len(), probs.len()), (1, 1), "{a:?}: {probs:?}");
        json!({
            "arrangements": a,
            "event": ev,
            "problems": probs.iter().map(|p| json!({ "seq": p.0, "why": p.1 })).collect::<Vec<_>>(),
        })
    })
    .collect();

    // Arrangement lists that are no list of bytes: refused as content, before
    // any rule reads them.
    let base_terms = terms(1, None, t1, 200, 100);
    let base_content = serde_json::to_string(&base_terms).unwrap();
    let arrangement_unparsable: Vec<Value> = [
        "[256]", "[-1]", "[-0]", "[true]", "[1.0]", "[1e0]", "[\"1\"]", "1", "{}", "null",
    ]
    .into_iter()
    .map(|raw| {
        let content = base_content.replacen(
            "\"arrangements\":[1]",
            &format!("\"arrangements\":{raw}"),
            1,
        );
        assert_ne!(content, base_content);
        let tags = vec![
            hubledger::nostr::tag("seq", "1"),
            hubledger::nostr::tag("effective_from", t1.to_string()),
            hubledger::nostr::tag("method", hf::METHOD),
            hubledger::nostr::tag("chain", "signet"),
        ];
        let ev = hubledger::nostr::Event::new_signed(
            hub,
            hubledger::nostr::kinds::UPSTREAM_TERMS,
            tags,
            content,
            t1,
        );
        let (vs, probs) = hf::check_terms_chain(&hub.pubkey(), std::slice::from_ref(&ev));
        assert!(vs.is_empty() && probs.len() == 1, "{raw}: {probs:?}");
        assert!(
            probs[0].1.starts_with("the event holds no terms"),
            "{raw}: {probs:?}"
        );
        json!({ "arrangements": raw, "event": ev, "problem": "the event holds no terms" })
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
            "arrangements": { "events": arrangement_events, "invalid": arrangement_invalid, "unparsable": arrangement_unparsable },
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
        "v2":{"method":sa::METHOD_V2,"days":([0,1].into_iter().chain(D..=D+8).map(|day|json!({"day":day,"params":a,"value":sa::compute_v2(&mut chain,day,&a).unwrap()})).collect::<Vec<_>>())},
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

fn work_vectors() -> Value {
    let mut l = ScoreLedger::new(3 << 62, 60).with_work_clock(100);
    let miner = hubledger::util::Key32([7; 32]);
    let rows:Vec<_>=[1,98,1,501,399,101,820,150].into_iter().map(|w|{
        let o=l.credit(miner,w);
        let header=SnapshotHeader{clock:l.clock,version:SNAPSHOT_V2,hub_npub:miner,path:Path::Federation,snapshot_seq:1,
            scale_gen:l.scale_gen,d_at_snapshot:l.d_fp,total_stored:l.total_stored,leaf_count:0,tree_root:miner,
            donation_bps_committed:0,taken_at_ms:1};
        assert_eq!(SnapshotHeader::from_bytes(&header.to_bytes()).unwrap(),header);
        json!({"weight":w,"header":header,"hex":hex::encode(header.to_bytes()),"root":hex::encode(header.hub_ledger_root()),"rescale":o.rescale})
    }).collect();
    json!({"threshold":60,"trace":rows})
}

/// Start just above the production threshold to exercise a crossing without
/// including the preceding billion quanta. Two distinct floors lose a unit.
fn production_work_vectors() -> Value {
    use hubledger::scoring::{DEFAULT_ALPHA_V2_FP, Q_WORK};
    let mut l = ScoreLedger::new(DEFAULT_ALPHA_V2_FP, 32).with_work_clock(Q_WORK);
    let initial_d = (1u128 << 32) + 32;
    l.d_fp = initial_d;
    let hub = hubledger::util::Key32([7; 32]);
    let mut witnessed = false;
    let rows:Vec<_>=[1,3,Q_WORK as u64, 901 * Q_WORK as u64+37].into_iter().enumerate().map(|(i,w)|{
        let miner = (i%2) as u8;
        let before = l.total_stored;
        let o=l.credit(hubledger::util::Key32([miner;32]),w);
        if let Some(r) = o.rescale {
            witnessed = hubledger::scoring::mul_q64(before,r.factor_fp) != o.total_after-o.credit;
        }
        let header=SnapshotHeader{clock:l.clock,version:SNAPSHOT_V2,hub_npub:hub,path:Path::Federation,snapshot_seq:i as u32+1,
            scale_gen:l.scale_gen,d_at_snapshot:l.d_fp,total_stored:l.total_stored,leaf_count:2,tree_root:hub,
            donation_bps_committed:0,taken_at_ms:1};
        json!({"miner":miner,"weight":w,"header":header,"hex":hex::encode(header.to_bytes()),"root":hex::encode(header.hub_ledger_root()),"rescale":o.rescale})
    }).collect();
    assert!(witnessed);
    json!({"initial_d":initial_d.to_string(),"threshold":32,"trace":rows})
}
