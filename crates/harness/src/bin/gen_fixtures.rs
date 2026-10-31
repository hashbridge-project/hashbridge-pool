//! Regenerate `fixtures/v1/*.json` (Phase plan 1.1, 1.2, 2.2). Deterministic:
//! running it twice gives byte-identical files. `tools/pyledger` must reproduce
//! every hash, signature, score and payout in them.
//!
//!   scripts/cargo.sh run -p harness --bin gen-fixtures -- fixtures/v1

use anyhow::Result;
use fed_sidecar::payout::fixture_cases;
use hubledger::due::{miner_due, weighted_donation_bps};
use hubledger::merkle;
use hubledger::scoring::ScoreLedger;
use hubledger::target::share_weight;
use hubledger::types::{LedgerLeaf, Path, Receipt, Rescale, SnapshotHeader};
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
        // Snapshots after shares 6, 13 and 19.
        if [6u64, 13, 19].contains(&i) {
            snapshot_seq += 1;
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
                    }
                })
                .collect();
            let (hashes, root) = merkle::build(&mut leaves);
            let bps: Vec<(u128, u16)> = leaves
                .iter()
                .enumerate()
                .map(|(j, l)| (l.stored_score, [100u16, 0, 250, 100][j % 4]))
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
        }),
    )?;

    let cases: Vec<Value> = fixture_cases(0x4842_5030, 100)
        .into_iter()
        .map(|c| {
            let r = c.run();
            json!({ "input": c, "output": r })
        })
        .collect();
    write(
        &dir,
        "payout.json",
        &json!({ "seed": 0x4842_5030u64, "cases": cases }),
    )?;

    // TDR 05: payee lists, the dust fold and the output cap, and how a hub
    // derives its list from a snapshot.
    let windows: Vec<Value> = fed_sidecar::payee::list_cases(0x4842_5031, 40)
        .into_iter()
        .map(|c| {
            let r = c.run();
            json!({ "input": c, "output": r })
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
            "seeds": [0x4842_5031u64, 0x4842_5032u64],
            "windows": windows,
            "derive": derive,
        }),
    )?;
    Ok(())
}
