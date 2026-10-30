//! A minimal Stratum V1 pool on the simulated chain with P2Poolv2's session
//! layout: a 4-byte extranonce1 and an 8-byte extranonce2, version rolling as
//! `(job_version & !mask) | (bits & mask)`, a fixed session difficulty, and
//! blocks submitted when a share meets the chain target. It stands in for a
//! P2Poolv2 node's stratum interface in tests of the hub's upstream mode
//! (ADR-005). The coinbase pays `payout_script` in full. Like the HashBridge
//! P2Poolv2 patch, it pushes a 36-byte pool signature in the scriptSig, which a
//! session may replace with `mining.set_pool_signature` (same length only).

use crate::chain::{SimChain, SUBSIDY};
use hub_api::chain::ChainBackend;
use hubledger::btc::{self, Header, TxOut};
use hubledger::target::{meets, target_from_difficulty};
use hubledger::Key32;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

pub const EN1: usize = 4;
pub const EN2: usize = 8;
const MASK: u32 = 0x1fff_e000;
/// The configured signature: 36 bytes, the size of `"HBR1" || root`.
pub const DEFAULT_SIGNATURE: &[u8; 36] = b"HBR1-pool-sim-configured-signature..";

#[derive(Debug, Default)]
pub struct PoolStats {
    /// `(username, share hash)` of every accepted share.
    pub accepted: Vec<(String, Key32)>,
    pub rejected: u64,
    pub blocks: Vec<Key32>,
    /// Signatures sessions set, in order.
    pub signatures: Vec<Vec<u8>>,
    /// Pool signature in each block's coinbase.
    pub block_signatures: Vec<Vec<u8>>,
}

struct PoolJob {
    id: String,
    prev: [u8; 32],
    coinb1: Vec<u8>,
    coinb2: Vec<u8>,
    version: u32,
    bits: u32,
    time: u32,
}

/// Serve the pool on `listener` until the process ends.
pub async fn serve(
    listener: TcpListener,
    chain: Arc<SimChain>,
    payout_script: Vec<u8>,
    difficulty: f64,
    stats: Arc<Mutex<PoolStats>>,
) {
    let en1 = Arc::new(AtomicU32::new(0x0a00_0000));
    // Sessions live in a JoinSet so aborting `serve` drops every connection.
    let mut sessions = tokio::task::JoinSet::new();
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            return;
        };
        let s = (chain.clone(), payout_script.clone(), stats.clone());
        let id = en1.fetch_add(1, Ordering::Relaxed);
        sessions.spawn(async move {
            let _ = session(sock, id.to_be_bytes(), s.0, s.1, difficulty, s.2).await;
        });
    }
}

fn job(chain: &SimChain, payout_script: &[u8], n: u64, signature: &[u8]) -> PoolJob {
    let t = chain.template().expect("sim template");
    let outs = [TxOut {
        value: SUBSIDY,
        script: payout_script.to_vec(),
    }];
    let (coinb1, coinb2) = btc::coinbase_parts_tagged(t.height, &outs, EN1 + EN2, signature);
    PoolJob {
        id: format!("{n:x}"),
        prev: t.prev_hash,
        coinb1,
        coinb2,
        version: t.version,
        bits: t.bits,
        time: t.curtime,
    }
}

fn notify(j: &PoolJob) -> String {
    json!({"id": null, "method": "mining.notify", "params": [
        j.id, btc::stratum_prevhash(&j.prev), hex::encode(&j.coinb1), hex::encode(&j.coinb2),
        [], format!("{:08x}", j.version), format!("{:08x}", j.bits), format!("{:08x}", j.time), true
    ]})
    .to_string()
        + "\n"
}

async fn session(
    sock: TcpStream,
    en1: [u8; EN1],
    chain: Arc<SimChain>,
    payout_script: Vec<u8>,
    difficulty: f64,
    stats: Arc<Mutex<PoolStats>>,
) -> anyhow::Result<()> {
    let (r, mut w) = sock.into_split();
    let mut lines = BufReader::new(r).lines();
    let target = target_from_difficulty(difficulty);
    let mut jobs: Vec<PoolJob> = Vec::new();
    let mut n = 0u64;
    let mut authorized = false;
    let mut signature = DEFAULT_SIGNATURE.to_vec();
    let mut resend = false;
    let mut poll = tokio::time::interval(Duration::from_millis(100));
    loop {
        tokio::select! {
            l = lines.next_line() => {
                let Some(l) = l? else { return Ok(()) };
                let v: Value = serde_json::from_str(&l)?;
                let id = v["id"].clone();
                let reply = match v["method"].as_str().unwrap_or("") {
                    "mining.configure" => json!({"id": id, "result": {"version-rolling": true, "version-rolling.mask": format!("{MASK:08x}")}, "error": null}),
                    "mining.subscribe" => json!({"id": id, "result": [[], hex::encode(en1), EN2], "error": null}),
                    "mining.authorize" => {
                        authorized = true;
                        json!({"id": id, "result": true, "error": null})
                    }
                    "mining.set_pool_signature" => {
                        match hex::decode(v["params"][0].as_str().unwrap_or("")) {
                            Ok(s) if s.len() == DEFAULT_SIGNATURE.len() => {
                                stats.lock().unwrap().signatures.push(s.clone());
                                signature = s;
                                resend = true;
                                json!({"id": id, "result": true, "error": null})
                            }
                            _ => json!({"id": id, "result": null, "error": [20, "bad pool signature", null]}),
                        }
                    }
                    "mining.submit" => {
                        let p = &v["params"];
                        let user = p[0].as_str().unwrap_or("").to_string();
                        let found = jobs.iter().find(|j| Some(j.id.as_str()) == p[1].as_str());
                        let hexu32 = |i: usize| u32::from_str_radix(p[i].as_str().unwrap_or(""), 16).ok();
                        let en2 = hex::decode(p[2].as_str().unwrap_or("")).unwrap_or_default();
                        match (found, hexu32(3), hexu32(4), hexu32(5)) {
                            (Some(j), Some(ntime), Some(nonce), Some(vbits)) if en2.len() == EN2 => {
                                let cb = btc::assemble_coinbase(&j.coinb1, &en1, &en2, &j.coinb2);
                                let header = Header {
                                    version: (j.version & !MASK) | (vbits & MASK),
                                    prev_hash: j.prev,
                                    merkle_root: btc::txid(&cb),
                                    time: ntime,
                                    bits: j.bits,
                                    nonce,
                                };
                                let hash = header.hash();
                                if meets(&hash, target) {
                                    let mut s = stats.lock().unwrap();
                                    s.accepted.push((user, Key32(hash)));
                                    if meets(&hash, hubledger::target::from_compact(j.bits)) {
                                        let block = btc::block_bytes(&header, &cb, false, &[]);
                                        if let Ok(None) = chain.submit_block(&block) {
                                            s.blocks.push(Key32(hash));
                                            // coinb2 opens with the signature push: length, then bytes.
                                            s.block_signatures.push(j.coinb2[1..1 + DEFAULT_SIGNATURE.len()].to_vec());
                                        }
                                    }
                                    json!({"id": id, "result": true, "error": null})
                                } else {
                                    stats.lock().unwrap().rejected += 1;
                                    json!({"id": id, "result": null, "error": [23, "Low difficulty share", null]})
                                }
                            }
                            _ => {
                                stats.lock().unwrap().rejected += 1;
                                json!({"id": id, "result": null, "error": [21, "Job not found", null]})
                            }
                        }
                    }
                    _ => json!({"id": id, "result": null, "error": [20, "unknown method", null]}),
                };
                w.write_all((reply.to_string() + "\n").as_bytes()).await?;
                if authorized && jobs.is_empty() {
                    let d = json!({"id": null, "method": "mining.set_difficulty", "params": [difficulty]});
                    w.write_all((d.to_string() + "\n").as_bytes()).await?;
                    resend = true;
                }
                if authorized && resend {
                    resend = false;
                    jobs.push(job(&chain, &payout_script, n, &signature));
                    n += 1;
                    if jobs.len() > 8 {
                        jobs.remove(0);
                    }
                    w.write_all(notify(jobs.last().unwrap()).as_bytes()).await?;
                }
            }
            _ = poll.tick() => {
                let Some(last) = jobs.last() else { continue };
                if chain.tip()?.1 != last.prev {
                    jobs.push(job(&chain, &payout_script, n, &signature));
                    n += 1;
                    if jobs.len() > 8 {
                        jobs.remove(0);
                    }
                    w.write_all(notify(jobs.last().unwrap()).as_bytes()).await?;
                }
            }
        }
    }
}
