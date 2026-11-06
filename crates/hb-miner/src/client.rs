//! A small multi-threaded CPU Stratum V1 miner. Real hashrate is negligible; it
//! exists to drive hubs on signet/regtest and in the devnet with real proof of work.

use anyhow::{anyhow, bail, Context, Result};
use hubledger::btc::{self, Header};
use hubledger::target::{meets, target_from_difficulty, U256};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct MinerConfig {
    /// `host:port` (a `stratum+tcp://` prefix is accepted).
    pub url: String,
    pub user: String,
    pub password: String,
    pub threads: usize,
}

#[derive(Debug, Default)]
pub struct MinerStats {
    pub accepted: AtomicU64,
    pub rejected: AtomicU64,
    /// Refused as stale (Stratum error 21: the job is gone, or its tip is),
    /// not counted in `rejected`.
    pub stale: AtomicU64,
    pub submitted: AtomicU64,
    pub hashes: AtomicU64,
    pub jobs: AtomicU64,
}

#[derive(Clone)]
struct Work {
    gen: u64,
    job_id: String,
    prev_hash: [u8; 32],
    coinb1: Vec<u8>,
    coinb2: Vec<u8>,
    branch: Vec<[u8; 32]>,
    version: u32,
    bits: u32,
    ntime: u32,
    target: U256,
}

struct Shared {
    work: RwLock<Option<Work>>,
    gen: AtomicU64,
    en1: RwLock<Vec<u8>>,
    writer: Mutex<TcpStream>,
    next_id: AtomicU64,
    stop: Arc<AtomicBool>,
}

fn strip(url: &str) -> &str {
    url.trim_start_matches("stratum+tcp://")
        .trim_end_matches('/')
}

fn send(s: &Shared, method: &str, params: Value) -> Result<u64> {
    let id = s.next_id.fetch_add(1, Ordering::Relaxed);
    let mut line = json!({ "id": id, "method": method, "params": params }).to_string();
    line.push('\n');
    s.writer.lock().unwrap().write_all(line.as_bytes())?;
    Ok(id)
}

fn hex_u32(v: &Value) -> Result<u32> {
    Ok(u32::from_str_radix(
        v.as_str().ok_or_else(|| anyhow!("expected hex string"))?,
        16,
    )?)
}

/// No Stratum message comes near this; a hub that sends a longer line is cut off.
const MAX_LINE: usize = 1 << 20;

/// Read up to a newline into `line`: `true` once it holds one whole line, `false`
/// on a read timeout, with what came so far kept in `line` for the next call.
fn read_line(r: &mut impl BufRead, line: &mut Vec<u8>) -> Result<bool> {
    let room = (MAX_LINE + 1).saturating_sub(line.len()) as u64;
    match Read::take(r, room).read_until(b'\n', line) {
        Ok(0) if line.is_empty() => Err(anyhow!("hub closed the connection")),
        Ok(_) if line.last() == Some(&b'\n') => Ok(true),
        Ok(_) if line.len() > MAX_LINE => Err(anyhow!("hub sent a line over {MAX_LINE} bytes")),
        Ok(_) => Err(anyhow!("hub closed the connection")),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}

/// Mine until `stop` is set or the connection drops.
pub fn mine(cfg: &MinerConfig, stop: Arc<AtomicBool>, stats: Arc<MinerStats>) -> Result<()> {
    let sock = TcpStream::connect(strip(&cfg.url))
        .with_context(|| format!("connecting to {}", cfg.url))?;
    sock.set_nodelay(true).ok();
    sock.set_read_timeout(Some(Duration::from_millis(500)))?;
    let shared = Arc::new(Shared {
        work: RwLock::new(None),
        gen: AtomicU64::new(0),
        en1: RwLock::new(vec![]),
        writer: Mutex::new(sock.try_clone()?),
        next_id: AtomicU64::new(1),
        stop: stop.clone(),
    });
    let sub_id = send(&shared, "mining.subscribe", json!(["hb-miner/0.1"]))?;
    let auth_id = send(&shared, "mining.authorize", json!([cfg.user, cfg.password]))?;

    let mut handles = Vec::new();
    for t in 0..cfg.threads.max(1) {
        let (sh, st, user) = (shared.clone(), stats.clone(), cfg.user.clone());
        handles.push(std::thread::spawn(move || grind(t as u32, sh, st, user)));
    }

    let mut reader = BufReader::new(sock);
    let mut diff = 1.0f64;
    let mut line = Vec::new();
    let result = loop {
        if stop.load(Ordering::Relaxed) {
            break Ok(());
        }
        match read_line(&mut reader, &mut line) {
            Ok(true) => {}
            // A read timeout, the line so far kept for the next read.
            Ok(false) => continue,
            Err(e) => break Err(e),
        }
        let msg = serde_json::from_slice::<Value>(&line);
        line.clear();
        let Ok(msg) = msg else {
            continue;
        };
        let id = msg["id"].as_u64();
        match msg["method"].as_str() {
            Some("mining.set_difficulty") => {
                diff = msg["params"][0].as_f64().unwrap_or(diff);
                if let Some(w) = shared.work.write().unwrap().as_mut() {
                    w.target = target_from_difficulty(diff);
                    w.gen = shared.gen.fetch_add(1, Ordering::SeqCst) + 1;
                }
            }
            Some("mining.notify") => {
                let p = &msg["params"];
                let w = (|| -> Result<Work> {
                    Ok(Work {
                        gen: shared.gen.fetch_add(1, Ordering::SeqCst) + 1,
                        job_id: p[0].as_str().unwrap_or("").to_string(),
                        prev_hash: btc::prevhash_from_stratum(p[1].as_str().unwrap_or(""))?,
                        coinb1: hex::decode(p[2].as_str().unwrap_or(""))?,
                        coinb2: hex::decode(p[3].as_str().unwrap_or(""))?,
                        branch: p[4]
                            .as_array()
                            .cloned()
                            .unwrap_or_default()
                            .iter()
                            .map(|h| {
                                let mut b = [0u8; 32];
                                hex::decode_to_slice(h.as_str().unwrap_or(""), &mut b).map(|_| b)
                            })
                            .collect::<Result<_, _>>()?,
                        version: hex_u32(&p[5])?,
                        bits: hex_u32(&p[6])?,
                        ntime: hex_u32(&p[7])?,
                        target: target_from_difficulty(diff),
                    })
                })();
                match w {
                    Ok(w) => {
                        stats.jobs.fetch_add(1, Ordering::Relaxed);
                        *shared.work.write().unwrap() = Some(w);
                    }
                    Err(e) => tracing::warn!("bad notify: {e}"),
                }
            }
            None if id == Some(sub_id) => {
                let en1 = msg["result"][1].as_str().unwrap_or("");
                *shared.en1.write().unwrap() = hex::decode(en1)?;
                if msg["result"][2].as_u64() != Some(btc::EXTRANONCE2_SIZE as u64) {
                    break Err(anyhow!("unsupported extranonce2 size"));
                }
            }
            None if id == Some(auth_id) => {
                if msg["result"] != json!(true) {
                    break Err(anyhow!("authorization failed: {}", msg["error"]));
                }
            }
            None => {
                if msg["result"] == json!(true) {
                    stats.accepted.fetch_add(1, Ordering::Relaxed);
                } else if msg["error"][0] == json!(21) {
                    stats.stale.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!("share stale: {}", msg["error"]);
                } else if !msg["error"].is_null() {
                    stats.rejected.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!("share rejected: {}", msg["error"]);
                }
            }
            _ => {}
        }
    };
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }
    result
}

fn grind(thread: u32, sh: Arc<Shared>, stats: Arc<MinerStats>, user: String) {
    let mut en2_counter: u32 = 0;
    while !sh.stop.load(Ordering::Relaxed) {
        let Some(w) = sh.work.read().unwrap().clone() else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        let en1 = sh.en1.read().unwrap().clone();
        if en1.is_empty() {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        en2_counter = en2_counter.wrapping_add(1);
        let en2 = ((thread << 24) | (en2_counter & 0x00ff_ffff)).to_be_bytes();
        let cb = btc::assemble_coinbase(&w.coinb1, &en1, &en2, &w.coinb2);
        let merkle_root = btc::merkle_root_from_branch(&btc::txid(&cb), &w.branch);
        let ntime = w.ntime.max((hubledger::util::now_ms() / 1000) as u32);
        let mut header = Header {
            version: w.version,
            prev_hash: w.prev_hash,
            merkle_root,
            time: ntime,
            bits: w.bits,
            nonce: 0,
        };
        let mut bytes = header.to_bytes();
        let mut n: u32 = 0;
        loop {
            bytes[76..80].copy_from_slice(&n.to_le_bytes());
            let h = hubledger::sha256d(&bytes);
            if meets(&h, w.target) {
                header.nonce = n;
                stats.submitted.fetch_add(1, Ordering::Relaxed);
                let _ = send(
                    &sh,
                    "mining.submit",
                    json!([
                        user,
                        w.job_id,
                        hex::encode(en2),
                        format!("{ntime:08x}"),
                        format!("{n:08x}")
                    ]),
                );
            }
            n = n.wrapping_add(1);
            if n % 4096 == 0 {
                stats.hashes.fetch_add(4096, Ordering::Relaxed);
                if sh.gen.load(Ordering::Relaxed) != w.gen || sh.stop.load(Ordering::Relaxed) {
                    break;
                }
            }
            if n == 0 {
                break; // nonce space exhausted: roll extranonce2
            }
        }
    }
}

/// Mine with reconnects until `stop`.
pub fn mine_forever(cfg: &MinerConfig, stop: Arc<AtomicBool>, stats: Arc<MinerStats>) {
    while !stop.load(Ordering::Relaxed) {
        let inner = Arc::new(AtomicBool::new(false));
        let watcher = {
            let (stop, inner) = (stop.clone(), inner.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) && !inner.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(100));
                }
                inner.store(true, Ordering::Relaxed);
            })
        };
        if let Err(e) = mine(cfg, inner.clone(), stats.clone()) {
            tracing::warn!("miner {}: {e:#}; reconnecting", cfg.user);
            std::thread::sleep(Duration::from_secs(1));
        }
        inner.store(true, Ordering::Relaxed);
        let _ = watcher.join();
    }
}

/// Fail fast if a stratum URL is obviously malformed.
pub fn check_url(url: &str) -> Result<()> {
    if !strip(url).contains(':') {
        bail!("stratum URL must be host:port");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_whole_and_bounded() {
        let mut r = std::io::Cursor::new(b"{\"id\":1}\n{\"id\"".to_vec());
        let mut line = Vec::new();
        assert!(read_line(&mut r, &mut line).unwrap());
        assert_eq!(line, b"{\"id\":1}\n");
        line.clear();
        // The rest never ends in a newline: the hub went away mid-line.
        assert!(read_line(&mut r, &mut line).is_err());
        // A hub that never ends a line is cut off, not read into memory for ever.
        let mut endless = std::io::repeat(b'x');
        let mut r = BufReader::new(&mut endless);
        let mut line = Vec::new();
        let e = read_line(&mut r, &mut line).unwrap_err();
        assert!(e.to_string().contains("over"), "{e}");
        assert!(line.len() <= MAX_LINE + 1);
    }
}
