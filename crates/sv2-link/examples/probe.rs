//! Interop probe against a real SV2 pool + JDS (full-template mode).
//!
//! Connects to the pool's mining port and JDS, declares jobs built from a
//! `getblocktemplate` result (JSON file, the bare result or the RPC reply),
//! CPU-mines shares at the channel target for a while, and prints every
//! event and a summary. It never submits blocks anywhere and sends no
//! `PushSolution`.
//!
//! ```text
//! cargo run --release --example probe -- --template gbt.json \
//!     [--pool sv2-pool:33333] [--jds sv2-pool:33334] [--authority <base58>] \
//!     [--user hb-probe] [--secs 60] [--jobs 2] [--threads 2] [--hashrate 1e6] \
//!     [--ntime-step 0] [--fake-tx] [--overpay] [--update-channel]
//! ```
//!
//! Miner threads work round robin on every active job, old ones included.
//! `--ntime-step S` gives job k the template's `curtime + (k-1)·S` as
//! `min_ntime` (SRI stales earlier jobs when it changes); `--fake-tx` adds a
//! transaction the JDS cannot know to job 1 (a `ProvideMissingTransactions`
//! round, then `checkBlock` refuses it); `--overpay` makes job 1's coinbase
//! claim one satoshi too many; `--update-channel` sends `UpdateChannel` once
//! job 1 is active.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sv2_link::client::{connect, ClientConfig, Event, JobRequest, Share, TemplateTx};
use sv2_link::coinbase::{self, Hash32, Sv2Coinbase, TxOut};

struct Args {
    pool: String,
    jds: String,
    authority: String,
    user: String,
    template: String,
    secs: u64,
    jobs: u32,
    threads: u32,
    hashrate: f32,
    ntime_step: u32,
    fake_tx: bool,
    overpay: bool,
    update_channel: bool,
}

fn args() -> Args {
    let mut a = Args {
        pool: "sv2-pool:33333".into(),
        jds: "sv2-pool:33334".into(),
        authority: "9baBkAbwfo13xEdZQ8gtrnEc6crZfSQDK63fcBibBDwgayLMcrM".into(),
        user: "hb-probe".into(),
        template: String::new(),
        secs: 60,
        jobs: 2,
        threads: 2,
        hashrate: 1.0e6,
        ntime_step: 0,
        fake_tx: false,
        overpay: false,
        update_channel: false,
    };
    let v: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < v.len() {
        match v[i].as_str() {
            "--fake-tx" => a.fake_tx = true,
            "--overpay" => a.overpay = true,
            // UpdateChannel to 4x the nominal hashrate once job 1 is active
            "--update-channel" => a.update_channel = true,
            _ => {}
        }
        if ["--fake-tx", "--overpay", "--update-channel"].contains(&v[i].as_str()) {
            i += 1;
            continue;
        }
        let val = v.get(i + 1).cloned().expect("argument value");
        match v[i].as_str() {
            "--pool" => a.pool = val,
            "--jds" => a.jds = val,
            "--authority" => a.authority = val,
            "--user" => a.user = val,
            "--template" => a.template = val,
            "--secs" => a.secs = val.parse().expect("--secs"),
            "--jobs" => a.jobs = val.parse().expect("--jobs"),
            "--threads" => a.threads = val.parse().expect("--threads"),
            "--hashrate" => a.hashrate = val.parse().expect("--hashrate"),
            "--ntime-step" => a.ntime_step = val.parse().expect("--ntime-step"),
            other => panic!("unknown argument {other}"),
        }
        i += 2;
    }
    assert!(!a.template.is_empty(), "--template <gbt.json> is required");
    a
}

fn rev_hex(s: &str) -> Hash32 {
    let mut b: Vec<u8> = hex::decode(s).expect("hex");
    b.reverse();
    b.try_into().expect("32 bytes")
}

struct Template {
    version: u32,
    prev_hash: Hash32,
    nbits: u32,
    curtime: u32,
    height: u32,
    value: u64,
    witness_commitment: Vec<u8>,
    txs: Vec<TemplateTx>,
}

fn load_template(path: &str) -> Template {
    let j: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("read template")).expect("json");
    let t = if j.get("result").is_some() {
        &j["result"]
    } else {
        &j
    };
    let txs = t["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| TemplateTx {
            txid: rev_hex(x["txid"].as_str().unwrap()),
            wtxid: rev_hex(x["hash"].as_str().unwrap()),
            data: hex::decode(x["data"].as_str().unwrap()).unwrap(),
        })
        .collect();
    Template {
        version: t["version"].as_u64().unwrap() as u32,
        prev_hash: rev_hex(t["previousblockhash"].as_str().unwrap()),
        nbits: u32::from_str_radix(t["bits"].as_str().unwrap(), 16).unwrap(),
        curtime: t["curtime"].as_u64().unwrap() as u32,
        height: t["height"].as_u64().unwrap() as u32,
        value: t["coinbasevalue"].as_u64().unwrap(),
        witness_commitment: hex::decode(
            t["default_witness_commitment"]
                .as_str()
                .expect("segwit template"),
        )
        .unwrap(),
        txs,
    }
}

fn hexs(b: &[u8]) -> String {
    hex::encode(b)
}

fn display(h: &Hash32) -> String {
    let mut b = h.to_vec();
    b.reverse();
    hex::encode(b)
}

/// What the miner threads work on.
#[derive(Clone)]
struct Work {
    job: u64,
    req: JobRequest,
    prefix: Vec<u8>,
    target: Hash32,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let a = args();
    let t = load_template(&a.template);
    println!(
        "template: height {} prev {} bits {:08x} txs {} value {} sat",
        t.height,
        display(&t.prev_hash),
        t.nbits,
        t.txs.len(),
        t.value
    );

    let authority = sv2_link::parse_authority_pubkey(&a.authority).expect("authority key");
    let mut cfg = ClientConfig::new(a.pool.clone(), a.jds.clone(), authority, a.user.clone());
    cfg.nominal_hashrate = a.hashrate;
    let t0 = Instant::now();
    let (h, mut ev) = match connect(cfg).await {
        Ok(x) => x,
        Err(e) => {
            println!("CONNECT FAILED: {e}");
            std::process::exit(1);
        }
    };
    let info = h.channel_info();
    println!(
        "connected in {:?}: channel {} prefix {} X {} target {} (difficulty {:.6}) pool_flags {:#x} jds_flags {:#x}",
        t0.elapsed(),
        info.channel_id,
        hexs(&info.extranonce_prefix),
        info.extranonce_size,
        display(&info.target),
        coinbase::target_to_difficulty(&info.target),
        info.pool_flags,
        info.jds_flags
    );
    for o in &info.pool_outputs {
        println!("pool output: {} sat, script {}", o.value, hexs(&o.script));
    }

    // --fake-tx: job 1 also carries a transaction spending an outpoint that
    // does not exist. The JDS does not know it, asks for it
    // (ProvideMissingTransactions), and Core's checkBlock refuses the block;
    // nothing reaches any mempool (the JDS stages provided transactions only
    // after checkBlock passes).
    let fake = {
        let mut raw = vec![2, 0, 0, 0, 0x00, 0x01, 1];
        raw.extend_from_slice(&[0x77; 32]);
        raw.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
        raw.extend_from_slice(&1000u64.to_le_bytes());
        raw.extend_from_slice(&[1, 0x51, 1, 1, 0x01, 0, 0, 0, 0]);
        let parsed = coinbase::ParsedTx::parse(&raw).expect("fake tx");
        TemplateTx {
            txid: parsed.txid(),
            wtxid: coinbase::sha256d(&raw),
            data: raw,
        }
    };
    let build = |root: u8, info: &sv2_link::ChannelInfo| -> JobRequest {
        let mut txs = t.txs.clone();
        let mut witness_commitment = t.witness_commitment.clone();
        if a.fake_tx && root == 1 {
            txs.push(fake.clone());
            let wtxids: Vec<Hash32> = txs.iter().map(|t| t.wtxid).collect();
            witness_commitment =
                coinbase::witness_commitment_script(&coinbase::witness_commitment(&wtxids));
        }
        let mut outputs = Vec::new();
        for (i, o) in info.pool_outputs.iter().enumerate() {
            outputs.push(TxOut {
                // --overpay: job 1 claims one satoshi more than the template
                // allows (bad-cb-amount at the JDS's checkBlock).
                value: match i {
                    0 if a.overpay && root == 1 => t.value + 1,
                    0 => t.value,
                    _ => 0,
                },
                script: o.script.clone(),
            });
        }
        outputs.push(TxOut {
            value: 0,
            script: coinbase::hbr1_commitment_script(&[root; 32]),
        });
        outputs.push(TxOut {
            value: 0,
            script: witness_commitment,
        });
        let cb = Sv2Coinbase::new(
            t.height,
            Some(b"/hb-probe/"),
            info.full_extranonce_len(),
            outputs,
        )
        .expect("coinbase");
        JobRequest {
            version: t.version,
            prev_hash: t.prev_hash,
            nbits: t.nbits,
            // One min_ntime per tip keeps earlier jobs valid; --ntime-step
            // moves it per job to show what the pool does otherwise.
            min_ntime: t.curtime + (root as u32 - 1) * a.ntime_step,
            coinbase: cb,
            transactions: txs,
        }
    };

    let work: Arc<Mutex<Vec<Work>>> = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let hashes = Arc::new(AtomicU64::new(0));
    let (share_tx, mut share_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, Share)>();
    let mut threads = Vec::new();
    for th in 0..a.threads {
        let (work, stop, hashes, share_tx) =
            (work.clone(), stop.clone(), hashes.clone(), share_tx.clone());
        threads.push(std::thread::spawn(move || {
            let mut en: u32 = th << 24;
            while !stop.load(Ordering::Relaxed) {
                // Round robin over every active job, old ones included.
                let ws = work.lock().unwrap().clone();
                if ws.is_empty() {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                let w = &ws[en as usize % ws.len()];
                en = en.wrapping_add(1);
                let x = [&[0u8; 8][..], &en.to_be_bytes(), &[0u8; 4]].concat();
                let full = [&w.prefix[..], &x].concat();
                let txid = w.req.coinbase.txid(&full).unwrap();
                let txids: Vec<Hash32> = w.req.transactions.iter().map(|t| t.txid).collect();
                let root = coinbase::merkle_root(&txid, &coinbase::merkle_branch(&txids));
                let mut header = coinbase::header_bytes(
                    w.req.version,
                    &w.req.prev_hash,
                    &root,
                    w.req.min_ntime,
                    w.req.nbits,
                    0,
                );
                // a slice of the nonce space per extranonce, then check for new work
                for nonce in 0u32..(1 << 20) {
                    header[76..80].copy_from_slice(&nonce.to_le_bytes());
                    let h = coinbase::sha256d(&header);
                    if coinbase::meets_target(&h, &w.target) {
                        let s = Share {
                            nonce,
                            ntime: w.req.min_ntime,
                            version: w.req.version,
                            extranonce: x.clone(),
                        };
                        let _ = share_tx.send((w.job, s));
                    }
                }
                hashes.fetch_add(1 << 20, Ordering::Relaxed);
            }
        }));
    }
    drop(share_tx);

    let mut declared: BTreeMap<u64, (JobRequest, Instant)> = BTreeMap::new();
    let mut stats: BTreeMap<String, u64> = BTreeMap::new();
    let mut next_tag = 1u64;
    let mut tag_job: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    let mut jobs_declared = 0u32;
    let mut next_declare = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(a.secs);
    let mining_start = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    let mut draining_since: Option<Instant> = None;
    loop {
        tokio::select! {
            e = ev.recv() => {
                let Some(e) = e else { break };
                match &e {
                    Event::JobDeclared { job, missing_tx_rounds } => {
                        let since = declared.get(job).map(|(_, at)| at.elapsed());
                        println!("event: JobDeclared job {job} (DeclareMiningJob.Success after {since:?}, {missing_tx_rounds} ProvideMissingTransactions rounds)");
                    }
                    Event::JobActive { job, pool_job_id, target } => {
                        let since = declared.get(job).map(|(_, at)| at.elapsed());
                        println!(
                            "event: JobActive job {job} pool_job_id {pool_job_id} target difficulty {:.6} (SetCustomMiningJob.Success {since:?} after declare_job)",
                            coinbase::target_to_difficulty(target)
                        );
                        if let Some((req, _)) = declared.get(job) {
                            work.lock().unwrap().push(Work {
                                job: *job,
                                req: req.clone(),
                                prefix: h.channel_info().extranonce_prefix,
                                target: *target,
                            });
                        }
                        *stats.entry("jobs active".into()).or_default() += 1;
                        if a.update_channel && *job == 1 {
                            println!("UpdateChannel(nominal_hash_rate {})", a.hashrate * 4.0);
                            let _ = h.update_channel(a.hashrate * 4.0, [0xff; 32]);
                        }
                    }
                    Event::JobFailed { job, stage, code } => {
                        println!("event: JobFailed job {job} at {stage:?}: {code}");
                        *stats.entry(format!("jobs failed: {code}")).or_default() += 1;
                    }
                    Event::ShareSubmitted { .. } => *stats.entry("shares submitted".into()).or_default() += 1,
                    Event::ShareRejected { tag, seq, code } => {
                        let job = tag_job.get(tag).copied().unwrap_or_default();
                        println!("event: ShareRejected tag {tag} seq {seq} (job {job}): {code}");
                        *stats.entry(format!("job {job} shares rejected: {code}")).or_default() += 1;
                        *stats.entry(format!("shares rejected: {code}")).or_default() += 1;
                    }
                    Event::SharesAccepted { shares, last_seq, accepted_count, shares_sum } => {
                        println!("event: SubmitShares.Success last_seq {last_seq} new_submits_accepted_count {accepted_count} new_shares_sum {shares_sum} (matched {} pending)", shares.len());
                        *stats.entry("shares accepted".into()).or_default() += shares.len() as u64;
                        for (tag, _) in shares {
                            let job = tag_job.get(tag).copied().unwrap_or_default();
                            *stats.entry(format!("job {job} shares accepted")).or_default() += 1;
                        }
                    }
                    Event::SharesUnconfirmed { shares } => {
                        *stats.entry("shares unconfirmed".into()).or_default() += shares.len() as u64;
                    }
                    Event::ShareDropped { reason, .. } => *stats.entry(format!("shares dropped: {reason}")).or_default() += 1,
                    Event::Disconnected { reason } => {
                        println!("event: Disconnected: {reason}");
                    }
                    Event::TargetChanged { target } => println!(
                        "event: SetTarget, difficulty {:.6} (binds to jobs set from now on)",
                        coinbase::target_to_difficulty(target)
                    ),
                    other => println!("event: {other:?}"),
                }
            }
            s = share_rx.recv(), if draining_since.is_none() => {
                if let Some((job, s)) = s {
                    let _ = h.submit_share(job, s, next_tag);
                    tag_job.insert(next_tag, job);
                    next_tag += 1;
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                if draining_since.is_none() && now >= deadline {
                    stop.store(true, Ordering::Relaxed);
                    draining_since = Some(now);
                    println!("stopping; waiting 5 s for verdicts");
                } else if let Some(d) = draining_since {
                    if now.duration_since(d) > Duration::from_secs(5) {
                        h.close();
                    }
                } else if jobs_declared < a.jobs && now >= next_declare {
                    let req = build(jobs_declared as u8 + 1, &h.channel_info());
                    match h.declare_job(req.clone()) {
                        Ok(id) => {
                            println!("declare_job -> job {id} (root byte {})", jobs_declared + 1);
                            declared.insert(id, (req, Instant::now()));
                        }
                        Err(e) => println!("declare_job failed: {e}"),
                    }
                    jobs_declared += 1;
                    next_declare = now + Duration::from_secs((a.secs / a.jobs as u64).max(1));
                }
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    for t in threads {
        let _ = t.join();
    }
    let secs = mining_start.elapsed().as_secs_f64();
    println!(
        "summary: {:.1} s, ~{:.2} MH/s",
        secs,
        hashes.load(Ordering::Relaxed) as f64 / secs / 1e6
    );
    for (k, v) in stats {
        println!("  {k}: {v}");
    }
}
