//! A minimal P2Poolv2 node on the simulated chain, for tests of the hub's
//! upstream mode (ADR-005).
//!
//! **Stratum** with P2Poolv2's session layout: a 4-byte extranonce1 and an
//! 8-byte extranonce2, version rolling as `(job_version & !mask) | (bits & mask)`,
//! and a fixed session difficulty. Like the HashBridge P2Poolv2 patch, it
//! pushes a 36-byte pool signature in the scriptSig, which a session may
//! replace with `mining.set_pool_signature` (same length only).
//!
//! **A linear sharechain.** Every accepted share extends the share its job was
//! built on and pays to the session's username, a Bitcoin address. A job's
//! coinbase pays the window of its parent share by the ADR-004 rule
//! ([`fed_sidecar::p2pool::window`] with [`SIM_PARAMS`]); before the first share
//! it pays `genesis_script`. A share meeting the chain target is submitted as a
//! block (only when it extends the tip; the sim keeps no orphans). When
//! `other_every` is set, every that many shares a share paying [`other_address`]
//! follows, so windows have more than one payee. No uncles.
//!
//! **The hub IPC** ([`serve_ipc`]): the same pool behind the HashBridge node's
//! version 3 link (ADR-006 steps 3 and 4) instead of Stratum. Its shares carry
//! the payee list of the hub's latest `SetRoot`, and coinbases pay windows by
//! the lists, with the dust fold and output cap (TDR 05).
//!
//! **The read API** ([`serve_api`]): `/chain_info`, `/shares`, `/share_headers`
//! and `/share?hash=` in P2Poolv2 v0.16.2's JSON shapes, as far as
//! `hub_api::p2pool_api` reads them.

use crate::chain::{SimChain, SUBSIDY};
use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use fed_sidecar::node_ipc;
use fed_sidecar::p2pool::{self, NodeShare, ShareIndex, WindowParams};
use fed_sidecar::payee::{self, Limits, Payee};
use hub_api::chain::ChainBackend;
use hubledger::btc::{self, display_hex, script_to_address, Header, TxOut};
use hubledger::target::U256;
use hubledger::target::{meets, target_from_difficulty, to_compact};
use hubledger::Key32;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

pub const EN1: usize = 4;
pub const EN2: usize = 8;
const MASK: u32 = 0x1fff_e000;
/// The configured signature: 36 bytes, the size of `"HBR1" || root`.
pub const DEFAULT_SIGNATURE: &[u8; 36] = b"HBR1-pool-sim-configured-signature..";
/// A short window so tests reach the maturity skip.
pub const SIM_PARAMS: WindowParams = WindowParams {
    maturity_skip: 4,
    window_shares: 40,
};
const CHAIN: &str = "regtest";

/// Payee of the shares the sim adds itself.
pub fn other_address() -> String {
    let mut script = vec![0x00, 0x14];
    script.extend_from_slice(&[0x11; 20]);
    address_for(&script)
}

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

/// A share as the API serves it.
#[derive(Debug, Clone)]
struct SimShare {
    share: NodeShare,
    address: String,
    header: Header,
}

/// The sharechain: shares in height order, all on one chain.
pub struct Sharechain {
    genesis_script: Vec<u8>,
    other_every: u32,
    shares: Vec<SimShare>,
    index: ShareIndex,
    by_hash: HashMap<Key32, usize>,
}

impl Sharechain {
    pub fn new(genesis_script: Vec<u8>, other_every: u32) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            genesis_script,
            other_every,
            shares: vec![],
            index: ShareIndex::default(),
            by_hash: HashMap::new(),
        }))
    }

    pub fn len(&self) -> usize {
        self.shares.len()
    }

    pub fn is_empty(&self) -> bool {
        self.shares.is_empty()
    }

    fn tip(&self) -> Option<&SimShare> {
        self.shares.last()
    }

    /// The coinbase outputs a share on top of `parent` pays.
    fn outputs(&self, parent: Option<Key32>) -> Vec<TxOut> {
        let Some(parent) = parent.and_then(|p| self.index.get(&p)) else {
            return vec![TxOut {
                value: SUBSIDY,
                script: self.genesis_script.clone(),
            }];
        };
        // The paying share is the one that will extend `parent`.
        let paying = NodeShare {
            hash: Key32::default(),
            prev: parent.hash,
            height: parent.height + 1,
            bits: 0,
            payee: vec![],
            payees: vec![],
            uncles: vec![],
            btc_hash: Key32::default(),
        };
        let win: Vec<_> = p2pool::window(&self.index, &paying, CHAIN, SIM_PARAMS)
            .expect("sim window")
            .into_iter()
            .map(|w| w.0)
            .collect();
        payee::compute(&win, SUBSIDY, None, None, CHAIN, &Limits::for_chain(CHAIN))
            .expect("sim payout")
            .outputs
    }

    fn push(&mut self, address: String, header: Header, bits: u32, payees: Vec<Payee>) {
        let height = self.shares.len() as u32;
        let prev = self.tip().map(|t| t.share.hash).unwrap_or_default();
        let btc_hash = Key32(header.hash());
        let share = NodeShare {
            hash: Key32(hubledger::sha256(&[&btc_hash.0[..], b"share"].concat())),
            prev,
            height,
            bits,
            payee: btc::address_to_script(&address, Some(CHAIN)).expect("payee address"),
            payees,
            uncles: vec![],
            btc_hash,
        };
        self.by_hash.insert(share.hash, self.shares.len());
        self.index.insert(share.clone());
        self.shares.push(SimShare {
            share,
            address,
            header,
        });
    }

    /// Add a share that extends `parent`; one that does not is an orphan and
    /// is dropped, as P2Poolv2 would not confirm it.
    fn add(
        &mut self,
        parent: Option<Key32>,
        address: String,
        header: Header,
        bits: u32,
        payees: Vec<Payee>,
    ) -> bool {
        if parent != self.tip().map(|t| t.share.hash) {
            return false;
        }
        self.push(address, header, bits, payees);
        if self.other_every > 0 && self.shares.len() as u32 % self.other_every == 0 {
            // Not a real header: only its hash has to be unique.
            let other = Header {
                nonce: header.nonce ^ 0x5a5a_5a5a,
                time: header.time ^ 1,
                ..header
            };
            self.push(other_address(), other, bits, vec![]);
        }
        true
    }
}

struct PoolJob {
    id: String,
    parent: Option<Key32>,
    /// The list its shares commit.
    payees: Vec<Payee>,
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
    sharechain: Arc<Mutex<Sharechain>>,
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
        let s = (chain.clone(), sharechain.clone(), stats.clone());
        let id = en1.fetch_add(1, Ordering::Relaxed);
        sessions.spawn(async move {
            let _ = session(sock, id.to_be_bytes(), s.0, s.1, difficulty, s.2).await;
        });
    }
}

fn job(chain: &SimChain, sc: &Sharechain, n: u64, signature: &[u8], payees: &[Payee]) -> PoolJob {
    let t = chain.template().expect("sim template");
    let parent = sc.tip().map(|s| s.share.hash);
    let outs = sc.outputs(parent);
    let (coinb1, coinb2) = btc::coinbase_parts_tagged(t.height, &outs, EN1 + EN2, signature);
    PoolJob {
        id: format!("{n:x}"),
        parent,
        payees: payees.to_vec(),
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
    sharechain: Arc<Mutex<Sharechain>>,
    difficulty: f64,
    stats: Arc<Mutex<PoolStats>>,
) -> anyhow::Result<()> {
    let (r, mut w) = sock.into_split();
    let mut lines = BufReader::new(r).lines();
    let target = target_from_difficulty(difficulty);
    let share_bits = to_compact(target);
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
                                let sub = Submission { en1, en2, ntime, nonce, vbits };
                                match take_share(&chain, &sharechain, &stats, j, &sub, user, target, share_bits) {
                                    Ok((_, added)) => {
                                        resend |= added;
                                        json!({"id": id, "result": true, "error": null})
                                    }
                                    Err(_) => json!({"id": id, "result": null, "error": [23, "Low difficulty share", null]}),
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
                    let j = job(&chain, &sharechain.lock().unwrap(), n, &signature, &[]);
                    jobs.push(j);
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
                    let j = job(&chain, &sharechain.lock().unwrap(), n, &signature, &[]);
                    jobs.push(j);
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

/// A share's submitted fields.
struct Submission {
    en1: [u8; EN1],
    en2: Vec<u8>,
    ntime: u32,
    nonce: u32,
    vbits: u32,
}

/// Check a share against its job. Meeting the session target, it is recorded
/// and added to the sharechain, and at the block target submitted as a block.
/// Returns its hash and whether it extended the chain.
#[allow(clippy::too_many_arguments)]
fn take_share(
    chain: &SimChain,
    sharechain: &Mutex<Sharechain>,
    stats: &Mutex<PoolStats>,
    j: &PoolJob,
    sub: &Submission,
    user: String,
    target: U256,
    share_bits: u32,
) -> Result<(Key32, bool), &'static str> {
    let cb = btc::assemble_coinbase(&j.coinb1, &sub.en1, &sub.en2, &j.coinb2);
    let header = Header {
        version: (j.version & !MASK) | (sub.vbits & MASK),
        prev_hash: j.prev,
        merkle_root: btc::txid(&cb),
        time: sub.ntime,
        bits: j.bits,
        nonce: sub.nonce,
    };
    let hash = header.hash();
    let mut s = stats.lock().unwrap();
    if !meets(&hash, target) {
        s.rejected += 1;
        return Err("below the share chain target");
    }
    s.accepted.push((user.clone(), Key32(hash)));
    let added =
        sharechain
            .lock()
            .unwrap()
            .add(j.parent, user, header, share_bits, j.payees.clone());
    if added && meets(&hash, hubledger::target::from_compact(j.bits)) {
        let block = btc::block_bytes(&header, &cb, false, &[]);
        if let Ok(None) = chain.submit_block(&block) {
            s.blocks.push(Key32(hash));
            // coinb2 opens with the signature push: length, then bytes.
            s.block_signatures
                .push(j.coinb2[1..1 + DEFAULT_SIGNATURE.len()].to_vec());
        }
    }
    Ok((Key32(hash), added))
}

/// Serve the HashBridge node's hub IPC (ADR-006 step 3, version 2) on
/// `listener`: the same sharechain and checks as [`serve`], with work pushed
/// only after the hub's `SetRoot` and the root committed as the scriptSig's
/// `"HBR1" || root`. `token` must match the hub's `Hello`.
pub async fn serve_ipc(
    listener: TcpListener,
    chain: Arc<SimChain>,
    sharechain: Arc<Mutex<Sharechain>>,
    difficulty: f64,
    stats: Arc<Mutex<PoolStats>>,
    token: String,
) {
    let en1 = Arc::new(AtomicU32::new(0x0b00_0000));
    let mut sessions = tokio::task::JoinSet::new();
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            return;
        };
        let s = (
            chain.clone(),
            sharechain.clone(),
            stats.clone(),
            token.clone(),
        );
        let id = en1.fetch_add(1, Ordering::Relaxed);
        sessions.spawn(async move {
            let _ = ipc_session(sock, id.to_be_bytes(), s.0, s.1, difficulty, s.2, s.3).await;
        });
    }
}

async fn ipc_send(w: &mut OwnedWriteHalf, id: u64, msg: node_ipc::Msg) -> anyhow::Result<()> {
    w.write_all(&node_ipc::encode(id, msg)).await?;
    Ok(())
}

async fn ipc_recv(r: &mut OwnedReadHalf) -> anyhow::Result<Option<node_ipc::Envelope>> {
    let mut header = [0u8; 4];
    if r.read_exact(&mut header).await.is_err() {
        return Ok(None);
    }
    let mut body = vec![0u8; node_ipc::frame_len(header)?];
    r.read_exact(&mut body).await?;
    Ok(Some(node_ipc::decode_body(&body)?))
}

fn work_msg(j: &PoolJob, share_bits: u32, snapshot_seq: u32) -> node_ipc::Msg {
    node_ipc::Msg::Work {
        job_id: j.id.clone(),
        prevhash: btc::stratum_prevhash(&j.prev),
        coinb1: hex::encode(&j.coinb1),
        coinb2: hex::encode(&j.coinb2),
        merkle_branch: vec![],
        version: format!("{:08x}", j.version),
        nbits: format!("{:08x}", j.bits),
        ntime: format!("{:08x}", j.time),
        clean: true,
        share_bits,
        snapshot_seq,
    }
}

async fn ipc_session(
    sock: TcpStream,
    en1: [u8; EN1],
    chain: Arc<SimChain>,
    sharechain: Arc<Mutex<Sharechain>>,
    difficulty: f64,
    stats: Arc<Mutex<PoolStats>>,
    token: String,
) -> anyhow::Result<()> {
    use node_ipc::Msg;
    let (mut r, mut w) = sock.into_split();
    let target = target_from_difficulty(difficulty);
    let share_bits = to_compact(target);
    let Some(hello) = ipc_recv(&mut r).await? else {
        return Ok(());
    };
    let user = match hello.msg {
        Msg::Hello {
            token: t,
            payout_address,
            ..
        } if t == token => payout_address,
        _ => {
            let refusal = Msg::Error {
                message: "bad token".into(),
            };
            return ipc_send(&mut w, 0, refusal).await;
        }
    };
    let welcome = Msg::Welcome {
        extranonce1: hex::encode(en1),
        extranonce2_size: EN2 as u8,
        version_mask: MASK,
        network: CHAIN.into(),
        genesis: "00".repeat(32),
    };
    ipc_send(&mut w, hello.id, welcome).await?;
    let mut jobs: Vec<PoolJob> = Vec::new();
    let mut n = 0u64;
    let mut root: Option<(u32, Vec<u8>, Vec<Payee>)> = None;
    let mut poll = tokio::time::interval(Duration::from_millis(100));
    loop {
        // Some(envelope id) when the hub gets new work.
        let mut resend = None;
        tokio::select! {
            env = ipc_recv(&mut r) => {
                let Some(env) = env? else { return Ok(()) };
                match env.msg {
                    Msg::SetRoot { snapshot_seq, root: hex_root, payees } => {
                        let mut sig = b"HBR1".to_vec();
                        sig.extend(hex::decode(&hex_root)?);
                        anyhow::ensure!(sig.len() == DEFAULT_SIGNATURE.len(), "root is not 32 bytes");
                        let list = payees
                            .iter()
                            .map(|p| Ok(Payee { script: hex::decode(&p.script)?, part: p.part }))
                            .collect::<anyhow::Result<Vec<Payee>>>()?;
                        if let Err(e) = payee::check_list(&list, &Limits::for_chain(CHAIN)) {
                            let refusal = Msg::Error { message: format!("payee list: {e}") };
                            return ipc_send(&mut w, env.id, refusal).await;
                        }
                        stats.lock().unwrap().signatures.push(sig.clone());
                        root = Some((snapshot_seq, sig, list));
                        resend = Some(env.id);
                    }
                    Msg::Submit { job_id, extranonce2, ntime, nonce, version } => {
                        let hexu32 = |v: &str| u32::from_str_radix(v, 16).ok();
                        let en2 = hex::decode(&extranonce2).unwrap_or_default();
                        let found = jobs.iter().find(|j| j.id == job_id);
                        let result = match (found, hexu32(&ntime), hexu32(&nonce), hexu32(&version)) {
                            (Some(j), Some(ntime), Some(nonce), Some(vbits)) if en2.len() == EN2 => {
                                let sub = Submission { en1, en2, ntime, nonce, vbits };
                                take_share(&chain, &sharechain, &stats, j, &sub, user.clone(), target, share_bits)
                            }
                            _ => {
                                stats.lock().unwrap().rejected += 1;
                                Err("job not found")
                            }
                        };
                        // Version 3: `share` says whether the share chain took it.
                        let reply = match result {
                            Ok((hash, added)) => {
                                if added {
                                    resend = Some(0);
                                }
                                let reason = (!added).then(|| "does not extend the share chain tip".to_string());
                                Msg::SubmitResult { job_id, hash: display_hex(&hash.0), share: added, block: false, reason }
                            }
                            Err(why) => Msg::SubmitResult { job_id, hash: String::new(), share: false, block: false, reason: Some(why.into()) },
                        };
                        ipc_send(&mut w, env.id, reply).await?;
                    }
                    other => anyhow::bail!("unexpected {other:?}"),
                }
            }
            _ = poll.tick() => {
                if let Some(last) = jobs.last() {
                    if chain.tip()?.1 != last.prev {
                        resend = Some(0);
                    }
                }
            }
        }
        if let (Some(id), Some((seq, sig, list))) = (resend, &root) {
            let j = job(&chain, &sharechain.lock().unwrap(), n, sig, list);
            n += 1;
            ipc_send(&mut w, id, work_msg(&j, share_bits, *seq)).await?;
            jobs.push(j);
            if jobs.len() > 8 {
                jobs.remove(0);
            }
        }
    }
}

type Shared = Arc<Mutex<Sharechain>>;

#[derive(Deserialize)]
struct RangeQ {
    to: Option<u32>,
    num: Option<u32>,
}

#[derive(Deserialize)]
struct HashQ {
    hash: String,
}

fn range(sc: &Sharechain, q: &RangeQ) -> Option<(u32, u32)> {
    let tip = sc.len().checked_sub(1)? as u32;
    let to = q.to.unwrap_or(tip).min(tip);
    let from = to.saturating_sub(q.num.unwrap_or(10).saturating_sub(1));
    Some((from, to))
}

fn header_json(h: &Header) -> Value {
    json!({
        "version": h.version as i32,
        "prev_blockhash": display_hex(&h.prev_hash),
        "merkle_root": display_hex(&h.merkle_root),
        "time": h.time,
        "bits": h.bits,
        "nonce": h.nonce,
    })
}

async fn chain_info(State(sc): State<Shared>) -> Json<Value> {
    let sc = sc.lock().unwrap();
    Json(json!({
        "chain_tip_height": sc.tip().map(|t| t.share.height),
        "chain_tip_blockhash": sc.tip().map(|t| display_hex(&t.share.hash.0)),
    }))
}

async fn shares(State(sc): State<Shared>, Query(q): Query<RangeQ>) -> Json<Value> {
    let sc = sc.lock().unwrap();
    let Some((from, to)) = range(&sc, &q) else {
        return Json(json!({"error": "no shares"}));
    };
    let list: Vec<Value> = sc.shares[from as usize..=to as usize]
        .iter()
        .rev()
        .map(|s| {
            json!({
                "blockhash": display_hex(&s.share.hash.0),
                "prev_blockhash": display_hex(&s.share.prev.0),
                "height": s.share.height,
                "miner_bitcoin_address": s.address,
                "bits": s.share.bits,
                "uncles": [],
                "payee_root": hex::encode(payee::payee_root(&s.share.payees)),
                "payees": payees_json(&s.share.payees),
            })
        })
        .collect();
    Json(json!({"from_height": from, "to_height": to, "shares": list}))
}

async fn share_headers(State(sc): State<Shared>, Query(q): Query<RangeQ>) -> Json<Value> {
    let sc = sc.lock().unwrap();
    let Some((from, to)) = range(&sc, &q) else {
        return Json(json!({"error": "no shares"}));
    };
    let list: Vec<Value> = sc.shares[from as usize..=to as usize]
        .iter()
        .map(|s| {
            json!({
                "bitcoin_header": header_json(&s.header),
                "bits": s.share.bits,
                "miner_bitcoin_address": s.address,
                "prev_share_blockhash": display_hex(&s.share.prev.0),
                "uncles": [],
            })
        })
        .collect();
    Json(json!({"from_height": from, "to_height": to, "headers": list}))
}

async fn share(State(sc): State<Shared>, Query(q): Query<HashQ>) -> Json<Value> {
    let sc = sc.lock().unwrap();
    let found = btc::from_display_hex(&q.hash)
        .ok()
        .and_then(|h| sc.by_hash.get(&Key32(h)))
        .map(|i| &sc.shares[*i]);
    Json(match found {
        Some(s) => {
            let mut b = header_json(&s.header);
            b["block_hash"] = json!(display_hex(&s.share.btc_hash.0));
            b["bits"] = json!(format!("{:#x}", s.header.bits));
            json!([{
                "blockhash": display_hex(&s.share.hash.0),
                "parent": display_hex(&s.share.prev.0),
                "height": s.share.height,
                "bits": format!("{:#x}", s.share.bits),
                "miner_bitcoin_address": s.address,
                "uncles": [],
                "bitcoin_header": b,
                "payee_root": hex::encode(payee::payee_root(&s.share.payees)),
                "payees": payees_json(&s.share.payees),
            }])
        }
        None => json!([]),
    })
}

/// A payee list in the node API's shape.
fn payees_json(list: &[Payee]) -> Value {
    list.iter()
        .map(|p| json!({"script": hex::encode(&p.script), "part": p.part}))
        .collect()
}

/// Serve the read API on `listener` until the process ends.
pub async fn serve_api(listener: TcpListener, sharechain: Shared) {
    let app = Router::new()
        .route("/chain_info", get(chain_info))
        .route("/shares", get(shares))
        .route("/share_headers", get(share_headers))
        .route("/share", get(share))
        .with_state(sharechain);
    let _ = axum::serve(listener, app).await;
}

/// The address a sim session should use as its username to be paid `script`.
pub fn address_for(script: &[u8]) -> String {
    script_to_address(script, CHAIN).expect("sim payee script")
}
