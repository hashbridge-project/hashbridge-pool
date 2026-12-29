//! A minimal HashBridge node on the simulated chain, for tests of the hub's
//! node link (ADR-006).
//!
//! **The hub IPC** ([`serve_ipc`]): the node's version 3 link (ADR-006 steps 3
//! and 4) with P2Poolv2's session layout: a 4-byte extranonce1 and an 8-byte
//! extranonce2, version rolling as `(job_version & !mask) | (bits & mask)`, and
//! a fixed share difficulty. Work follows the hub's first `SetRoot` and pushes
//! `"HBR1" || root` in the scriptSig. Its shares carry the payee list of the
//! hub's latest `SetRoot`, and coinbases pay windows by the lists, with the
//! dust fold and output cap (TDR 05).
//!
//! **A linear sharechain.** Every accepted share extends the share its job was
//! built on and pays to the hub's payout address (its `Hello`). A job's
//! coinbase pays the window of its parent share by the ADR-004 rule
//! ([`fed_sidecar::p2pool::window`] with [`SIM_PARAMS`]); before the first share
//! it pays `genesis_script`. A share meeting the chain target is submitted as a
//! block (only when it extends the tip; the sim keeps no orphans). When
//! `other_every` is set, every that many shares a share paying [`other_address`]
//! follows, so windows have more than one payee. No uncles.
//!
//! **The read API** ([`serve_api`]): `/chain_info`, `/shares`, `/share_headers`
//! and `/share?hash=` in P2Poolv2 v0.16.2's JSON shapes, as far as
//! `hub_api::p2pool_api` reads them; `/share_headers` gives each share's own
//! `time`, which `split=auto` orders the share chain by (TDR 06 §5.4). `/health` is
//! well unless a test says otherwise ([`Sharechain::unwell`]).

use crate::chain::{SimChain, SUBSIDY};
use axum::extract::{Query, State};
use axum::http::StatusCode;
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

pub const EN1: usize = 4;
pub const EN2: usize = 8;
const MASK: u32 = 0x1fff_e000;
/// The pool signature's size, that of `"HBR1" || root`.
const SIGNATURE_LEN: usize = 36;
/// A short window so tests reach the maturity skip.
pub const SIM_PARAMS: WindowParams = WindowParams {
    maturity_skip: 4,
    window_shares: 40,
};
const CHAIN: &str = "regtest";

/// Rule 7 needs 32 expected hub-shares between snapshots visible to the
/// auditor. NodeSources sees the shares in paying windows only.
/// In this short trace D stays at one, so stored score equals raw work.
pub fn enough_work_for_rule7(e: &hub_api::Engine, hub_share_diff: f64) -> bool {
    let weight =
        hubledger::target::share_weight(to_compact(target_from_difficulty(hub_share_diff)));
    let committed: u64 = e
        .store()
        .conn()
        .query_row(
            "SELECT coalesce(
            (SELECT total_stored FROM snapshots WHERE path='federation' AND snapshot_seq=
              (SELECT max(snapshot_seq) FROM payout_shares))
           -(SELECT total_stored FROM snapshots WHERE path='federation' AND snapshot_seq=
              (SELECT min(snapshot_seq) FROM payout_shares)), 0)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    committed >= 32 * weight
}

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
    /// Pool signatures the hub's `SetRoot`s named, in order.
    pub signatures: Vec<Vec<u8>>,
    /// Pool signature in each block's coinbase.
    pub block_signatures: Vec<Vec<u8>>,
    /// Send no work, as a node does while its share chain syncs.
    pub hold_work: bool,
    /// Keep the connection and answer nothing, as a dead TCP path looks from outside.
    pub silent: bool,
    /// Send each frame in pieces, as a network with a small MTU or lost packets does.
    pub split_frames: bool,
    /// Refuse every share, as a share chain does that cannot keep up with its hashrate.
    pub refuse_shares: bool,
    /// End each link with this `Error`, at its handshake or once it is up, as a node does
    /// that cannot follow a heavier fork.
    pub fault: Option<String>,
    /// The ruleset version and payee limit the node names in its `Welcome`; `None`: it says
    /// nothing of them, as one from before it did.
    pub welcome_rules: Option<(u32, usize)>,
    /// Refuse every root for this reason, and keep the link and the last root taken.
    pub refuse_roots: Option<String>,
    /// The snapshots the hub's `SetRoot`s named, in order, refused ones too.
    pub roots_offered: Vec<u32>,
    /// Take the next share that extends the share chain, and end the link before it is
    /// answered for.
    pub lose_answer: bool,
    /// Know no job of an earlier link, as a node that restarted.
    pub forget_jobs: bool,
    /// Take shares and answer for none, while the work goes on.
    pub hold_answers: bool,
    /// Take shares, and give this as the reason that none is decided yet.
    pub undecided: Option<String>,
    /// Shares submitted that the node had already.
    pub duplicates: Vec<Key32>,
    /// Links made.
    pub links: u32,
}

/// A share as the API serves it.
#[derive(Debug, Clone)]
struct SimShare {
    share: NodeShare,
    address: String,
    header: Header,
    /// The share's own time: its Bitcoin header's, raised past the median of
    /// its 11 ancestors' as P2Poolv2's consensus requires, so the share
    /// chain's median time past never falls (`split=auto`, TDR 06 §5.4).
    time: u32,
}

/// The sharechain: shares in height order, all on one chain.
pub struct Sharechain {
    /// The genesis hash this node reports.
    pub genesis: String,
    /// Why `/health` says the node is not well; `None`: it is.
    pub unwell: Option<String>,
    /// The rules `/health` says the node was built with; `None`: it says nothing of them,
    /// as one from before it did.
    pub rules: Option<Limits>,
    genesis_script: Vec<u8>,
    other_every: u32,
    shares: Vec<SimShare>,
    index: ShareIndex,
    by_hash: HashMap<Key32, usize>,
}

impl Sharechain {
    pub fn new(genesis_script: Vec<u8>, other_every: u32) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            genesis: "00".repeat(32),
            unwell: None,
            rules: None,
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

    /// The share whose Bitcoin header hashes to `btc_hash`.
    pub fn by_btc_hash(&self, btc_hash: &Key32) -> Option<&NodeShare> {
        self.index.by_btc_hash(btc_hash)
    }

    /// A share on the tip, for tests that shape the chain directly. `nonce` keeps
    /// a share on a new branch from repeating one on the old.
    pub fn extend(&mut self, nonce: u32) {
        let header = Header {
            version: 0x2000_0000,
            prev_hash: [0; 32],
            merkle_root: [0; 32],
            time: 1_700_000_000 + self.shares.len() as u32,
            bits: 0x207f_ffff,
            nonce,
        };
        self.push(other_address(), header, 0x207f_ffff, vec![]);
    }

    /// The confirmed share at `height`.
    pub fn at(&self, height: u32) -> Option<&NodeShare> {
        self.shares.get(height as usize).map(|s| &s.share)
    }

    /// `extend`, with a share of this time: the chain has gone past some moment.
    pub fn extend_at(&mut self, nonce: u32, time: u32) {
        let header = Header {
            version: 0x2000_0000,
            prev_hash: [0; 32],
            merkle_root: [0; 32],
            time,
            bits: 0x207f_ffff,
            nonce,
        };
        self.push(other_address(), header, 0x207f_ffff, vec![]);
    }

    /// Seed an already finalized sharechain day for split-auto tests.
    pub fn extend_with_targets(&mut self, nonce: u32, time: u32, bits: u32, btc_bits: u32) {
        self.push(
            other_address(),
            Header {
                version: 0x2000_0000,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                time,
                bits: btc_bits,
                nonce,
            },
            bits,
            vec![],
        );
    }

    /// `extend`, by a peer naming its miner `address`: on any network and in any
    /// form, as a share from the network can. One the node could not hold (not an
    /// address at all) stands for a node answer the hub cannot read.
    pub fn extend_paying(&mut self, nonce: u32, address: &str) {
        let header = Header {
            version: 0x2000_0000,
            prev_hash: [0; 32],
            merkle_root: [0; 32],
            time: 1_700_000_000 + self.shares.len() as u32,
            bits: 0x207f_ffff,
            nonce,
        };
        self.push(address.to_string(), header, 0x207f_ffff, vec![]);
    }

    /// Reorganise: the top `depth` shares leave the chain, as for a partition's loser.
    pub fn rewind(&mut self, depth: usize) {
        for _ in 0..depth {
            if let Some(gone) = self.shares.pop() {
                self.by_hash.remove(&gone.share.hash);
            }
        }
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
            time: 0,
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
        let ancestors: Vec<u32> = self.shares.iter().rev().take(11).map(|s| s.time).collect();
        let time = match ancestors.is_empty() {
            true => header.time,
            false => header
                .time
                .max(hubledger::split_auto::median(&ancestors) + 1),
        };
        let share = NodeShare {
            hash: Key32(hubledger::sha256(&[&btc_hash.0[..], b"share"].concat())),
            prev,
            height,
            bits,
            // The node's own windows name it from the script, on its network.
            payee: btc::any_address_to_script(&address).unwrap_or_default(),
            payees,
            uncles: vec![],
            btc_hash,
            time,
        };
        self.by_hash.insert(share.hash, self.shares.len());
        self.index.insert(share.clone());
        self.shares.push(SimShare {
            share,
            address,
            header,
            time,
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
    /// Of the link it was sent on: a share sent again on another is the same share.
    en1: [u8; EN1],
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

fn job(
    chain: &SimChain,
    sc: &Sharechain,
    en1: [u8; EN1],
    n: u64,
    signature: &[u8],
    payees: &[Payee],
) -> PoolJob {
    let t = chain.template().expect("sim template");
    let parent = sc.tip().map(|s| s.share.hash);
    let outs = sc.outputs(parent);
    let (coinb1, coinb2) = btc::coinbase_parts_tagged(t.height, &outs, EN1 + EN2, signature);
    PoolJob {
        id: format!("{}-{n:x}", hex::encode(en1)),
        en1,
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

/// A share's submitted fields.
struct Submission {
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
    let cb = btc::assemble_coinbase(&j.coinb1, &j.en1, &sub.en2, &j.coinb2);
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
    if s.accepted.iter().rev().any(|(_, h)| h.0 == hash) {
        s.duplicates.push(Key32(hash));
        return Err(node_ipc::DUPLICATE_SHARE);
    }
    if s.refuse_shares && meets(&hash, target) {
        s.rejected += 1;
        return Err("Share timestamp is not greater than median time past");
    }
    if !meets(&hash, target) {
        s.rejected += 1;
        // As the node does: a block is a block, whatever the share chain says.
        if meets(&hash, hubledger::target::from_compact(j.bits)) {
            let block = btc::block_bytes(&header, &cb, false, &[]);
            if let Ok(None) = chain.submit_block(&block) {
                s.blocks.push(Key32(hash));
                s.block_signatures
                    .push(j.coinb2[1..1 + SIGNATURE_LEN].to_vec());
            }
        }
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
                .push(j.coinb2[1..1 + SIGNATURE_LEN].to_vec());
        }
    }
    Ok((Key32(hash), added))
}

/// Serve the HashBridge node's hub IPC (version 3) on `listener` until the
/// process ends, with work pushed only after the hub's `SetRoot` and the root
/// committed as the scriptSig's `"HBR1" || root`. `token` must match the
/// hub's `Hello`.
pub async fn serve_ipc(
    listener: TcpListener,
    chain: Arc<SimChain>,
    sharechain: Arc<Mutex<Sharechain>>,
    difficulty: f64,
    stats: Arc<Mutex<PoolStats>>,
    token: String,
) {
    let en1 = Arc::new(AtomicU32::new(0x0b00_0000));
    // A node keeps a hub's jobs when its link ends, for the shares sent again on the next.
    let kept: Arc<Mutex<Vec<Arc<PoolJob>>>> = Default::default();
    // Sessions live in a JoinSet so aborting `serve_ipc` drops every connection.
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
        let kept = kept.clone();
        sessions.spawn(async move {
            let id = id.to_be_bytes();
            let _ = ipc_session(sock, id, s.0, s.1, difficulty, s.2, s.3, kept).await;
        });
    }
}

async fn ipc_send(w: &mut OwnedWriteHalf, id: u64, msg: node_ipc::Msg) -> anyhow::Result<()> {
    w.write_all(&node_ipc::encode(id, msg)).await?;
    Ok(())
}

/// As [`ipc_send`], in pieces with pauses between them when the test asks for that.
async fn ipc_send_as(
    w: &mut OwnedWriteHalf,
    id: u64,
    msg: node_ipc::Msg,
    stats: &Mutex<PoolStats>,
) -> anyhow::Result<()> {
    if !stats.lock().unwrap().split_frames {
        return ipc_send(w, id, msg).await;
    }
    let frame = node_ipc::encode(id, msg);
    // Inside the length, then inside the body: both must survive the wait.
    let cuts = [2, frame.len() / 2, frame.len()];
    let mut from = 0;
    for to in cuts {
        w.write_all(&frame[from..to]).await?;
        w.flush().await?;
        from = to;
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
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

#[allow(clippy::too_many_arguments)]
async fn ipc_session(
    sock: TcpStream,
    en1: [u8; EN1],
    chain: Arc<SimChain>,
    sharechain: Arc<Mutex<Sharechain>>,
    difficulty: f64,
    stats: Arc<Mutex<PoolStats>>,
    token: String,
    kept: Arc<Mutex<Vec<Arc<PoolJob>>>>,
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
    let fault = || stats.lock().unwrap().fault.clone();
    if let Some(message) = fault() {
        return ipc_send(&mut w, 0, Msg::Error { message }).await;
    }
    let rules = {
        let mut s = stats.lock().unwrap();
        s.links += 1;
        s.welcome_rules
    };
    let welcome = Msg::Welcome {
        extranonce1: hex::encode(en1),
        extranonce2_size: EN2 as u8,
        version_mask: MASK,
        network: CHAIN.into(),
        genesis: sharechain.lock().unwrap().genesis.clone(),
        ruleset_version: rules.map(|r| r.0),
        max_payees: rules.map(|r| r.1),
    };
    ipc_send(&mut w, hello.id, welcome).await?;
    let mut jobs: Vec<Arc<PoolJob>> = Vec::new();
    let mut n = 0u64;
    let mut root: Option<(u32, Vec<u8>, Vec<Payee>)> = None;
    let mut poll = tokio::time::interval(Duration::from_millis(100));
    loop {
        // Some(envelope id) when the hub gets new work.
        let mut resend = None;
        tokio::select! {
            env = ipc_recv(&mut r) => {
                let Some(env) = env? else { return Ok(()) };
                if stats.lock().unwrap().silent {
                    continue;
                }
                match env.msg {
                    Msg::SetRoot { snapshot_seq, root: hex_root, payees } => {
                        let refused = {
                            let mut s = stats.lock().unwrap();
                            s.roots_offered.push(snapshot_seq);
                            s.refuse_roots.clone()
                        };
                        if let Some(why) = refused {
                            let message = format!("{} {why}", node_ipc::ROOT_REFUSED);
                            ipc_send(&mut w, env.id, Msg::Error { message }).await?;
                            continue;
                        }
                        let mut sig = b"HBR1".to_vec();
                        sig.extend(hex::decode(&hex_root)?);
                        anyhow::ensure!(sig.len() == SIGNATURE_LEN, "root is not 32 bytes");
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
                        let forget = stats.lock().unwrap().forget_jobs;
                        let old = match forget {
                            true => Vec::new(),
                            false => kept.lock().unwrap().clone(),
                        };
                        let old = old.iter().filter(|j| j.en1 != en1);
                        let found = jobs.iter().chain(old).find(|j| j.id == job_id).cloned();
                        let result = match (found.as_deref(), hexu32(&ntime), hexu32(&nonce), hexu32(&version)) {
                            (Some(j), Some(ntime), Some(nonce), Some(vbits)) if en2.len() == EN2 => {
                                let sub = Submission { en2, ntime, nonce, vbits };
                                take_share(&chain, &sharechain, &stats, j, &sub, user.clone(), target, share_bits)
                            }
                            _ => {
                                stats.lock().unwrap().rejected += 1;
                                Err(node_ipc::JOB_NOT_FOUND)
                            }
                        };
                        let undecided = {
                            let mut s = stats.lock().unwrap();
                            let on_chain = matches!(result, Ok((_, true)));
                            if on_chain && std::mem::take(&mut s.lose_answer) {
                                return Ok(());
                            }
                            s.undecided.clone()
                        };
                        // Version 3: `share` says whether the share chain took it.
                        let reply = match result {
                            Ok((hash, true)) if undecided.is_some() => {
                                resend = Some(0);
                                Msg::SubmitResult { job_id, hash: display_hex(&hash.0), share: false, block: false, reason: undecided }
                            }
                            Ok((hash, added)) => {
                                if added {
                                    resend = Some(0);
                                }
                                let reason = (!added).then(|| "does not extend the share chain tip".to_string());
                                Msg::SubmitResult { job_id, hash: display_hex(&hash.0), share: added, block: false, reason }
                            }
                            Err(why) => Msg::SubmitResult { job_id, hash: String::new(), share: false, block: false, reason: Some(undecided.unwrap_or_else(|| why.into())) },
                        };
                        if !stats.lock().unwrap().hold_answers {
                            ipc_send_as(&mut w, env.id, reply, &stats).await?;
                        }
                    }
                    other => anyhow::bail!("unexpected {other:?}"),
                }
            }
            _ = poll.tick() => {
                if let Some(message) = fault() {
                    return ipc_send(&mut w, 0, Msg::Error { message }).await;
                }
                let parent = sharechain.lock().unwrap().tip().map(|t| t.share.hash);
                match jobs.last() {
                    Some(last) if chain.tip()?.1 == last.prev && last.parent == parent => {}
                    _ => resend = Some(0),
                }
            }
        }
        {
            let s = stats.lock().unwrap();
            if s.hold_work || s.silent {
                continue;
            }
        }
        if let (Some(id), Some((seq, sig, list))) = (resend, &root) {
            let j = Arc::new(job(&chain, &sharechain.lock().unwrap(), en1, n, sig, list));
            n += 1;
            {
                let mut kept = kept.lock().unwrap();
                kept.push(j.clone());
                if kept.len() > 64 {
                    kept.remove(0);
                }
            }
            jobs.push(j.clone());
            if jobs.len() > 8 {
                jobs.remove(0);
            }
            ipc_send_as(&mut w, id, work_msg(&j, share_bits, *seq), &stats).await?;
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
        "genesis_blockhash": sc.genesis,
        "chain_tip_height": sc.tip().map(|t| t.share.height),
        "chain_tip_blockhash": sc.tip().map(|t| display_hex(&t.share.hash.0)),
    }))
}

async fn health(State(sc): State<Shared>) -> (StatusCode, Json<Value>) {
    let (reason, rules) = {
        let sc = sc.lock().unwrap();
        (sc.unwell.clone(), sc.rules)
    };
    let status = match reason {
        None => StatusCode::OK,
        Some(_) => StatusCode::SERVICE_UNAVAILABLE,
    };
    let mut body = json!({ "ok": reason.is_none(), "reason": reason });
    if let Some(r) = rules {
        body["ruleset_version"] = json!(r.ruleset_version);
        body["max_payees"] = json!(r.max_payees);
        body["max_uncles"] = json!(r.max_uncles);
    }
    (status, Json(body))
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
                "time": s.time,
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
        .route("/health", get(health))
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
