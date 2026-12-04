//! A mock SV2 pool and Job Declarator Server (feature `sim`), for this
//! crate's tests and the hub's harness (`harness::sv2_sim`).
//!
//! Two TCP listeners (mining port, JDS port) share one state. The pool side
//! is SRI's own pool-side channel code (`channels_sv2::server::ExtendedChannel`,
//! the code `pool_sv2` v0.8.0 runs): extranonce prefix layout, the coinbase
//! rebuild, per-job targets, the ntime window, duplicate detection and batch
//! acknowledgement are SRI's. The JDS side follows `jd-server` v0.8.0
//! (`TokenManager`, `job_declaration_message_handler.rs`,
//! `job_validation/bitcoin_core_ipc.rs`): tokens bound to the JDS connection,
//! the coinbase rebuilt at offset 43, missing transactions requested by
//! position, and every `SetCustomMiningJob` field cross-checked against the
//! declaration. Instead of Bitcoin Core's `checkBlock` it checks the BIP-34
//! height against its tip and the witness commitment; transactions are not
//! validated. Independent of this crate's coinbase code, it parses with the
//! `bitcoin` crate.
//!
//! Faults ([`Faults`]) make it refuse or misbehave on purpose; [`SimLog`]
//! records what the client did (tokens presented, declarations, custom jobs,
//! shares and verdicts, solutions).

pub use bitcoin;
pub use channels_sv2;
/// For tests that build pool-side messages by hand.
pub use mining_sv2;

use crate::coinbase::{self, Hash32, TxOut};
use crate::error::{Conn, Error, Result};
use crate::key;
use crate::msg;
use crate::noise;
use bitcoin::block::{Header, Version};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::{BlockHash, CompactTarget, Target, Transaction, TxMerkleNode};
use channels_sv2::extranonce_manager::ExtranonceAllocator;
use channels_sv2::server::extended::ExtendedChannel;
use channels_sv2::server::share_accounting::{ShareValidationError, ShareValidationResult};
use common_messages_sv2::{
    Protocol, SetupConnectionErrorOwned, SetupConnectionOwned, SetupConnectionSuccess,
};
use job_declaration_sv2::{
    AllocateMiningJobTokenOwned, AllocateMiningJobTokenSuccessOwned, DeclareMiningJobErrorOwned,
    DeclareMiningJobOwned, DeclareMiningJobSuccessOwned, ProvideMissingTransactionsSuccessOwned,
    PushSolutionOwned,
};
use mining_sv2::{
    OpenExtendedMiningChannelOwned, OpenExtendedMiningChannelSuccessOwned,
    OpenMiningChannelErrorOwned, SetCustomMiningJobErrorOwned, SetCustomMiningJobOwned,
    SetCustomMiningJobSuccessOwned, SetExtranoncePrefixOwned, SetTargetOwned,
    SubmitSharesErrorOwned, SubmitSharesExtendedOwned, SubmitSharesSuccessOwned,
    UpdateChannelErrorOwned, UpdateChannelOwned,
};
use parsers_sv2::{AnyMessageOwned, CommonMessagesOwned, JobDeclarationOwned, MiningOwned};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinHandle};

/// The pool node's tip as the JDS sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimTip {
    /// Internal byte order.
    pub prev_hash: Hash32,
    pub nbits: u32,
    /// Height of the tip; declared coinbases must commit `height + 1`.
    pub height: u32,
}

/// Refuse the n-th message of a kind (1-based), or every one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refuse {
    pub nth: Option<u32>,
    pub code: String,
}

impl Refuse {
    pub fn nth(n: u32, code: &str) -> Self {
        Refuse {
            nth: Some(n),
            code: code.into(),
        }
    }
    pub fn every(code: &str) -> Self {
        Refuse {
            nth: None,
            code: code.into(),
        }
    }
    fn hits(&self, count: u32) -> bool {
        self.nth.is_none_or(|n| n == count)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixChange {
    /// A new 4-byte prefix (a fresh allocation).
    SameLength,
    /// One byte longer (`N` grows by one).
    Longer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectAt {
    /// The JDS closes the connection when a `DeclareMiningJob` arrives.
    OnDeclare,
    /// The pool closes the connection when a `SetCustomMiningJob` arrives.
    OnCustomJob,
    /// The pool closes the connection after answering the n-th share.
    AfterShares(u32),
}

#[derive(Debug, Clone, Default)]
pub struct Faults {
    /// `SetupConnection.Error` with this code on that connection.
    pub refuse_setup: Option<(Conn, String)>,
    /// `OpenMiningChannel.Error` with this code.
    pub refuse_channel: Option<String>,
    /// Refuse `OpenExtendedMiningChannel` for specific `user_identity` values
    /// (`user_identity -> error_code`), leaving all other identities unaffected.
    pub refuse_identities: HashMap<String, String>,
    /// Reject every share submitted on channels opened by specific
    /// `user_identity` values (`user_identity -> error_code`).
    pub reject_identity_shares: HashMap<String, String>,
    /// Delay `OpenExtendedMiningChannel.Success` for specific `user_identity`
    /// values (tests non-blocking SV2 ingress opens while sibling channels run).
    pub slow_open_identities: HashMap<String, Duration>,
    /// Mint the Noise certificate this many seconds in the past.
    pub certificate_age_secs: Option<u32>,
    pub refuse_declare: Option<Refuse>,
    pub refuse_custom_job: Option<Refuse>,
    /// Reject every n-th share with this code, without validating it.
    pub reject_shares: Option<(u32, String)>,
    /// Delay `SetCustomMiningJob.Success` (optimistic mining, timeouts).
    pub slow_custom_job: Option<Duration>,
    /// Delay the answer to `DeclareMiningJob` (`.Success` or `.Error`): a
    /// declaration in flight while the tip moves.
    pub slow_declare: Option<Duration>,
    /// Hand out the previously activated (already spent) token again in the
    /// next `DeclareMiningJob.Success`.
    pub replay_activated_token: bool,
    /// Hand out the previously allocated token again.
    pub replay_allocated_token: bool,
    /// Before answering the n-th `SetCustomMiningJob`, change the channel's
    /// extranonce prefix and send `SetExtranoncePrefix` (so the job is built
    /// with the new prefix).
    pub prefix_change_before_custom_job: Option<(u32, PrefixChange)>,
    pub disconnect: Option<DisconnectAt>,
}

#[derive(Debug, Clone)]
pub struct SimConfig {
    /// (x-only public, secret).
    pub authority: ([u8; 32], [u8; 32]),
    pub cert_validity: Duration,
    /// First byte of every extranonce prefix.
    pub server_id: u8,
    /// Extranonce bytes the client rolls (16, as `pool_sv2`).
    pub rollable: u16,
    pub share_batch_size: usize,
    pub shares_per_minute: f32,
    /// Force the channel target after opening (LE), instead of deriving it
    /// from the nominal hashrate.
    pub channel_target: Option<Hash32>,
    /// The pool's payout script (the JDS's coinbase output).
    pub pool_script: Vec<u8>,
    pub tip: SimTip,
    /// SRI: 10 s (plus up to 10 s of janitor delay).
    pub active_token_ttl: Duration,
    pub faults: Faults,
}

impl Default for SimConfig {
    fn default() -> Self {
        let public =
            key::parse_authority_pubkey(key::SRI_EXAMPLE_AUTHORITY.0).expect("SRI example key");
        let secret =
            key::parse_authority_secret(key::SRI_EXAMPLE_AUTHORITY.1).expect("SRI example key");
        SimConfig {
            authority: (public, secret),
            cert_validity: Duration::from_secs(3600),
            server_id: 1,
            rollable: 16,
            share_batch_size: 10,
            shares_per_minute: 6.0,
            channel_target: None,
            // P2WPKH to 0x5a × 20
            pool_script: [vec![0x00, 0x14], vec![0x5a; 20]].concat(),
            tip: SimTip {
                prev_hash: [0x11; 32],
                nbits: 0x1d00_ffff,
                height: 100,
            },
            active_token_ttl: Duration::from_secs(10),
            faults: Faults::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclLog {
    pub request_id: u32,
    pub missing_tx_rounds: u32,
    pub result: std::result::Result<(), String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomJobLog {
    pub request_id: u32,
    /// The pool's job id, or the error code.
    pub result: std::result::Result<u32, String>,
    /// From the `DeclareMiningJob.Success` that activated the token.
    pub since_declared: Option<Duration>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareLog {
    pub seq: u32,
    pub job_id: u32,
    /// `Ok(true)` when the share solved a block.
    pub result: std::result::Result<bool, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolutionLog {
    /// The rebuilt block's hash meets `nbits`.
    pub valid_pow: bool,
    pub prev_hash_matches: bool,
    /// Internal byte order.
    pub block_hash: Hash32,
}

#[derive(Debug, Clone, Default)]
pub struct SimLog {
    pub setups: Vec<(Conn, u32)>,
    /// (channel id, user identity)
    pub channels: Vec<(u32, String)>,
    /// Count of `OpenExtendedMiningChannel` attempts received per `user_identity`
    /// (including refused attempts).
    pub open_attempts: HashMap<String, u32>,
    pub tokens_allocated: u32,
    /// Every token presented, in `DeclareMiningJob` or `SetCustomMiningJob`.
    pub tokens_presented: Vec<Vec<u8>>,
    pub declarations: Vec<DeclLog>,
    pub custom_jobs: Vec<CustomJobLog>,
    pub shares: Vec<ShareLog>,
    /// (last_sequence_number, new_submits_accepted_count, new_shares_sum)
    pub acks: Vec<(u32, u32, u64)>,
    pub solutions: Vec<SolutionLog>,
    pub update_channels: u32,
}

impl SimLog {
    /// Tokens presented more than once (the client must never do that).
    pub fn reused_tokens(&self) -> Vec<Vec<u8>> {
        let mut seen = std::collections::HashSet::new();
        self.tokens_presented
            .iter()
            .filter(|t| !seen.insert((*t).clone()))
            .cloned()
            .collect()
    }

    pub fn accepted_shares(&self) -> usize {
        self.shares.iter().filter(|s| s.result.is_ok()).count()
    }
}

enum Out {
    Msg(AnyMessageOwned),
    Close,
}

struct ConnEntry {
    kind: Conn,
    tx: mpsc::UnboundedSender<Out>,
    reader: Option<AbortHandle>,
}

struct Declared {
    coinbase: Transaction,
    version: u32,
    prev_hash: Hash32,
    nbits: u32,
    merkle_path: Vec<Hash32>,
    activated_at: Instant,
}

struct PendingDecl {
    msg: DeclareMiningJobOwned,
    rounds: u32,
}

struct State {
    cfg: SimConfig,
    next_conn: u64,
    conns: HashMap<u64, ConnEntry>,
    next_token: u64,
    allocated: HashMap<u64, (u64, Instant)>,
    last_allocated: Option<u64>,
    /// activated → (allocated, when, JDS connection)
    active: HashMap<u64, (u64, Instant, u64)>,
    last_activated: Option<u64>,
    /// by allocated token
    declared: HashMap<u64, Declared>,
    /// per JDS connection, for PushSolution
    last_declared: HashMap<u64, (Transaction, Vec<Hash32>, Hash32)>,
    pending: HashMap<(u64, u32), PendingDecl>,
    /// wtxid → transaction
    mempool: HashMap<Hash32, Transaction>,
    allocator: ExtranonceAllocator,
    next_channel: u32,
    /// channel id → (pool connection, channel)
    channels: HashMap<u32, (u64, ExtendedChannel)>,
    /// channel id → user_identity
    channel_users: HashMap<u32, String>,
    /// user_identity → (accepted share count, accepted work in share-weight units)
    identity_accounting: HashMap<String, (u64, u128)>,
    n_declares: u32,
    n_custom_jobs: u32,
    n_shares: u32,
    log: SimLog,
}

enum Action {
    Send(u64, AnyMessageOwned),
    SendLater(u64, AnyMessageOwned, Duration),
    Close(u64),
}

struct Shared {
    state: Mutex<State>,
}

/// A running mock pool + JDS. Dropping it stops the listeners and closes
/// every connection.
pub struct Sim {
    pub pool_addr: SocketAddr,
    pub jds_addr: SocketAddr,
    /// The authority key clients must be configured with.
    pub authority_pubkey: [u8; 32],
    shared: Arc<Shared>,
    listeners: Vec<JoinHandle<()>>,
}

impl Drop for Sim {
    fn drop(&mut self) {
        for l in &self.listeners {
            l.abort();
        }
        let mut st = self.shared.state.lock().unwrap();
        for (_, c) in st.conns.drain() {
            if let Some(r) = c.reader {
                r.abort();
            }
            let _ = c.tx.send(Out::Close);
        }
    }
}

impl Sim {
    /// Listens on two ephemeral ports of 127.0.0.1.
    pub async fn start(cfg: SimConfig) -> Result<Sim> {
        Self::start_on("127.0.0.1:0", "127.0.0.1:0", cfg).await
    }

    pub async fn start_on(pool: &str, jds: &str, cfg: SimConfig) -> Result<Sim> {
        let pool_l = TcpListener::bind(pool).await?;
        let jds_l = TcpListener::bind(jds).await?;
        let allocator =
            ExtranonceAllocator::new(vec![cfg.server_id], 4 + cfg.rollable as u8, 1 << 24)
                .map_err(|e| Error::Protocol(format!("extranonce allocator: {e:?}")))?;
        let authority_pubkey = cfg.authority.0;
        let mempool = HashMap::new();
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                cfg,
                next_conn: 1,
                conns: HashMap::new(),
                next_token: 0,
                allocated: HashMap::new(),
                last_allocated: None,
                active: HashMap::new(),
                last_activated: None,
                declared: HashMap::new(),
                last_declared: HashMap::new(),
                pending: HashMap::new(),
                mempool,
                allocator,
                next_channel: 1,
                channels: HashMap::new(),
                channel_users: HashMap::new(),
                identity_accounting: HashMap::new(),
                n_declares: 0,
                n_custom_jobs: 0,
                n_shares: 0,
                log: SimLog::default(),
            }),
        });
        let sim = Sim {
            pool_addr: pool_l.local_addr()?,
            jds_addr: jds_l.local_addr()?,
            authority_pubkey,
            listeners: vec![
                tokio::spawn(listen(shared.clone(), Conn::Pool, pool_l)),
                tokio::spawn(listen(shared.clone(), Conn::Jds, jds_l)),
            ],
            shared,
        };
        Ok(sim)
    }

    pub fn log(&self) -> SimLog {
        self.shared.state.lock().unwrap().log.clone()
    }

    pub fn set_faults(&self, f: Faults) {
        self.shared.state.lock().unwrap().cfg.faults = f;
    }

    pub fn update_faults(&self, f: impl FnOnce(&mut Faults)) {
        f(&mut self.shared.state.lock().unwrap().cfg.faults);
    }

    pub fn set_tip(&self, tip: SimTip) {
        self.shared.state.lock().unwrap().cfg.tip = tip;
    }

    pub fn tip(&self) -> SimTip {
        self.shared.state.lock().unwrap().cfg.tip
    }

    pub fn set_active_token_ttl(&self, ttl: Duration) {
        self.shared.state.lock().unwrap().cfg.active_token_ttl = ttl;
    }

    /// The JDS's node learns a transaction (network serialization).
    pub fn add_to_mempool(&self, raw: &[u8]) -> Result<()> {
        let tx: Transaction = deserialize(raw).map_err(|e| Error::Parse(e.to_string()))?;
        let wtxid = tx.compute_wtxid().to_byte_array();
        self.shared.state.lock().unwrap().mempool.insert(wtxid, tx);
        Ok(())
    }

    /// Forgets every allocated (not yet declared) token, as if they expired.
    pub fn expire_allocated_tokens(&self) {
        self.shared.state.lock().unwrap().allocated.clear();
    }

    /// Vardiff: a new target on every channel, then `SetTarget`.
    pub fn set_target(&self, target: Hash32) {
        let mut st = self.shared.state.lock().unwrap();
        let mut out = Vec::new();
        for (id, (conn, ch)) in st.channels.iter_mut() {
            if ch.set_target(Target::from_le_bytes(target)).is_ok() {
                out.push(Action::Send(
                    *conn,
                    msg::mining(MiningOwned::SetTarget(SetTargetOwned {
                        channel_id: *id,
                        maximum_target: target.into(),
                    })),
                ));
            }
        }
        st.dispatch(out);
    }

    /// A new extranonce prefix on every channel, then `SetExtranoncePrefix`.
    pub fn change_extranonce_prefix(&self, change: PrefixChange) {
        let mut st = self.shared.state.lock().unwrap();
        let ids: Vec<u32> = st.channels.keys().copied().collect();
        let mut out = Vec::new();
        for id in ids {
            if let Some(a) = st.change_prefix(id, change) {
                out.push(a);
            }
        }
        st.dispatch(out);
    }

    /// Closes every connection of that kind.
    pub fn disconnect(&self, kind: Conn) {
        let mut st = self.shared.state.lock().unwrap();
        let ids: Vec<u64> = st
            .conns
            .iter()
            .filter(|(_, c)| c.kind == kind)
            .map(|(i, _)| *i)
            .collect();
        for id in ids {
            st.close_conn(id);
        }
    }

    /// The channel's share accounting: (accepted shares, work sum).
    pub fn share_accounting(&self, channel_id: u32) -> Option<(u32, f64)> {
        let st = self.shared.state.lock().unwrap();
        st.channels.get(&channel_id).map(|(_, ch)| {
            let a = ch.get_share_accounting();
            (a.get_shares_accepted(), a.get_share_work_sum())
        })
    }

    /// Per-identity accepted share count and total accepted work (in
    /// `share_weight(compact_target)` units, matching `hubledger::target::share_weight`),
    /// accumulated across reconnects for `user_identity`.
    pub fn identity_accounting(&self, user: &str) -> (u64, u128) {
        self.shared
            .state
            .lock()
            .unwrap()
            .identity_accounting
            .get(user)
            .copied()
            .unwrap_or((0, 0))
    }

    /// Close only the pool connections owning channels opened for `user_identity`,
    /// leaving every other identity's connection untouched.
    pub fn disconnect_identity(&self, user: &str) {
        let mut st = self.shared.state.lock().unwrap();
        let conn_ids: Vec<u64> = st
            .channels
            .iter()
            .filter(|(cid, _)| st.channel_users.get(cid).is_some_and(|u| u == user))
            .map(|(_, (conn_id, _))| *conn_id)
            .collect();
        for cid in conn_ids {
            st.close_conn(cid);
        }
    }
}

/// Share weight matching `hubledger::target::share_weight(compact)` without
/// adding a crate dependency on `hubledger`.
fn compact_share_weight(bits: u32) -> u64 {
    let exp = bits >> 24;
    let mant = (bits & 0x007f_ffff) as u128;
    if bits & 0x0080_0000 != 0 || mant == 0 {
        return u64::MAX;
    }
    if exp <= 3 {
        let t = mant >> (8 * (3 - exp));
        if t == 0 {
            return u64::MAX;
        }
        return u64::MAX;
    }
    let shift = 8 * (exp - 3);
    if shift > 224 {
        let d = shift - 224;
        if d >= 16 {
            return 0;
        }
        return ((0xffffu128 >> d) / mant) as u64;
    }
    let rem = 224 - shift;
    if rem > 111 {
        return u64::MAX;
    }
    let w = (0xffffu128 << rem) / mant;
    w.min(u128::from(u64::MAX)) as u64
}

async fn listen(shared: Arc<Shared>, kind: Conn, l: TcpListener) {
    loop {
        let Ok((sock, _)) = l.accept().await else {
            continue;
        };
        tokio::spawn(serve(shared.clone(), kind, sock));
    }
}

async fn serve(shared: Arc<Shared>, kind: Conn, sock: TcpStream) {
    let (auth, validity, now) = {
        let st = shared.state.lock().unwrap();
        let now = st.cfg.faults.certificate_age_secs.map(|age| {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as u32;
            t - age
        });
        (st.cfg.authority, st.cfg.cert_validity, now)
    };
    let Ok(responder) = noise_sv2::Responder::from_authority_kp(&auth.0, &auth.1, validity) else {
        return;
    };
    let Ok((mut r, mut w)) = noise::accept(sock, responder, now, Duration::from_secs(10)).await
    else {
        return;
    };
    let (tx, mut rx) = mpsc::unbounded_channel::<Out>();
    let writer = tokio::spawn(async move {
        while let Some(o) = rx.recv().await {
            match o {
                Out::Msg(m) => {
                    if w.send(m).await.is_err() {
                        break;
                    }
                }
                Out::Close => break,
            }
        }
        w.shutdown().await;
    });
    let id = {
        let mut st = shared.state.lock().unwrap();
        let id = st.next_conn;
        st.next_conn += 1;
        st.conns.insert(
            id,
            ConnEntry {
                kind,
                tx,
                reader: None,
            },
        );
        id
    };
    let reader_shared = shared.clone();
    let reader = tokio::spawn(async move {
        while let Ok(m) = r.read_message().await {
            let mut st = reader_shared.state.lock().unwrap();
            let out = st.handle(id, kind, m);
            st.dispatch(out);
            if !st.conns.contains_key(&id) {
                break;
            }
        }
        let mut st = reader_shared.state.lock().unwrap();
        st.close_conn(id);
    });
    if let Some(c) = shared.state.lock().unwrap().conns.get_mut(&id) {
        c.reader = Some(reader.abort_handle());
    }
    let _ = writer.await;
}

fn tok(n: u64) -> Vec<u8> {
    n.to_le_bytes().to_vec()
}

fn untok(b: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

fn s255(s: &str) -> binary_sv2::Str0255Owned {
    msg::str0255(s).expect("short code")
}

/// SRI's JDS `get_merkle_path`, on `bitcoin` types.
fn jds_merkle_path(coinbase_txid: Hash32, txids: &[Hash32]) -> Vec<Hash32> {
    let mut hashes = vec![coinbase_txid];
    hashes.extend_from_slice(txids);
    let mut branch = Vec::new();
    while hashes.len() > 1 {
        branch.push(hashes[1]);
        let half = hashes.len().div_ceil(2);
        let mut next = Vec::with_capacity(half);
        for i in 0..half {
            let l = hashes[2 * i];
            let r = hashes[(2 * i + 1).min(hashes.len() - 1)];
            next.push(sha256d::Hash::hash(&[l, r].concat()).to_byte_array());
        }
        hashes = next;
    }
    branch
}

impl State {
    fn dispatch(&mut self, out: Vec<Action>) {
        for a in out {
            match a {
                Action::Send(c, m) => {
                    if let Some(e) = self.conns.get(&c) {
                        let _ = e.tx.send(Out::Msg(m));
                    }
                }
                Action::SendLater(c, m, d) => {
                    if let Some(e) = self.conns.get(&c) {
                        let tx = e.tx.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(d).await;
                            let _ = tx.send(Out::Msg(m));
                        });
                    }
                }
                Action::Close(c) => self.close_conn(c),
            }
        }
    }

    fn close_conn(&mut self, id: u64) {
        let Some(c) = self.conns.remove(&id) else {
            return;
        };
        let _ = c.tx.send(Out::Close);
        if let Some(r) = c.reader {
            r.abort();
        }
        match c.kind {
            // As SRI's `remove_downstream`: tokens die with the JDS connection.
            Conn::Jds => {
                self.allocated.retain(|_, (owner, _)| *owner != id);
                self.active.retain(|_, (_, _, owner)| *owner != id);
                self.pending.retain(|(owner, _), _| *owner != id);
                self.last_declared.remove(&id);
            }
            Conn::Pool => {
                let removed: Vec<u32> = self
                    .channels
                    .iter()
                    .filter(|(_, (owner, _))| *owner == id)
                    .map(|(cid, _)| *cid)
                    .collect();
                for cid in removed {
                    self.channels.remove(&cid);
                    self.channel_users.remove(&cid);
                }
            }
        }
    }

    fn change_prefix(&mut self, channel_id: u32, change: PrefixChange) -> Option<Action> {
        let rollable = self.cfg.rollable as usize;
        let (conn, ch) = self.channels.get_mut(&channel_id)?;
        let ok = match change {
            PrefixChange::SameLength => match self.allocator.allocate_extended(rollable) {
                Ok(p) => ch.set_extranonce_prefix(p).is_ok(),
                Err(_) => false,
            },
            PrefixChange::Longer => ch.set_upstream_extranonce_prefix(&[0xee]).is_ok(),
        };
        if !ok {
            return None;
        }
        Some(Action::Send(
            *conn,
            msg::mining(MiningOwned::SetExtranoncePrefix(SetExtranoncePrefixOwned {
                channel_id,
                extranonce_prefix: msg::b032(ch.get_extranonce_prefix().to_vec()).ok()?,
            })),
        ))
    }

    fn handle(&mut self, conn: u64, kind: Conn, m: AnyMessageOwned) -> Vec<Action> {
        match (kind, m) {
            (_, AnyMessageOwned::Common(CommonMessagesOwned::SetupConnection(s))) => {
                self.on_setup(conn, kind, s)
            }
            (Conn::Pool, AnyMessageOwned::Mining(m)) => self.on_mining(conn, m),
            (Conn::Jds, AnyMessageOwned::JobDeclaration(m)) => self.on_jd(conn, m),
            _ => Vec::new(),
        }
    }

    fn on_setup(&mut self, conn: u64, kind: Conn, s: SetupConnectionOwned) -> Vec<Action> {
        self.log.setups.push((kind, s.flags));
        let want = match kind {
            Conn::Pool => Protocol::MiningProtocol as u8,
            Conn::Jds => Protocol::JobDeclarationProtocol as u8,
        };
        let refuse = |code: &str| {
            vec![
                Action::Send(
                    conn,
                    msg::common(SetupConnectionErrorOwned {
                        flags: 0,
                        error_code: s255(code),
                    }),
                ),
                Action::Close(conn),
            ]
        };
        if s.protocol as u8 != want {
            return refuse("unsupported-protocol");
        }
        if !(s.min_version..=s.max_version).contains(&msg::PROTOCOL_VERSION) {
            return refuse("protocol-version-mismatch");
        }
        if let Some((k, code)) = &self.cfg.faults.refuse_setup {
            if *k == kind {
                return refuse(code);
            }
        }
        let flags = match kind {
            Conn::Jds if s.flags & 1 == 0 => return refuse("missing-declare-tx-data-flag"),
            Conn::Jds => 0,
            Conn::Pool if common_messages_sv2::has_work_selection(s.flags) => 0x2,
            Conn::Pool => 0,
        };
        vec![Action::Send(
            conn,
            msg::common(SetupConnectionSuccess {
                used_version: msg::PROTOCOL_VERSION,
                flags,
            }),
        )]
    }

    // ---- pool ----

    fn on_mining(&mut self, conn: u64, m: MiningOwned) -> Vec<Action> {
        match m {
            MiningOwned::OpenExtendedMiningChannel(o) => self.on_open(conn, o),
            MiningOwned::UpdateChannel(u) => self.on_update_channel(conn, u),
            MiningOwned::SetCustomMiningJob(c) => self.on_custom_job(conn, c),
            MiningOwned::SubmitSharesExtended(s) => self.on_share(conn, s),
            _ => Vec::new(),
        }
    }

    fn on_open(&mut self, conn: u64, o: OpenExtendedMiningChannelOwned) -> Vec<Action> {
        let err = |code: &str| {
            vec![Action::Send(
                conn,
                msg::mining(MiningOwned::OpenMiningChannelError(
                    OpenMiningChannelErrorOwned {
                        request_id: o.request_id,
                        error_code: s255(code),
                    },
                )),
            )]
        };
        let user = msg::text(&o.user_identity);
        *self.log.open_attempts.entry(user.clone()).or_default() += 1;
        if let Some(code) = self.cfg.faults.refuse_channel.clone() {
            return err(&code);
        }
        if let Some(code) = self.cfg.faults.refuse_identities.get(&user).cloned() {
            return err(&code);
        }
        let prefix = match self
            .allocator
            .allocate_extended(o.min_extranonce_size as usize)
        {
            Ok(p) => p,
            Err(_) => {
                return err(
                    mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_MIN_EXTRANONCE_SIZE_TOO_LARGE,
                )
            }
        };
        let channel_id = self.next_channel;
        let ch = ExtendedChannel::new_for_pool(
            channel_id,
            user.clone(),
            prefix,
            Target::from_le_bytes(o.max_target.to_array()),
            o.nominal_hash_rate,
            true,
            self.cfg.rollable,
            self.cfg.share_batch_size,
            self.cfg.shares_per_minute,
            "hashbridge-sim".into(),
            None,
        );
        let mut ch = match ch {
            Ok(ch) => ch,
            Err(e) => return err(&format!("{e:?}")),
        };
        if let Some(t) = self.cfg.channel_target {
            let _ = ch.set_target(Target::from_le_bytes(t));
        }
        self.next_channel += 1;
        let success = OpenExtendedMiningChannelSuccessOwned {
            request_id: o.request_id,
            channel_id,
            target: ch.get_target().to_le_bytes().into(),
            extranonce_size: ch.get_rollable_extranonce_size(),
            extranonce_prefix: msg::b032(ch.get_extranonce_prefix().to_vec()).expect("≤ 32"),
            group_channel_id: 0,
        };
        let delay = self.cfg.faults.slow_open_identities.get(&user).copied();
        self.channels.insert(channel_id, (conn, ch));
        self.channel_users.insert(channel_id, user.clone());
        self.log.channels.push((channel_id, user));
        let reply = msg::mining(MiningOwned::OpenExtendedMiningChannelSuccess(success));
        vec![match delay {
            Some(d) => Action::SendLater(conn, reply, d),
            None => Action::Send(conn, reply),
        }]
    }

    fn on_update_channel(&mut self, conn: u64, u: UpdateChannelOwned) -> Vec<Action> {
        self.log.update_channels += 1;
        let Some((_, ch)) = self.channels.get_mut(&u.channel_id) else {
            return vec![Action::Send(
                conn,
                msg::mining(MiningOwned::UpdateChannelError(UpdateChannelErrorOwned {
                    channel_id: u.channel_id,
                    error_code: s255("invalid-channel-id"),
                })),
            )];
        };
        match ch.update_channel(u.nominal_hash_rate, Some(Target::from_le_bytes(u.maximum_target.to_array()))) {
            Ok(()) => vec![Action::Send(
                conn,
                msg::mining(MiningOwned::SetTarget(SetTargetOwned {
                    channel_id: u.channel_id,
                    maximum_target: ch.get_target().to_le_bytes().into(),
                })),
            )],
            Err(e) => vec![Action::Send(
                conn,
                msg::mining(MiningOwned::UpdateChannelError(UpdateChannelErrorOwned {
                    channel_id: u.channel_id,
                    error_code: s255(match e {
                        channels_sv2::server::error::ExtendedChannelError::UpdateChannelInvalidNominalHashrate(c)
                        | channels_sv2::server::error::ExtendedChannelError::UpdateChannelInvalidMaxTarget(c) => c,
                        _ => "invalid-nominal-hashrate",
                    }),
                })),
            )],
        }
    }

    fn on_custom_job(&mut self, conn: u64, c: SetCustomMiningJobOwned) -> Vec<Action> {
        self.n_custom_jobs += 1;
        let n = self.n_custom_jobs;
        let token = c.token.to_owned_bytes();
        self.log.tokens_presented.push(token.clone());
        if self.cfg.faults.disconnect == Some(DisconnectAt::OnCustomJob) {
            return vec![Action::Close(conn)];
        }
        let (request_id, channel_id) = (c.request_id, c.channel_id);
        let mut log = CustomJobLog {
            request_id,
            result: Err(String::new()),
            since_declared: None,
        };
        let res = self.check_custom_job(conn, &c, n, &mut log);
        let mut out = Vec::new();
        match res {
            Err(code) => {
                log.result = Err(code.clone());
                out.push(Action::Send(
                    conn,
                    msg::mining(MiningOwned::SetCustomMiningJobError(
                        SetCustomMiningJobErrorOwned {
                            channel_id,
                            request_id,
                            error_code: s255(&code),
                        },
                    )),
                ));
            }
            Ok(()) => {
                if let Some((nth, change)) = self.cfg.faults.prefix_change_before_custom_job {
                    if nth == n {
                        if let Some(a) = self.change_prefix(channel_id, change) {
                            out.push(a);
                        }
                    }
                }
                let (_, ch) = self.channels.get_mut(&channel_id).expect("checked");
                match ch.on_set_custom_mining_job(c) {
                    Ok(job_id) => {
                        log.result = Ok(job_id);
                        let m = msg::mining(MiningOwned::SetCustomMiningJobSuccess(
                            SetCustomMiningJobSuccessOwned {
                                channel_id,
                                request_id,
                                job_id,
                            },
                        ));
                        out.push(match self.cfg.faults.slow_custom_job {
                            Some(d) => Action::SendLater(conn, m, d),
                            None => Action::Send(conn, m),
                        });
                    }
                    // SRI disconnects the client.
                    Err(e) => {
                        log.result = Err(format!("{e:?}"));
                        out.push(Action::Close(conn));
                    }
                }
            }
        }
        self.log.custom_jobs.push(log);
        out
    }

    /// The pool's and the JDS's checks on a `SetCustomMiningJob`.
    fn check_custom_job(
        &mut self,
        conn: u64,
        c: &SetCustomMiningJobOwned,
        n: u32,
        log: &mut CustomJobLog,
    ) -> std::result::Result<(), String> {
        use mining_sv2::*;
        match self.channels.get(&c.channel_id) {
            Some((owner, _)) if *owner == conn => {}
            _ => return Err(ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_CHANNEL_ID.into()),
        }
        if let Some(r) = &self.cfg.faults.refuse_custom_job {
            if r.hits(n) {
                return Err(r.code.clone());
            }
        }
        let bad_token = || ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MINING_JOB_TOKEN.to_string();
        let active = untok(c.token.as_bytes()).ok_or_else(bad_token)?;
        let (allocated, at, _) = self.active.remove(&active).ok_or_else(bad_token)?;
        if at.elapsed() > self.cfg.active_token_ttl {
            return Err(bad_token());
        }
        let d = self.declared.remove(&allocated).ok_or_else(bad_token)?;
        log.since_declared = Some(d.activated_at.elapsed());
        if c.prev_hash.to_array() != d.prev_hash {
            return Err(ERROR_CODE_SET_CUSTOM_MINING_JOB_STALE_CHAIN_TIP.into());
        }
        if c.nbits != d.nbits {
            return Err(ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NBITS.into());
        }
        if c.version != d.version {
            return Err(ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_VERSION.into());
        }
        let tx = &d.coinbase;
        if tx.version.0 != c.coinbase_tx_version as i32 {
            return Err(ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_VERSION.into());
        }
        if !tx.input[0]
            .script_sig
            .as_bytes()
            .starts_with(c.coinbase_prefix.as_bytes())
        {
            return Err(ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_PREFIX.into());
        }
        if tx.input[0].sequence.0 != c.coinbase_tx_input_n_sequence {
            return Err(
                ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_INPUT_N_SEQUENCE.into(),
            );
        }
        if serialize(&tx.output) != c.coinbase_tx_outputs.as_bytes() {
            return Err(ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_OUTPUTS.into());
        }
        if tx.lock_time.to_consensus_u32() != c.coinbase_tx_locktime {
            return Err(ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_LOCKTIME.into());
        }
        let path: Vec<Hash32> = c.merkle_path.iter().map(|u| u.to_array()).collect();
        if path != d.merkle_path {
            return Err(ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MERKLE_PATH.into());
        }
        Ok(())
    }

    fn on_share(&mut self, conn: u64, s: SubmitSharesExtendedOwned) -> Vec<Action> {
        self.n_shares += 1;
        let n = self.n_shares;
        let (channel_id, seq, job_id) = (s.channel_id, s.sequence_number, s.job_id);
        let error = |code: &str| {
            msg::mining(MiningOwned::SubmitSharesError(SubmitSharesErrorOwned {
                channel_id,
                sequence_number: seq,
                error_code: s255(code),
            }))
        };
        let mut out = Vec::new();
        let user_for_ch = self.channel_users.get(&channel_id).cloned();
        let forced = self
            .cfg
            .faults
            .reject_shares
            .as_ref()
            .filter(|(every, _)| *every > 0 && n % every == 0)
            .map(|(_, code)| code.clone())
            .or_else(|| {
                user_for_ch
                    .as_deref()
                    .and_then(|u| self.cfg.faults.reject_identity_shares.get(u).cloned())
            });
        let mut accepted_bits: Option<u32> = None;
        let result: std::result::Result<bool, String> =
            match (forced, self.channels.get_mut(&channel_id)) {
                (Some(code), _) => Err(code),
                (None, Some((owner, ch))) if *owner == conn => {
                    let target_bits = ch.get_target().to_compact_lossy().to_consensus();
                    let res = ch.validate_share(s);
                    let acc = ch.get_share_accounting();
                    let ack = || {
                        msg::mining(MiningOwned::SubmitSharesSuccess(SubmitSharesSuccessOwned {
                            channel_id,
                            last_sequence_number: acc.get_last_share_sequence_number(),
                            new_submits_accepted_count: acc.get_last_batch_accepted(),
                            new_shares_sum: acc.get_last_batch_work_sum(),
                        }))
                    };
                    match res {
                        Ok(ShareValidationResult::Valid(_)) => {
                            accepted_bits = Some(target_bits);
                            if acc.should_acknowledge() {
                                out.push(Action::Send(conn, ack()));
                                self.log.acks.push((
                                    acc.get_last_share_sequence_number(),
                                    acc.get_last_batch_accepted(),
                                    acc.get_last_batch_work_sum(),
                                ));
                            }
                            Ok(false)
                        }
                        Ok(ShareValidationResult::BlockFound(..)) => {
                            accepted_bits = Some(target_bits);
                            out.push(Action::Send(conn, ack()));
                            self.log.acks.push((
                                acc.get_last_share_sequence_number(),
                                acc.get_last_batch_accepted(),
                                acc.get_last_batch_work_sum(),
                            ));
                            Ok(true)
                        }
                        Err(
                            ShareValidationError::Invalid(c)
                            | ShareValidationError::Stale(c)
                            | ShareValidationError::InvalidJobId(c)
                            | ShareValidationError::DoesNotMeetTarget(c)
                            | ShareValidationError::VersionRollingNotAllowed(c)
                            | ShareValidationError::DuplicateShare(c)
                            | ShareValidationError::BadExtranonceSize(c),
                        ) => Err(c.to_string()),
                        Err(e) => Err(format!("{e:?}")),
                    }
                }
                (None, _) => Err(mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_CHANNEL_ID.into()),
            };
        if let (Some(bits), Some(user)) = (accepted_bits, user_for_ch) {
            let e = self.identity_accounting.entry(user).or_default();
            e.0 = e.0.saturating_add(1);
            e.1 = e.1.saturating_add(u128::from(compact_share_weight(bits)));
        }
        if let Err(code) = &result {
            out.push(Action::Send(conn, error(code)));
        }
        self.log.shares.push(ShareLog {
            seq,
            job_id,
            result,
        });
        if let Some(DisconnectAt::AfterShares(k)) = self.cfg.faults.disconnect {
            if n >= k {
                out.push(Action::Close(conn));
            }
        }
        out
    }

    // ---- JDS ----

    fn on_jd(&mut self, conn: u64, m: JobDeclarationOwned) -> Vec<Action> {
        match m {
            JobDeclarationOwned::AllocateMiningJobToken(a) => self.on_allocate(conn, a),
            JobDeclarationOwned::DeclareMiningJob(d) => self.on_declare(conn, d),
            JobDeclarationOwned::ProvideMissingTransactionsSuccess(p) => {
                self.on_missing_txs(conn, p)
            }
            JobDeclarationOwned::PushSolution(p) => {
                self.on_push_solution(conn, p);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn on_allocate(&mut self, conn: u64, a: AllocateMiningJobTokenOwned) -> Vec<Action> {
        let token = match (self.cfg.faults.replay_allocated_token, self.last_allocated) {
            (true, Some(t)) => t,
            _ => {
                let t = self.next_token;
                self.next_token += 1;
                t
            }
        };
        self.allocated.insert(token, (conn, Instant::now()));
        self.last_allocated = Some(token);
        self.log.tokens_allocated += 1;
        let outputs = coinbase::serialize_outputs(&[TxOut {
            value: 0,
            script: self.cfg.pool_script.clone(),
        }]);
        vec![Action::Send(
            conn,
            msg::jd(JobDeclarationOwned::AllocateMiningJobTokenSuccess(
                AllocateMiningJobTokenSuccessOwned {
                    request_id: a.request_id,
                    mining_job_token: msg::b0255(tok(token)).expect("8 bytes"),
                    coinbase_outputs: msg::b064k(outputs).expect("small"),
                },
            )),
        )]
    }

    fn declare_error(
        &mut self,
        conn: u64,
        request_id: u32,
        code: &str,
        rounds: u32,
    ) -> Vec<Action> {
        self.log.declarations.push(DeclLog {
            request_id,
            missing_tx_rounds: rounds,
            result: Err(code.to_string()),
        });
        vec![self.declare_answer(
            conn,
            msg::jd(JobDeclarationOwned::DeclareMiningJobError(
                DeclareMiningJobErrorOwned {
                    request_id,
                    error_code: s255(code),
                    error_details: msg::b064k(Vec::new()).expect("empty"),
                },
            )),
        )]
    }

    /// The answer to a declaration, delayed by `slow_declare`.
    fn declare_answer(&self, conn: u64, m: AnyMessageOwned) -> Action {
        match self.cfg.faults.slow_declare {
            Some(d) => Action::SendLater(conn, m, d),
            None => Action::Send(conn, m),
        }
    }

    fn on_declare(&mut self, conn: u64, d: DeclareMiningJobOwned) -> Vec<Action> {
        use job_declaration_sv2::*;
        self.n_declares += 1;
        let n = self.n_declares;
        self.log
            .tokens_presented
            .push(d.mining_job_token.to_owned_bytes());
        if self.cfg.faults.disconnect == Some(DisconnectAt::OnDeclare) {
            return vec![Action::Close(conn)];
        }
        let request_id = d.request_id;
        let Some(token) = untok(d.mining_job_token.as_bytes()) else {
            return self.declare_error(
                conn,
                request_id,
                ERROR_CODE_DECLARE_MINING_JOB_INVALID_MINING_JOB_TOKEN,
                0,
            );
        };
        if self
            .allocated
            .get(&token)
            .is_none_or(|(owner, _)| *owner != conn)
        {
            return self.declare_error(
                conn,
                request_id,
                ERROR_CODE_DECLARE_MINING_JOB_INVALID_MINING_JOB_TOKEN,
                0,
            );
        }
        if let Some(r) = self.cfg.faults.refuse_declare.clone() {
            if r.hits(n) {
                self.allocated.remove(&token);
                return self.declare_error(conn, request_id, &r.code, 0);
            }
        }
        if let Err(code) = self.check_declared_coinbase(&d) {
            self.allocated.remove(&token);
            return self.declare_error(conn, request_id, code, 0);
        }
        let missing = self.missing_positions(&d);
        if !missing.is_empty() {
            self.pending
                .insert((conn, request_id), PendingDecl { msg: d, rounds: 1 });
            return vec![Action::Send(
                conn,
                msg::jd(JobDeclarationOwned::ProvideMissingTransactions(
                    ProvideMissingTransactionsOwned {
                        request_id,
                        unknown_tx_position_list: binary_sv2::Seq064KOwned::new(missing)
                            .expect("≤ 65535"),
                    },
                )),
            )];
        }
        self.finish_declare(conn, d, token, 0)
    }

    fn on_missing_txs(
        &mut self,
        conn: u64,
        p: ProvideMissingTransactionsSuccessOwned,
    ) -> Vec<Action> {
        let Some(pd) = self.pending.remove(&(conn, p.request_id)) else {
            return Vec::new();
        };
        let token = untok(pd.msg.mining_job_token.as_bytes()).expect("checked");
        for raw in p.transaction_list.iter() {
            if let Ok(tx) = deserialize::<Transaction>(raw.as_bytes()) {
                self.mempool.insert(tx.compute_wtxid().to_byte_array(), tx);
            }
        }
        if !self.missing_positions(&pd.msg).is_empty() {
            self.allocated.remove(&token);
            return self.declare_error(
                conn,
                p.request_id,
                job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_MISSING_TXS,
                pd.rounds,
            );
        }
        if !self.allocated.contains_key(&token) {
            return self.declare_error(
                conn,
                p.request_id,
                job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_MINING_JOB_TOKEN,
                pd.rounds,
            );
        }
        self.finish_declare(conn, pd.msg, token, pd.rounds)
    }

    fn missing_positions(&self, d: &DeclareMiningJobOwned) -> Vec<u16> {
        d.wtxid_list
            .iter()
            .enumerate()
            .filter(|(_, w)| !self.mempool.contains_key(&w.to_array()))
            .map(|(i, _)| i as u16)
            .collect()
    }

    /// Rebuilds the coinbase the JDS way and checks what `checkBlock` would
    /// about it: one input, BIP-34 height, witness commitment.
    fn rebuild_declared(
        d: &DeclareMiningJobOwned,
    ) -> std::result::Result<Transaction, &'static str> {
        use job_declaration_sv2::*;
        let prefix = d.coinbase_tx_prefix.as_bytes();
        let suffix = d.coinbase_tx_suffix.as_bytes();
        const OFF: usize = 43;
        if prefix.len() <= OFF {
            return Err(ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX);
        }
        let mut cursor = &prefix[OFF..];
        let s: bitcoin::VarInt = bitcoin::consensus::Decodable::consensus_decode(&mut cursor)
            .map_err(|_| ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX)?;
        let offset = OFF + s.size();
        let in_prefix = prefix.len() - offset;
        let n = (s.0 as usize)
            .checked_sub(in_prefix)
            .ok_or(ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX)?;
        let mut raw = prefix.to_vec();
        raw.extend(std::iter::repeat_n(0u8, n));
        raw.extend_from_slice(suffix);
        let tx: Transaction =
            deserialize(&raw).map_err(|_| ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX)?;
        if tx.input.len() != 1 {
            return Err(ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX_INPUT);
        }
        Ok(tx)
    }

    fn check_declared_coinbase(
        &self,
        d: &DeclareMiningJobOwned,
    ) -> std::result::Result<(), &'static str> {
        use job_declaration_sv2::*;
        let tx = Self::rebuild_declared(d)?;
        // bad-cb-height
        let height = |h: u32| {
            bitcoin::script::Builder::new()
                .push_int(h as i64)
                .into_script()
        };
        let script_sig = tx.input[0].script_sig.as_bytes();
        if !script_sig.starts_with(height(self.cfg.tip.height + 1).as_bytes()) {
            // Built on the tip before this one: the pool's node moved on
            // while the declaration was in flight (SRI's JDS answers
            // stale-chain-tip when its tip moves under a declaration).
            if script_sig.starts_with(height(self.cfg.tip.height).as_bytes()) {
                return Err(ERROR_CODE_DECLARE_MINING_JOB_STALE_CHAIN_TIP);
            }
            return Err(ERROR_CODE_DECLARE_MINING_JOB_INVALID_JOB);
        }
        // BIP-141: a coinbase witness needs a matching commitment
        // (unexpected-witness / bad-witness-merkle-match).
        let witness = &tx.input[0].witness;
        if !witness.is_empty() {
            let reserved = match (witness.len(), witness.nth(0)) {
                (1, Some(r)) if r.len() == 32 => r.to_vec(),
                _ => return Err(ERROR_CODE_DECLARE_MINING_JOB_INVALID_JOB),
            };
            let mut leaves = vec![[0u8; 32]];
            leaves.extend(d.wtxid_list.iter().map(|w| w.to_array()));
            let root = witness_merkle_root(&leaves);
            let commitment = sha256d::Hash::hash(&[&root[..], &reserved].concat()).to_byte_array();
            let found = tx.output.iter().rev().find(|o| {
                o.script_pubkey.as_bytes().len() >= 38
                    && o.script_pubkey.as_bytes()[..6] == [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]
            });
            match found {
                Some(o) if o.script_pubkey.as_bytes()[6..38] == commitment => {}
                _ => return Err(ERROR_CODE_DECLARE_MINING_JOB_INVALID_JOB),
            }
        }
        Ok(())
    }

    fn finish_declare(
        &mut self,
        conn: u64,
        d: DeclareMiningJobOwned,
        token: u64,
        rounds: u32,
    ) -> Vec<Action> {
        let tx = Self::rebuild_declared(&d).expect("checked at declaration");
        let txids: Vec<Hash32> = d
            .wtxid_list
            .iter()
            .map(|w| self.mempool[&w.to_array()].compute_txid().to_byte_array())
            .collect();
        let path = jds_merkle_path(tx.compute_txid().to_byte_array(), &txids);
        let tip = self.cfg.tip;
        let replay = match (self.cfg.faults.replay_activated_token, self.last_activated) {
            (true, Some(t)) => Some(t),
            _ => None,
        };
        let activated = match replay {
            Some(t) => t,
            None => {
                let t = self.next_token;
                self.next_token += 1;
                t
            }
        };
        self.allocated.remove(&token);
        if replay.is_none() {
            // A replayed token points nowhere: it was spent.
            self.active.insert(activated, (token, Instant::now(), conn));
        }
        self.last_activated = Some(activated);
        self.last_declared
            .insert(conn, (tx.clone(), path.clone(), tip.prev_hash));
        self.declared.insert(
            token,
            Declared {
                coinbase: tx,
                version: d.version,
                prev_hash: tip.prev_hash,
                nbits: tip.nbits,
                merkle_path: path,
                activated_at: Instant::now(),
            },
        );
        self.log.declarations.push(DeclLog {
            request_id: d.request_id,
            missing_tx_rounds: rounds,
            result: Ok(()),
        });
        vec![self.declare_answer(
            conn,
            msg::jd(JobDeclarationOwned::DeclareMiningJobSuccess(
                DeclareMiningJobSuccessOwned {
                    request_id: d.request_id,
                    new_mining_job_token: msg::b0255(tok(activated)).expect("8 bytes"),
                },
            )),
        )]
    }

    /// Unlike SRI (a no-op), rebuild the block header from the latest
    /// declaration and check its proof of work.
    fn on_push_solution(&mut self, conn: u64, p: PushSolutionOwned) {
        let Some((tx, path, prev)) = self.last_declared.get(&conn) else {
            return;
        };
        let mut tx = tx.clone();
        let e = p.extranonce.as_bytes();
        let mut script = tx.input[0].script_sig.to_bytes();
        if script.len() < e.len() {
            return;
        }
        let at = script.len() - e.len();
        script[at..].copy_from_slice(e);
        tx.input[0].script_sig = script.into();
        let root = path
            .iter()
            .fold(tx.compute_txid().to_byte_array(), |acc, h| {
                sha256d::Hash::hash(&[acc, *h].concat()).to_byte_array()
            });
        let header = Header {
            version: Version::from_consensus(p.version as i32),
            prev_blockhash: BlockHash::from_byte_array(p.prev_hash.to_array()),
            merkle_root: TxMerkleNode::from_byte_array(root),
            time: p.ntime,
            bits: CompactTarget::from_consensus(p.nbits),
            nonce: p.nonce,
        };
        let hash = header.block_hash();
        self.log.solutions.push(SolutionLog {
            valid_pow: Target::from_compact(header.bits).is_met_by(hash),
            prev_hash_matches: p.prev_hash.to_array() == *prev,
            block_hash: hash.to_byte_array(),
        });
    }
}

fn witness_merkle_root(leaves: &[Hash32]) -> Hash32 {
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::new();
        for c in level.chunks(2) {
            let r = if c.len() == 2 { c[1] } else { c[0] };
            next.push(sha256d::Hash::hash(&[c[0], r].concat()).to_byte_array());
        }
        level = next;
    }
    level[0]
}
