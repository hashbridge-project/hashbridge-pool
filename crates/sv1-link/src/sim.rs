//! Deterministic in-process Stratum V1 + `btcpool`/`btcagent` mock pool
//! (`MockSv1Pool`) for unit tests and hub integration tests.

use crate::coinbase::{self, Hash32};
use crate::exmsg::{
    self, ExFrame, STATUS_ACCEPT, STATUS_DUPLICATE_SHARE, STATUS_ILLEGAL_VERMASK,
    STATUS_JOB_NOT_FOUND_OR_STALE, STATUS_LOW_DIFFICULTY, STATUS_SOLVED,
};
use crate::wire::{WireMsg, WireReader, WireWriter};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

/// Behavior profile of a [`MockSv1Pool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimBehavior {
    /// Authentic `btcpool` C++ behavior (`StratumSession.cc:102, 389`,
    /// `StratumSessionBitcoin.cc:177-187`): activates agent mode only when
    /// `mining.subscribe` `params[0]` starts with `"btccom-agent/"`, sets
    /// `extranonce2_size = 8`, keeps `subres_enabled = false` until
    /// `agent.get_capabilities` is received AFTER `mining.authorize` succeeds
    /// (modeling `StratumMessageNullDispatcher` -> `StratumMessageAgentDispatcher`),
    /// sends `0x10` `SUBMIT_RESPONSE` only when `subres_enabled == true`,
    /// rejects JSON `mining.submit` when `is_agent`, and verifies `0x01`/`0x04`/
    /// `0x02`/`0x03`/`0x12`/`0x13` with exact `btcpool` coinbase & XOR version rules.
    BtcPoolAgent,
    /// Standard Stratum V1 pool (e.g. CKPool/Braiins/Foundry/SRI).
    /// Either replies with JSON-RPC error `[20, "unknown method", null]` to
    /// `agent.get_capabilities` (`drop_on_capabilities = false`), or drops TCP
    /// immediately on `agent.get_capabilities` (`drop_on_capabilities = true`).
    StandardSv1 {
        en2_size: usize,
        drop_on_capabilities: bool,
    },
    /// Standard Stratum V1 pool that silently ignores `agent.get_capabilities`
    /// (never replies to it), exercising `AgentMode::Auto` timeout fallback on
    /// the same authorized TCP socket.
    SilentIgnoreCapabilities { en2_size: usize },
}

/// Configuration for [`MockSv1Pool::start`].
#[derive(Debug, Clone)]
pub struct SimConfig {
    pub behavior: SimBehavior,
    pub extranonce1: Vec<u8>,
    pub initial_difficulty: f64,
    pub version_mask: u32,
    pub allow_authorize: bool,
    pub expected_user: Option<String>,
    pub expected_password: Option<String>,
    pub initial_nbits: u32,
    pub initial_version: u32,
    pub initial_ntime: u32,
    pub initial_prev_hash: Hash32,
    pub merkle_branch: Vec<Hash32>,
    pub send_initial_job: bool,
    pub notify_before_diff: bool,
    /// If true, drop TCP immediately on `mining.configure` (tests retry without
    /// `mining.configure` while keeping `try_agent` enabled).
    pub drop_on_configure: bool,
    /// If true, silently ignore `mining.configure` (tests timeout continuation
    /// on the same socket with `version_mask = 0`).
    pub silent_ignore_configure: bool,
    /// If true on `BtcPoolAgent`, `agent.get_capabilities` returns an empty
    /// capability list (omitting `"subres"`), testing `Auto` reconnect with
    /// `STANDARD_USER_AGENT` so `btcpool` doesn't ignore JSON `mining.submit`.
    pub disable_capabilities: bool,
    /// If true on `BtcPoolAgent`, silently ignore `agent.get_capabilities`
    /// (never reply), testing `Auto` timeout + reconnect with `STANDARD_USER_AGENT`.
    pub silent_ignore_capabilities: bool,
    /// The BIP-34 height in the coinbase of jobs built from the template
    /// (`None`: `100 + short job id`). A hub harness sets it to follow a chain.
    pub initial_height: Option<u32>,
}

impl SimConfig {
    pub fn btc_agent() -> Self {
        Self::with_behavior(SimBehavior::BtcPoolAgent)
    }

    pub fn standard_sv1(en2_size: usize, drop_on_capabilities: bool) -> Self {
        Self::with_behavior(SimBehavior::StandardSv1 {
            en2_size,
            drop_on_capabilities,
        })
    }

    pub fn silent_ignore_capabilities(en2_size: usize) -> Self {
        Self::with_behavior(SimBehavior::SilentIgnoreCapabilities { en2_size })
    }

    fn with_behavior(behavior: SimBehavior) -> Self {
        Self {
            behavior,
            extranonce1: vec![0xaa, 0xbb, 0xcc, 0xdd],
            initial_difficulty: 1.0 / 65_536.0,
            version_mask: 0x1fff_e000,
            allow_authorize: true,
            expected_user: None,
            expected_password: None,
            initial_nbits: 0x207f_ffff,
            initial_version: 0x2000_0000,
            initial_ntime: 1_700_000_000,
            initial_prev_hash: [0x11; 32],
            merkle_branch: Vec::new(),
            send_initial_job: true,
            notify_before_diff: false,
            drop_on_configure: false,
            silent_ignore_configure: false,
            disable_capabilities: false,
            silent_ignore_capabilities: false,
            initial_height: None,
        }
    }
}

/// One share accepted by [`MockSv1Pool`], including the pool-reconstructed
/// coinbase and 80-byte Bitcoin header for byte-for-byte verification in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedShare {
    pub user_identity: String,
    pub job_id: String,
    pub session_id: Option<u16>,
    pub coinbase: Vec<u8>,
    pub header: [u8; 80],
    pub header_hash: Hash32,
    pub version: u32,
    pub ntime: u32,
    pub nonce: u32,
    pub is_block: bool,
}

/// Per-identity share accounting recorded by [`MockSv1Pool`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IdentityStats {
    pub accepted_shares: u64,
    /// Accepted work in share-weight units (`difficulty * 65536`), matching
    /// `hubledger::target::share_weight`.
    pub accepted_work: u128,
    pub rejected_shares: u64,
}

/// Snapshot of telemetry recorded by [`MockSv1Pool`].
#[derive(Debug, Clone, Default)]
pub struct SimStats {
    pub connections: usize,
    pub accepted_shares: Vec<AcceptedShare>,
    pub rejected_shares: Vec<(String, String)>,
    pub per_identity: HashMap<String, IdentityStats>,
    pub authorize_attempts: HashMap<String, u32>,
    pub registered_workers: HashMap<u16, (String, String)>,
    pub unregistered_workers: Vec<u16>,
    pub suggested_difficulties: Vec<f64>,
    pub subres_enabled_count: usize,
    pub subscribed_user_agents: Vec<String>,
}

#[derive(Debug, Clone)]
struct SimJob {
    job_id: String,
    prev_hash: Hash32,
    coinb1: Vec<u8>,
    coinb2: Vec<u8>,
    merkle_branch: Vec<Hash32>,
    version: u32,
    nbits: u32,
    ntime: u32,
    clean_jobs: bool,
}

#[derive(Debug, Clone)]
enum ControlMsg {
    PushJob(SimJob),
    SetDifficulty(f64),
    SendMiningSetDiff { diff_exp: u8, session_ids: Vec<u16> },
    SetVersionMask(u32),
    Disconnect,
    DisconnectUser(String),
    RawBytes(Vec<u8>),
}

struct SharedState {
    cfg: SimConfig,
    next_job_seq: u8,
    last_job_id: Option<String>,
    jobs: HashMap<String, SimJob>,
    short_jobs: HashMap<u8, String>,
    pool_diff: f64,
    session_diffs: HashMap<u16, f64>,
    version_mask: u32,
    stall_submits: bool,
    force_reject_status: Option<i32>,
    refused_users: HashMap<String, String>,
    reject_user_shares: HashMap<String, (i32, String)>,
    disconnect_next_submit: bool,
    seen_shares: HashSet<(String, String, Vec<u8>, u32, u32, u32)>,
    stats: SimStats,
}

impl SharedState {
    fn en2_size(&self) -> usize {
        match self.cfg.behavior {
            SimBehavior::BtcPoolAgent => 8,
            SimBehavior::StandardSv1 { en2_size, .. }
            | SimBehavior::SilentIgnoreCapabilities { en2_size } => en2_size,
        }
    }

    fn build_job(
        &mut self,
        prev_hash: Hash32,
        version: u32,
        nbits: u32,
        ntime: u32,
        merkle_branch: Vec<Hash32>,
        clean_jobs: bool,
    ) -> SimJob {
        let short = self.next_job_seq;
        self.next_job_seq = self.next_job_seq.wrapping_add(1);
        let job_id = short.to_string();
        let en_total = self.cfg.extranonce1.len() + self.en2_size();
        let height = self.cfg.initial_height.unwrap_or(100 + short as u32);
        let (coinb1, coinb2) = build_mock_coinbase(height, en_total);
        let job = SimJob {
            job_id: job_id.clone(),
            prev_hash,
            coinb1,
            coinb2,
            merkle_branch,
            version,
            nbits,
            ntime,
            clean_jobs,
        };
        if clean_jobs {
            self.jobs.clear();
            self.short_jobs.clear();
            self.seen_shares.clear();
        }
        self.short_jobs.insert(short, job_id.clone());
        self.last_job_id = Some(job_id.clone());
        self.jobs.insert(job_id, job.clone());
        job
    }

    /// Return the current template job for a newly authorizing connection
    /// without clearing existing connections' jobs.
    fn initial_job_for_auth(&mut self) -> SimJob {
        if let Some(id) = &self.last_job_id {
            if let Some(existing) = self.jobs.get(id) {
                if existing.prev_hash == self.cfg.initial_prev_hash
                    && existing.nbits == self.cfg.initial_nbits
                {
                    let mut j = existing.clone();
                    j.clean_jobs = true;
                    return j;
                }
            }
        }
        let prev = self.cfg.initial_prev_hash;
        let ver = self.cfg.initial_version;
        let nbits = self.cfg.initial_nbits;
        let ntime = self.cfg.initial_ntime;
        let branch = self.cfg.merkle_branch.clone();
        let mut j = self.build_job(prev, ver, nbits, ntime, branch, false);
        j.clean_jobs = true;
        j
    }
}

fn build_mock_coinbase(height: u32, en_total: usize) -> (Vec<u8>, Vec<u8>) {
    // Minimal BIP-34 coinbase split around `en_total` extranonce bytes.
    let h_bytes = height.to_le_bytes();
    let mut h_len = 4;
    while h_len > 1 && h_bytes[h_len - 1] == 0 {
        h_len -= 1;
    }
    let mut h_push = Vec::with_capacity(h_len + 2);
    let need_zero = (h_bytes[h_len - 1] & 0x80) != 0;
    h_push.push((h_len + usize::from(need_zero)) as u8);
    h_push.extend_from_slice(&h_bytes[..h_len]);
    if need_zero {
        h_push.push(0);
    }

    let tag = b"/mockpool/";
    let script_len = h_push.len() + 1 + en_total + 1 + tag.len();

    let mut c1 = Vec::new();
    c1.extend_from_slice(&1u32.to_le_bytes()); // version
    c1.push(1); // 1 input
    c1.extend_from_slice(&[0u8; 32]); // null outpoint hash
    c1.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // null outpoint idx
    c1.push(script_len as u8);
    c1.extend_from_slice(&h_push);
    c1.push(en_total as u8);

    let mut c2 = Vec::new();
    c2.push(tag.len() as u8);
    c2.extend_from_slice(tag);
    c2.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence
    c2.push(1); // 1 output
    c2.extend_from_slice(&312_500_000u64.to_le_bytes());
    let script = [
        0x00u8, 0x14, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    ];
    c2.push(script.len() as u8);
    c2.extend_from_slice(&script);
    c2.extend_from_slice(&0u32.to_le_bytes()); // locktime
    (c1, c2)
}

fn job_notify_json(job: &SimJob) -> Value {
    let branch: Vec<Value> = job
        .merkle_branch
        .iter()
        .map(|h| Value::String(hex::encode(h)))
        .collect();
    json!({
        "id": Value::Null,
        "method": "mining.notify",
        "params": [
            job.job_id,
            coinbase::stratum_prevhash(&job.prev_hash),
            hex::encode(&job.coinb1),
            hex::encode(&job.coinb2),
            branch,
            format!("{:08x}", job.version),
            format!("{:08x}", job.nbits),
            format!("{:08x}", job.ntime),
            job.clean_jobs,
        ],
    })
}

/// A live in-process Stratum V1 / `btcagent` mock pool listening on `127.0.0.1:0`.
pub struct MockSv1Pool {
    addr: SocketAddr,
    state: Arc<Mutex<SharedState>>,
    ctl: broadcast::Sender<ControlMsg>,
    task: JoinHandle<()>,
}

impl MockSv1Pool {
    pub async fn start(cfg: SimConfig) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (ctl, _) = broadcast::channel(64);

        let initial_diff = cfg.initial_difficulty;
        let version_mask = cfg.version_mask;
        let state = Arc::new(Mutex::new(SharedState {
            cfg,
            next_job_seq: 1,
            last_job_id: None,
            jobs: HashMap::new(),
            short_jobs: HashMap::new(),
            pool_diff: initial_diff,
            session_diffs: HashMap::new(),
            version_mask,
            stall_submits: false,
            force_reject_status: None,
            refused_users: HashMap::new(),
            reject_user_shares: HashMap::new(),
            disconnect_next_submit: false,
            seen_shares: HashSet::new(),
            stats: SimStats::default(),
        }));

        let st = state.clone();
        let ctl_tx = ctl.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let conn_state = st.clone();
                let conn_ctl = ctl_tx.subscribe();
                {
                    conn_state.lock().unwrap().stats.connections += 1;
                }
                tokio::spawn(handle_conn(stream, conn_state, conn_ctl));
            }
        });

        Ok(Self {
            addr,
            state,
            ctl,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn endpoint(&self) -> String {
        self.addr.to_string()
    }

    pub fn push_job(
        &self,
        prev_hash: Hash32,
        version: u32,
        nbits: u32,
        ntime: u32,
        merkle_branch: Vec<Hash32>,
        clean_jobs: bool,
    ) -> String {
        let job = self.state.lock().unwrap().build_job(
            prev_hash,
            version,
            nbits,
            ntime,
            merkle_branch,
            clean_jobs,
        );
        let id = job.job_id.clone();
        let _ = self.ctl.send(ControlMsg::PushJob(job));
        id
    }

    /// Set the template later jobs (and each new connection's first job)
    /// are built from: a harness following a chain calls it on each tip.
    pub fn set_template(
        &self,
        prev_hash: Hash32,
        version: u32,
        nbits: u32,
        ntime: u32,
        height: Option<u32>,
    ) {
        let mut st = self.state.lock().unwrap();
        st.cfg.initial_prev_hash = prev_hash;
        st.cfg.initial_version = version;
        st.cfg.initial_nbits = nbits;
        st.cfg.initial_ntime = ntime;
        st.cfg.initial_height = height;
    }

    /// Push a job built from the current template to every connection.
    pub fn push_template_job(&self, clean_jobs: bool) -> String {
        let (prev, version, nbits, ntime, branch) = {
            let st = self.state.lock().unwrap();
            (
                st.cfg.initial_prev_hash,
                st.cfg.initial_version,
                st.cfg.initial_nbits,
                st.cfg.initial_ntime,
                st.cfg.merkle_branch.clone(),
            )
        };
        self.push_job(prev, version, nbits, ntime, branch, clean_jobs)
    }

    /// Accept (or refuse) `mining.authorize` from now on.
    pub fn set_allow_authorize(&self, allow: bool) {
        self.state.lock().unwrap().cfg.allow_authorize = allow;
    }

    pub fn set_difficulty(&self, diff: f64) {
        self.state.lock().unwrap().pool_diff = diff;
        let _ = self.ctl.send(ControlMsg::SetDifficulty(diff));
    }

    pub fn send_mining_set_diff(&self, diff_exp: u8, session_ids: Vec<u16>) {
        if let Some(diff) = exmsg::diff_from_exp(diff_exp) {
            let mut st = self.state.lock().unwrap();
            for &sid in &session_ids {
                st.session_diffs.insert(sid, diff);
            }
        }
        let _ = self.ctl.send(ControlMsg::SendMiningSetDiff {
            diff_exp,
            session_ids,
        });
    }

    pub fn set_version_mask(&self, mask: u32) {
        self.state.lock().unwrap().version_mask = mask;
        let _ = self.ctl.send(ControlMsg::SetVersionMask(mask));
    }

    pub fn set_stall_submits(&self, stall: bool) {
        self.state.lock().unwrap().stall_submits = stall;
    }

    pub fn set_force_reject(&self, status: Option<i32>) {
        self.state.lock().unwrap().force_reject_status = status;
    }

    pub fn set_disconnect_next_submit(&self, flag: bool) {
        self.state.lock().unwrap().disconnect_next_submit = flag;
    }

    pub fn disconnect_client(&self) {
        let _ = self.ctl.send(ControlMsg::Disconnect);
    }

    /// Refuse `mining.authorize` for a specific `user_identity` with `reason`.
    pub fn set_refused_user(&self, user: impl Into<String>, reason: impl Into<String>) {
        self.state
            .lock()
            .unwrap()
            .refused_users
            .insert(user.into(), reason.into());
    }

    pub fn clear_refused_user(&self, user: &str) {
        self.state.lock().unwrap().refused_users.remove(user);
    }

    /// Reject every share submitted by a specific `user_identity`.
    pub fn set_reject_user_shares(
        &self,
        user: impl Into<String>,
        code: i32,
        reason: impl Into<String>,
    ) {
        self.state
            .lock()
            .unwrap()
            .reject_user_shares
            .insert(user.into(), (code, reason.into()));
    }

    pub fn clear_reject_user_shares(&self, user: &str) {
        self.state.lock().unwrap().reject_user_shares.remove(user);
    }

    /// Disconnect only connections authorized as `user_identity`, leaving all
    /// other connections (such as the hub's Arrangement 1 link) untouched.
    pub fn disconnect_identity(&self, user: &str) {
        let _ = self.ctl.send(ControlMsg::DisconnectUser(user.to_string()));
    }

    /// Per-identity accepted share count and total accepted work (in
    /// share-weight units).
    pub fn identity_accounting(&self, user: &str) -> (u64, u128) {
        let st = self.state.lock().unwrap();
        st.stats
            .per_identity
            .get(user)
            .map(|s| (s.accepted_shares, s.accepted_work))
            .unwrap_or((0, 0))
    }

    pub fn send_raw_bytes(&self, bytes: Vec<u8>) {
        let _ = self.ctl.send(ControlMsg::RawBytes(bytes));
    }

    pub fn stats(&self) -> SimStats {
        self.state.lock().unwrap().stats.clone()
    }

    pub fn shutdown(&self) {
        let _ = self.ctl.send(ControlMsg::Disconnect);
        self.task.abort();
    }
}

impl Drop for MockSv1Pool {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_conn(
    stream: tokio::net::TcpStream,
    state: Arc<Mutex<SharedState>>,
    mut ctl: broadcast::Receiver<ControlMsg>,
) {
    let (rh, wh) = stream.into_split();
    let mut reader = WireReader::new(rh);
    let mut writer = WireWriter::new(wh);

    let mut is_agent = false;
    let mut authorized = false;
    let mut conn_user = String::new();
    let mut subres_enabled = false;
    let mut submit_index: u16 = 0;

    loop {
        tokio::select! {
            msg = reader.read_msg() => {
                let Ok(Some(msg)) = msg else {
                    break;
                };
                match msg {
                    WireMsg::Json(val) => {
                        let Some(method) = val.get("method").and_then(|m| m.as_str()) else {
                            continue;
                        };
                        let id = val.get("id").cloned().unwrap_or(Value::Null);
                        let params = val.get("params").and_then(|p| p.as_array()).cloned().unwrap_or_default();
                        match method {
                            "mining.configure" => {
                                let (drop_cfg, ignore_cfg, mask) = {
                                    let st = state.lock().unwrap();
                                    (st.cfg.drop_on_configure, st.cfg.silent_ignore_configure, st.version_mask)
                                };
                                if drop_cfg {
                                    break;
                                }
                                if ignore_cfg {
                                    continue;
                                }
                                let mut res = serde_json::Map::new();
                                if let Some(exts) = params.first().and_then(|v| v.as_array()) {
                                    if exts.iter().any(|v| v.as_str() == Some("version-rolling")) {
                                        if mask != 0 {
                                            let req_mask = params
                                                .get(1)
                                                .and_then(|o| o.get("version-rolling.mask"))
                                                .and_then(|v| v.as_str())
                                                .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                                                .unwrap_or(mask);
                                            let eff = mask & req_mask;
                                            res.insert("version-rolling".into(), Value::Bool(true));
                                            res.insert("version-rolling.mask".into(), Value::String(format!("{eff:08x}")));
                                        } else {
                                            res.insert("version-rolling".into(), Value::Bool(false));
                                        }
                                    }
                                    if exts.iter().any(|v| v.as_str() == Some("minimum-difficulty")) {
                                        res.insert("minimum-difficulty".into(), Value::Bool(true));
                                    }
                                }
                                if writer.write_json(&json!({"id": id, "result": Value::Object(res), "error": Value::Null})).await.is_err() {
                                    break;
                                }
                            }
                            "mining.subscribe" => {
                                let ua = params.first().and_then(|v| v.as_str()).unwrap_or("");
                                let (en1_hex, en2_size, behavior) = {
                                    let mut st = state.lock().unwrap();
                                    st.stats.subscribed_user_agents.push(ua.to_string());
                                    (hex::encode(&st.cfg.extranonce1), st.en2_size(), st.cfg.behavior.clone())
                                };
                                is_agent = matches!(behavior, SimBehavior::BtcPoolAgent)
                                    && ua.starts_with("btccom-agent/");
                                let reply = json!({
                                    "id": id,
                                    "result": [
                                        [["mining.set_difficulty", "sub-diff"], ["mining.notify", "sub-notify"]],
                                        en1_hex,
                                        en2_size,
                                    ],
                                    "error": Value::Null,
                                });
                                if writer.write_json(&reply).await.is_err() {
                                    break;
                                }
                            }
                            "agent.get_capabilities" => {
                                let (behavior, disable_caps, silent_caps) = {
                                    let st = state.lock().unwrap();
                                    (
                                        st.cfg.behavior.clone(),
                                        st.cfg.disable_capabilities,
                                        st.cfg.silent_ignore_capabilities,
                                    )
                                };
                                match behavior {
                                    SimBehavior::BtcPoolAgent if is_agent => {
                                        if silent_caps {
                                            continue;
                                        }
                                        if disable_caps {
                                            let reply = json!({
                                                "id": id,
                                                "result": { "capabilities": [] },
                                                "error": Value::Null,
                                            });
                                            if writer.write_json(&reply).await.is_err() {
                                                break;
                                            }
                                            continue;
                                        }
                                        let requested_subres = params
                                            .first()
                                            .and_then(|v| v.as_array())
                                            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("subres")));
                                        // Authentic btcpool NullDispatcher model:
                                        // setSubmitResponse(true) only takes effect AFTER
                                        // mining.authorize has created StratumMessageAgentDispatcher.
                                        if authorized && requested_subres {
                                            subres_enabled = true;
                                            state.lock().unwrap().stats.subres_enabled_count += 1;
                                        }
                                        let has_verrol = state.lock().unwrap().version_mask != 0;
                                        let mut caps = vec!["subres"];
                                        if has_verrol {
                                            caps.push("verrol");
                                        }
                                        let reply = json!({
                                            "id": id,
                                            "result": { "capabilities": caps },
                                            "error": Value::Null,
                                        });
                                        if writer.write_json(&reply).await.is_err() {
                                            break;
                                        }
                                    }
                                    SimBehavior::StandardSv1 { drop_on_capabilities: true, .. } => {
                                        // Drop TCP immediately to test Auto reconnect fallback.
                                        break;
                                    }
                                    SimBehavior::SilentIgnoreCapabilities { .. } => {
                                        // Silently ignore without replying to test Auto timeout fallback.
                                        continue;
                                    }
                                    _ => {
                                        let reply = json!({
                                            "id": id,
                                            "result": Value::Null,
                                            "error": [20, "unknown method", Value::Null],
                                        });
                                        if writer.write_json(&reply).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            "mining.authorize" => {
                                let user = params.first().and_then(|v| v.as_str()).unwrap_or("");
                                let pass = params.get(1).and_then(|v| v.as_str()).unwrap_or("");
                                let (ok, refuse_reason, send_initial, notify_before_diff, diff, initial_job) = {
                                    let mut st = state.lock().unwrap();
                                    *st.stats.authorize_attempts.entry(user.to_string()).or_default() += 1;
                                    let refused = st.refused_users.get(user).cloned();
                                    let user_ok = st.cfg.expected_user.as_deref().is_none_or(|u| u == user);
                                    let pass_ok = st.cfg.expected_password.as_deref().is_none_or(|p| p == pass);
                                    let ok = refused.is_none() && st.cfg.allow_authorize && user_ok && pass_ok;
                                    let job = if ok && st.cfg.send_initial_job {
                                        Some(st.initial_job_for_auth())
                                    } else {
                                        None
                                    };
                                    (ok, refused, st.cfg.send_initial_job, st.cfg.notify_before_diff, st.pool_diff, job)
                                };
                                if ok {
                                    // Authentic btcpool: mining.authorize replaces NullDispatcher
                                    // with a fresh StratumMessageAgentDispatcher whose
                                    // enableSubmitResponse_ starts false.
                                    authorized = true;
                                    conn_user = user.to_string();
                                    subres_enabled = false;
                                }
                                let reply = if ok {
                                    json!({"id": id, "result": true, "error": Value::Null})
                                } else {
                                    let msg = refuse_reason.unwrap_or_else(|| "unauthorized".into());
                                    json!({"id": id, "result": false, "error": [24, msg, Value::Null]})
                                };
                                if writer.write_json(&reply).await.is_err() {
                                    break;
                                }
                                if ok && send_initial {
                                    if let Some(job) = initial_job {
                                        let diff_msg = json!({"id": Value::Null, "method": "mining.set_difficulty", "params": [diff]});
                                        let notify_msg = job_notify_json(&job);
                                        if notify_before_diff {
                                            if writer.write_json(&notify_msg).await.is_err()
                                                || writer.write_json(&diff_msg).await.is_err()
                                            {
                                                break;
                                            }
                                        } else if writer.write_json(&diff_msg).await.is_err()
                                            || writer.write_json(&notify_msg).await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                            "mining.suggest_difficulty" => {
                                if let Some(d) = params.first().and_then(|v| v.as_f64()) {
                                    state.lock().unwrap().stats.suggested_difficulties.push(d);
                                }
                                if !id.is_null() {
                                    let _ = writer.write_json(&json!({"id": id, "result": true, "error": Value::Null})).await;
                                }
                            }
                            "mining.submit" => {
                                if is_agent {
                                    // Authentic btcpool (`StratumMessageDispatcher.cc:170-176`):
                                    // once subscribed with `"btccom-agent/"` and authorized,
                                    // `StratumMessageAgentDispatcher` silently ignores JSON
                                    // `mining.submit` even if `subres` was never enabled.
                                    continue;
                                }
                                let (stall, disc) = {
                                    let mut st = state.lock().unwrap();
                                    let d = st.disconnect_next_submit;
                                    st.disconnect_next_submit = false;
                                    (st.stall_submits, d)
                                };
                                if disc {
                                    break;
                                }
                                let verdict = verify_json_submit(&state, &conn_user, &params);
                                if stall {
                                    continue;
                                }
                                let reply = match verdict {
                                    Ok(()) => json!({"id": id, "result": true, "error": Value::Null}),
                                    Err((code, msg)) => json!({"id": id, "result": false, "error": [code, msg, Value::Null]}),
                                };
                                if writer.write_json(&reply).await.is_err() {
                                    break;
                                }
                            }
                            _ => {
                                if !id.is_null() {
                                    let _ = writer.write_json(&json!({
                                        "id": id,
                                        "result": Value::Null,
                                        "error": [20, "unknown method", Value::Null],
                                    })).await;
                                }
                            }
                        }
                    }
                    WireMsg::Ex(frame) => {
                        if !is_agent {
                            break;
                        }
                        match frame {
                            ExFrame::RegisterWorker { session_id, client_agent, worker_name } => {
                                state.lock().unwrap().stats.registered_workers.insert(session_id, (client_agent, worker_name));
                            }
                            ExFrame::UnregisterWorker { session_id } => {
                                let mut st = state.lock().unwrap();
                                st.stats.registered_workers.remove(&session_id);
                                st.stats.unregistered_workers.push(session_id);
                            }
                            ExFrame::SubmitShare { short_job_id, session_id, ex_nonce2, nonce, ntime, version_mask } => {
                                let idx = submit_index;
                                submit_index = submit_index.wrapping_add(1);
                                let (stall, disc) = {
                                    let mut st = state.lock().unwrap();
                                    let d = st.disconnect_next_submit;
                                    st.disconnect_next_submit = false;
                                    (st.stall_submits, d)
                                };
                                if disc {
                                    break;
                                }
                                let status = verify_ex_submit(
                                    &state,
                                    &conn_user,
                                    short_job_id,
                                    session_id,
                                    ex_nonce2,
                                    nonce,
                                    ntime,
                                    version_mask,
                                );
                                if stall || !subres_enabled {
                                    continue;
                                }
                                if writer.write_ex(&ExFrame::SubmitResponse { index: idx, status }).await.is_err() {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            ctl_msg = ctl.recv() => {
                let Ok(ctl_msg) = ctl_msg else {
                    continue;
                };
                match ctl_msg {
                    ControlMsg::PushJob(job) => {
                        if writer.write_json(&job_notify_json(&job)).await.is_err() {
                            break;
                        }
                    }
                    ControlMsg::SetDifficulty(diff) => {
                        if writer.write_json(&json!({"id": Value::Null, "method": "mining.set_difficulty", "params": [diff]})).await.is_err() {
                            break;
                        }
                    }
                    ControlMsg::SendMiningSetDiff { diff_exp, session_ids } => {
                        if is_agent && writer.write_ex(&ExFrame::MiningSetDiff { diff_exp, session_ids }).await.is_err() {
                            break;
                        }
                    }
                    ControlMsg::SetVersionMask(mask) => {
                        if writer.write_json(&json!({"id": Value::Null, "method": "mining.set_version_mask", "params": [format!("{mask:08x}")]})).await.is_err() {
                            break;
                        }
                    }
                    ControlMsg::Disconnect => break,
                    ControlMsg::DisconnectUser(target_user) => {
                        if authorized && conn_user == target_user {
                            break;
                        }
                    }
                    ControlMsg::RawBytes(bytes) => {
                        if writer.write_raw(&bytes).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn diff_share_weight(diff: f64) -> u128 {
    if !diff.is_finite() || diff <= 0.0 {
        return 0;
    }
    (diff * 65_536.0).round().max(1.0) as u128
}

#[allow(clippy::too_many_arguments)]
fn verify_ex_submit(
    state: &Arc<Mutex<SharedState>>,
    conn_user: &str,
    short_job_id: u8,
    session_id: u16,
    ex_nonce2: u32,
    nonce: u32,
    ntime: Option<u32>,
    version_mask: Option<u32>,
) -> i32 {
    let mut st = state.lock().unwrap();
    if let Some((code, reason)) = st.reject_user_shares.get(conn_user).cloned() {
        st.stats
            .rejected_shares
            .push((short_job_id.to_string(), reason));
        st.stats
            .per_identity
            .entry(conn_user.to_string())
            .or_default()
            .rejected_shares += 1;
        return code;
    }
    if let Some(code) = st.force_reject_status {
        st.stats
            .rejected_shares
            .push((short_job_id.to_string(), exmsg::status_reason(code)));
        return code;
    }
    let Some(job_id) = st.short_jobs.get(&short_job_id).cloned() else {
        st.stats
            .rejected_shares
            .push((short_job_id.to_string(), "job-not-found-or-stale".into()));
        return STATUS_JOB_NOT_FOUND_OR_STALE;
    };
    let Some(job) = st.jobs.get(&job_id).cloned() else {
        st.stats
            .rejected_shares
            .push((job_id, "job-not-found-or-stale".into()));
        return STATUS_JOB_NOT_FOUND_OR_STALE;
    };

    let vm = version_mask.unwrap_or(0);
    if vm != 0 && (vm & !st.version_mask) != 0 {
        st.stats
            .rejected_shares
            .push((job_id, "illegal-vermask".into()));
        return STATUS_ILLEGAL_VERMASK;
    }

    // Authentic btcpool reconstruction:
    //   fullExtraNonce2 = ((uint64_t)sessionId << 32) | (uint64_t)exNonce2
    //   formatted "%016llx" -> Hex2Bin (big-endian 8 bytes)
    //   header->nVersion = (job_version ^ versionMask)
    let full_en2: u64 = ((session_id as u64) << 32) | (ex_nonce2 as u64);
    let en2_bytes = full_en2.to_be_bytes().to_vec();
    let header_version = job.version ^ vm;
    let share_ntime = ntime.unwrap_or(job.ntime);

    let dedup_key = (
        conn_user.to_string(),
        job_id.clone(),
        en2_bytes.clone(),
        share_ntime,
        nonce,
        header_version,
    );
    if !st.seen_shares.insert(dedup_key) {
        st.stats
            .rejected_shares
            .push((job_id, "duplicate-share".into()));
        return STATUS_DUPLICATE_SHARE;
    }

    let mut coinbase = Vec::with_capacity(
        job.coinb1.len() + st.cfg.extranonce1.len() + en2_bytes.len() + job.coinb2.len(),
    );
    coinbase.extend_from_slice(&job.coinb1);
    coinbase.extend_from_slice(&st.cfg.extranonce1);
    coinbase.extend_from_slice(&en2_bytes);
    coinbase.extend_from_slice(&job.coinb2);

    let cb_txid = coinbase::sha256d(&coinbase);
    let merkle_root = coinbase::merkle_root_from_branch(&cb_txid, &job.merkle_branch);
    let header = coinbase::block_header(
        header_version,
        &job.prev_hash,
        &merkle_root,
        share_ntime,
        job.nbits,
        nonce,
    );
    let header_hash = coinbase::sha256d(&header);

    let diff = st
        .session_diffs
        .get(&session_id)
        .copied()
        .unwrap_or(st.pool_diff);
    let target = coinbase::target_from_difficulty(diff).unwrap_or_default();
    // A valid block is the pool's to submit, whatever its share difficulty.
    let is_block = coinbase::meets_target(&header_hash, coinbase::target_from_bits(job.nbits));
    if !coinbase::meets_target(&header_hash, target) && !is_block {
        st.stats
            .rejected_shares
            .push((job_id, "low-difficulty".into()));
        return STATUS_LOW_DIFFICULTY;
    }

    st.stats.accepted_shares.push(AcceptedShare {
        user_identity: conn_user.to_string(),
        job_id,
        session_id: Some(session_id),
        coinbase,
        header,
        header_hash,
        version: header_version,
        ntime: share_ntime,
        nonce,
        is_block,
    });
    let id_st = st
        .stats
        .per_identity
        .entry(conn_user.to_string())
        .or_default();
    id_st.accepted_shares = id_st.accepted_shares.saturating_add(1);
    id_st.accepted_work = id_st.accepted_work.saturating_add(diff_share_weight(diff));
    if is_block {
        STATUS_SOLVED
    } else {
        STATUS_ACCEPT
    }
}

fn verify_json_submit(
    state: &Arc<Mutex<SharedState>>,
    conn_user: &str,
    params: &[Value],
) -> std::result::Result<(), (i32, String)> {
    let mut st = state.lock().unwrap();
    if let Some((code, reason)) = st.reject_user_shares.get(conn_user).cloned() {
        st.stats
            .rejected_shares
            .push(("forced-user".into(), reason.clone()));
        st.stats
            .per_identity
            .entry(conn_user.to_string())
            .or_default()
            .rejected_shares += 1;
        return Err((code, reason));
    }
    if let Some(code) = st.force_reject_status {
        let reason = exmsg::status_reason(code);
        st.stats
            .rejected_shares
            .push(("forced".into(), reason.clone()));
        return Err((code, reason));
    }
    if params.len() < 5 {
        return Err((27, "illegal-params".into()));
    }
    let job_id = params[1]
        .as_str()
        .ok_or_else(|| (27, "illegal-params".into()))?
        .to_string();
    let en2_hex = params[2]
        .as_str()
        .ok_or_else(|| (27, "illegal-params".into()))?;
    let ntime_hex = params[3]
        .as_str()
        .ok_or_else(|| (27, "illegal-params".into()))?;
    let nonce_hex = params[4]
        .as_str()
        .ok_or_else(|| (27, "illegal-params".into()))?;

    let en2_bytes = hex::decode(en2_hex).map_err(|_| (27, "illegal-params".into()))?;
    if en2_bytes.len() != st.en2_size() {
        st.stats
            .rejected_shares
            .push((job_id, "wrong-en2-size".into()));
        return Err((27, "wrong-en2-size".into()));
    }
    let share_ntime =
        u32::from_str_radix(ntime_hex, 16).map_err(|_| (27, "illegal-params".into()))?;
    let nonce = u32::from_str_radix(nonce_hex, 16).map_err(|_| (27, "illegal-params".into()))?;

    let Some(job) = st.jobs.get(&job_id).cloned() else {
        st.stats
            .rejected_shares
            .push((job_id, "job-not-found-or-stale".into()));
        return Err((21, "job-not-found-or-stale".into()));
    };

    let header_version = if let Some(vbits_str) = params.get(5).and_then(|v| v.as_str()) {
        let vbits =
            u32::from_str_radix(vbits_str, 16).map_err(|_| (33, "illegal-vermask".into()))?;
        if (vbits & !st.version_mask) != 0 {
            st.stats
                .rejected_shares
                .push((job_id, "illegal-vermask".into()));
            return Err((33, "illegal-vermask".into()));
        }
        (job.version & !st.version_mask) | (vbits & st.version_mask)
    } else {
        job.version
    };

    let dedup_key = (
        conn_user.to_string(),
        job_id.clone(),
        en2_bytes.clone(),
        share_ntime,
        nonce,
        header_version,
    );
    if !st.seen_shares.insert(dedup_key) {
        st.stats
            .rejected_shares
            .push((job_id, "duplicate-share".into()));
        return Err((22, "duplicate-share".into()));
    }

    let mut coinbase = Vec::with_capacity(
        job.coinb1.len() + st.cfg.extranonce1.len() + en2_bytes.len() + job.coinb2.len(),
    );
    coinbase.extend_from_slice(&job.coinb1);
    coinbase.extend_from_slice(&st.cfg.extranonce1);
    coinbase.extend_from_slice(&en2_bytes);
    coinbase.extend_from_slice(&job.coinb2);

    let cb_txid = coinbase::sha256d(&coinbase);
    let merkle_root = coinbase::merkle_root_from_branch(&cb_txid, &job.merkle_branch);
    let header = coinbase::block_header(
        header_version,
        &job.prev_hash,
        &merkle_root,
        share_ntime,
        job.nbits,
        nonce,
    );
    let header_hash = coinbase::sha256d(&header);

    let target = coinbase::target_from_difficulty(st.pool_diff).unwrap_or_default();
    // A valid block is the pool's to submit, whatever its share difficulty.
    let is_block = coinbase::meets_target(&header_hash, coinbase::target_from_bits(job.nbits));
    if !coinbase::meets_target(&header_hash, target) && !is_block {
        st.stats
            .rejected_shares
            .push((job_id, "low-difficulty".into()));
        return Err((23, "low-difficulty".into()));
    }

    let diff = st.pool_diff;
    st.stats.accepted_shares.push(AcceptedShare {
        user_identity: conn_user.to_string(),
        job_id,
        session_id: None,
        coinbase,
        header,
        header_hash,
        version: header_version,
        ntime: share_ntime,
        nonce,
        is_block,
    });
    let id_st = st
        .stats
        .per_identity
        .entry(conn_user.to_string())
        .or_default();
    id_st.accepted_shares = id_st.accepted_shares.saturating_add(1);
    id_st.accepted_work = id_st.accepted_work.saturating_add(diff_share_weight(diff));
    Ok(())
}
