//! Asynchronous Stratum V1 + `btcpool`/`btcagent` (`0x7F` `ExMessage`) client.
//!
//! [`connect`] connects to a Stratum V1 upstream pool, optionally negotiates
//! BIP-310 version rolling (`mining.configure`), subscribes, authorizes, and
//! only after `mining.authorize` succeeds probes `agent.get_capabilities`
//! (matching `btcpool`'s `StratumSession` dispatcher transition from
//! `StratumMessageNullDispatcher` to `StratumMessageAgentDispatcher`).

use crate::coinbase::{
    self, Hash32, MAX_EXTRANONCE1_SIZE, MAX_EXTRANONCE2_SIZE, MIN_EXTRANONCE2_SIZE,
};
use crate::error::{Error, Result};
use crate::exmsg::{self, ExFrame, MAX_SESSION_ID};
use crate::wire::{WireMsg, WireReader, WireWriter};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

/// User-agent string sent in `mining.subscribe` when probing or requiring
/// `btcagent` mode. `btcpool` (`StratumSession.cc:44, 366, 546`) activates
/// agent mode only when `params[0]` starts with `"btccom-agent/"` and
/// truncates at 30 chars (this string is 21 chars).
pub const AGENT_USER_AGENT: &str = "btccom-agent/hb-0.2.0";
/// User-agent string sent in plain Stratum V1 mode (`AgentMode::Off` or
/// reconnect fallback).
pub const STANDARD_USER_AGENT: &str = "hashbridge-hub/0.2.0";

/// Maximum `merkle_branch` length accepted in a `mining.notify`.
pub const MAX_MERKLE_BRANCH: usize = 32;
/// Maximum `job_id` string length accepted in a `mining.notify`.
pub const MAX_JOB_ID_LEN: usize = 128;
/// Bounded command channel capacity between [`Sv1Handle`] and the session task.
pub const COMMAND_QUEUE_CAP: usize = 4096;
/// Maximum server notifications buffered during the initial handshake.
pub const MAX_HANDSHAKE_BUFFERED: usize = 64;
/// Maximum in-flight unacknowledged shares tracked per session.
pub const MAX_PENDING_SHARES: usize = 32_768;
/// Maximum fire-and-forget / timed-out RPC ids retained in `ignored_rpc_ids`.
pub const MAX_IGNORED_RPC_IDS: usize = 128;
/// Default per-write socket timeout so a zero-TCP-window peer cannot stall the loop.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum probe timeout for `agent.get_capabilities` in [`AgentMode::Auto`].
pub const AUTO_CAPABILITIES_TIMEOUT: Duration = Duration::from_secs(3);

/// How [`connect`] negotiates `btcpool`/`btcagent` binary `ExMessage` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMode {
    /// Probe `agent.get_capabilities` (post-authorize) on pools with
    /// `extranonce2_size == 8`; if `BtcAgent` is not negotiated for any reason
    /// (`en2_size != 8`, error reply, missing `"subres"`, silent timeout, or
    /// TCP drop), drop the `"btccom-agent/"` probe connection and reconnect
    /// once with `STANDARD_USER_AGENT` in plain Stratum V1 mode.
    #[default]
    Auto,
    /// Require `btcagent` mode (`extranonce2_size == 8` and `"subres"`
    /// capability); fail [`connect`] if the pool does not support it.
    BtcAgent,
    /// Always use standard Stratum V1 JSON-RPC (`mining.submit`).
    Off,
}

/// The wire mode negotiated during [`connect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegotiatedMode {
    /// Binary `0x7F` `ExMessage` submissions with `0x10` `SUBMIT_RESPONSE`.
    BtcAgent { verrol: bool, subres: bool },
    /// Standard Stratum V1 JSON-RPC `mining.submit`.
    StandardSv1,
}

/// Configuration for [`connect`].
///
/// `Debug` redacts `password` as `"<redacted>"`.
#[derive(Clone)]
pub struct ClientConfig {
    /// Upstream pool `host:port`.
    pub endpoint: String,
    /// `mining.authorize` username (e.g. `account` or `account.worker`).
    pub user_identity: String,
    /// `mining.authorize` password (default `"x"`).
    pub password: String,
    /// Whether to probe, require, or disable `btcagent` `0x7F` binary mode.
    pub agent_mode: AgentMode,
    /// Optional BIP-310 version-rolling mask requested in `mining.configure`.
    pub version_rolling_mask: Option<u32>,
    /// Optional BIP-310 `"minimum-difficulty"` value requested in `mining.configure`.
    pub min_difficulty: Option<u64>,
    /// Optional `mining.suggest_difficulty` sent after authorize in `StandardSv1` mode.
    pub suggest_difficulty: Option<f64>,
    /// TCP connect timeout.
    pub connect_timeout: Duration,
    /// Per-RPC timeout during the initial handshake.
    pub reply_timeout: Duration,
    /// Pending shares older than this without a pool verdict are reported via
    /// [`Event::SharesUnconfirmed`].
    pub share_ack_timeout: Duration,
    /// Maximum time with no bytes from the server before emitting
    /// [`Event::Disconnected`] with `"idle-timeout"`.
    pub read_idle_timeout: Duration,
    /// Per-write socket timeout in the session loop (default 30s).
    pub write_timeout: Duration,
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("endpoint", &self.endpoint)
            .field("user_identity", &self.user_identity)
            .field("password", &"<redacted>")
            .field("agent_mode", &self.agent_mode)
            .field("version_rolling_mask", &self.version_rolling_mask)
            .field("min_difficulty", &self.min_difficulty)
            .field("suggest_difficulty", &self.suggest_difficulty)
            .field("connect_timeout", &self.connect_timeout)
            .field("reply_timeout", &self.reply_timeout)
            .field("share_ack_timeout", &self.share_ack_timeout)
            .field("read_idle_timeout", &self.read_idle_timeout)
            .field("write_timeout", &self.write_timeout)
            .finish()
    }
}

impl ClientConfig {
    pub fn new(endpoint: impl Into<String>, user_identity: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            user_identity: user_identity.into(),
            password: "x".into(),
            agent_mode: AgentMode::Auto,
            version_rolling_mask: Some(0x1fff_e000),
            min_difficulty: None,
            suggest_difficulty: None,
            connect_timeout: Duration::from_secs(10),
            reply_timeout: Duration::from_secs(10),
            share_ack_timeout: Duration::from_secs(60),
            read_idle_timeout: Duration::from_secs(180),
            write_timeout: WRITE_TIMEOUT,
        }
    }
}

/// Session parameters negotiated during [`connect`] and updated as the server
/// sends difficulty / version-mask / extranonce notifications.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionInfo {
    pub mode: NegotiatedMode,
    pub extranonce1: Vec<u8>,
    pub extranonce2_size: usize,
    pub version_mask: u32,
    /// Current pool difficulty (`0.0` until the first `mining.set_difficulty`).
    pub difficulty: f64,
}

/// A validated pool job from `mining.notify`, pre-sliced for downstream SV1
/// miners (`hub_coinb1 || miner_en1 (4B) || miner_en2 (4B) || hub_coinb2`).
#[derive(Debug, Clone, PartialEq)]
pub struct PoolJob {
    pub pool_job_id: String,
    pub short_job_id: Option<u8>,
    /// Stratum V1 64-char hex prevhash (4-byte word swapped).
    pub prevhash_stratum: String,
    /// Internal byte order prevhash.
    pub prev_hash: Hash32,
    pub pool_coinb1: Vec<u8>,
    pub pool_coinb2: Vec<u8>,
    pub hub_coinb1: Vec<u8>,
    pub hub_coinb2: Vec<u8>,
    pub en2_pad_len: usize,
    pub merkle_branch: Vec<Hash32>,
    pub version: u32,
    pub nbits: u32,
    pub ntime: u32,
    pub clean_jobs: bool,
    pub difficulty: f64,
    pub version_mask: u32,
}

/// A downstream miner share to forward to the upstream SV1 pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sv1Share {
    pub pool_job_id: String,
    pub short_job_id: Option<u8>,
    pub job_ntime: u32,
    pub job_version: u32,
    pub miner_en1: [u8; 4],
    pub miner_en2: [u8; 4],
    pub en2_pad_len: usize,
    pub ntime: u32,
    pub nonce: u32,
    pub version: u32,
    /// The version-rolling mask in force when the share's job was issued
    /// (`PoolJob::version_mask`). A share is checked against its own job's
    /// mask, not one the pool sent later (`mining.set_version_mask` binds
    /// future work, BIP 310): the miner had not heard of it.
    pub job_version_mask: u32,
}

/// Asynchronous events emitted by the session loop.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// A new validated job is active (emitted only once the pool has sent at
    /// least one `mining.set_difficulty`).
    JobActive(PoolJob),
    /// Pool sent `mining.set_difficulty`.
    DifficultyChanged { difficulty: f64 },
    /// Pool sent `0x05` `MINING_SET_DIFF` for specific `btcagent` sessions.
    SessionDifficultyChanged {
        session_ids: Vec<u16>,
        difficulty: f64,
    },
    /// Pool updated the active version-rolling mask (`mining.set_version_mask`).
    VersionMaskChanged { mask: u32 },
    /// Share was written to the upstream socket. `seq` is the wrapping `u16`
    /// submission index in `BtcAgent` mode or the JSON-RPC `id` in `StandardSv1`.
    ShareSubmitted { tag: u64, seq: u64 },
    /// Share failed local validation or hit an in-flight bound and was not sent upstream.
    ShareDropped { tag: u64, reason: String },
    /// Pool accepted the share.
    ShareAccepted { tag: u64, seq: u64 },
    /// Pool rejected the share with `code`.
    ShareRejected { tag: u64, seq: u64, code: String },
    /// Pending shares timed out without a verdict.
    SharesUnconfirmed { tags: Vec<u64> },
    /// The session ended. No further events follow.
    Disconnected { reason: String },
}

enum Command {
    RegisterWorker {
        session_id: u16,
        worker_name: String,
    },
    UnregisterWorker {
        session_id: u16,
    },
    SubmitShare {
        tag: u64,
        share: Sv1Share,
    },
    SuggestDifficulty {
        diff: f64,
    },
}

/// Cloneable command handle for a live Stratum V1 session.
#[derive(Clone)]
pub struct Sv1Handle {
    cmd: mpsc::Sender<Command>,
    close_tx: watch::Sender<bool>,
    info: Arc<Mutex<SessionInfo>>,
}

impl Sv1Handle {
    /// Snapshot of the latest session parameters.
    pub fn session_info(&self) -> SessionInfo {
        self.info.lock().unwrap().clone()
    }

    pub fn is_closed(&self) -> bool {
        self.cmd.is_closed() || *self.close_tx.borrow()
    }

    /// Register a downstream worker (`0x01` `REGISTER_WORKER` in `BtcAgent`
    /// mode; no-op in `StandardSv1`).
    pub fn register_worker(&self, session_id: u16, worker_name: String) -> Result<()> {
        self.send(Command::RegisterWorker {
            session_id,
            worker_name,
        })
    }

    /// Unregister a downstream worker (`0x04` `UNREGISTER_WORKER` in `BtcAgent`
    /// mode; no-op in `StandardSv1`).
    pub fn unregister_worker(&self, session_id: u16) -> Result<()> {
        self.send(Command::UnregisterWorker { session_id })
    }

    /// Forward a share upstream. `tag` is echoed in `ShareSubmitted`,
    /// `ShareDropped`, `ShareAccepted`, `ShareRejected`, or `SharesUnconfirmed`.
    /// Returns [`Error::QueueFull`] if the bounded command queue is saturated.
    pub fn submit_share(&self, tag: u64, share: Sv1Share) -> Result<()> {
        self.send(Command::SubmitShare { tag, share })
    }

    /// Send `mining.suggest_difficulty` in `StandardSv1` mode (no-op in `BtcAgent`).
    pub fn suggest_difficulty(&self, diff: f64) -> Result<()> {
        self.send(Command::SuggestDifficulty { diff })
    }

    /// Ask the session task to close cleanly (succeeds even when the command
    /// queue is full).
    pub fn close(&self) {
        let _ = self.close_tx.send(true);
    }

    fn send(&self, cmd: Command) -> Result<()> {
        self.cmd.try_send(cmd).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => Error::QueueFull,
            mpsc::error::TrySendError::Closed(_) => Error::SessionEnded,
        })
    }
}

/// Connect to an upstream Stratum V1 pool, complete the handshake, and spawn
/// the session I/O loop.
pub async fn connect(cfg: ClientConfig) -> Result<(Sv1Handle, mpsc::Receiver<Event>, SessionInfo)> {
    let mut try_agent = !matches!(cfg.agent_mode, AgentMode::Off);
    let require_agent = matches!(cfg.agent_mode, AgentMode::BtcAgent);
    let mut send_configure = true;

    let hs = loop {
        match connect_once(&cfg, try_agent, require_agent, send_configure).await {
            Ok(hs) => break hs,
            Err(HandshakeError::DroppedAtConfigure(err)) if send_configure => {
                warn!(
                    endpoint = %cfg.endpoint,
                    %err,
                    try_agent,
                    "pool dropped TCP on mining.configure; retrying without mining.configure"
                );
                send_configure = false;
            }
            Err(HandshakeError::DroppedOnAgent(err)) if try_agent && !require_agent => {
                warn!(
                    endpoint = %cfg.endpoint,
                    %err,
                    "pool dropped TCP during btcagent probe; retrying in plain SV1 mode"
                );
                try_agent = false;
            }
            Err(HandshakeError::FallbackToStandard(reason)) if try_agent && !require_agent => {
                debug!(
                    endpoint = %cfg.endpoint,
                    %reason,
                    "btcagent not negotiated; reconnecting with standard user-agent in plain SV1 mode"
                );
                try_agent = false;
            }
            Err(e) => return Err(e.into_error()),
        }
    };

    let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_QUEUE_CAP);
    let (close_tx, close_rx) = watch::channel(false);
    let (ev_tx, ev_rx) = mpsc::channel(512);

    let info_shared = Arc::new(Mutex::new(hs.info.clone()));
    let mut state = SessionState {
        cfg,
        mode: hs.info.mode,
        extranonce1: hs.info.extranonce1,
        extranonce2_size: hs.info.extranonce2_size,
        configured_version_mask: hs.configured_version_mask,
        version_mask: hs.info.version_mask,
        current_difficulty: None,
        session_diffs: HashMap::new(),
        pending_notify: None,
        registered: HashSet::new(),
        next_submit_index: 0,
        pending_ex: HashMap::new(),
        next_rpc_id: hs.next_rpc_id,
        pending_rpc: HashMap::new(),
        ignored_rpc_ids: hs.ignored_rpc_ids,
        info: info_shared.clone(),
    };

    // Replay any notifications/frames received interleaved with handshake
    // replies so SessionInfo and initial JobActive/DifficultyChanged events
    // are immediately up to date.
    let mut writer = hs.writer;
    for msg in hs.buffered {
        if let Err(e) = state.handle_wire_msg(msg, &mut writer, &ev_tx).await {
            warn!(%e, "error handling buffered handshake message");
        }
    }

    let snapshot = state.info.lock().unwrap().clone();
    let handle = Sv1Handle {
        cmd: cmd_tx,
        close_tx,
        info: info_shared,
    };

    tokio::spawn(run_session(
        state, hs.reader, writer, cmd_rx, close_rx, ev_tx,
    ));

    Ok((handle, ev_rx, snapshot))
}

struct HandshakeSuccess {
    reader: WireReader<OwnedReadHalf>,
    writer: WireWriter<OwnedWriteHalf>,
    info: SessionInfo,
    configured_version_mask: u32,
    next_rpc_id: u64,
    ignored_rpc_ids: VecDeque<u64>,
    buffered: Vec<WireMsg>,
}

enum HandshakeError {
    DroppedAtConfigure(Error),
    DroppedOnAgent(Error),
    FallbackToStandard(String),
    Fatal(Error),
}

impl HandshakeError {
    fn into_error(self) -> Error {
        match self {
            HandshakeError::DroppedAtConfigure(e)
            | HandshakeError::DroppedOnAgent(e)
            | HandshakeError::Fatal(e) => e,
            HandshakeError::FallbackToStandard(reason) => Error::AgentUnsupported(reason),
        }
    }
}

fn is_drop_error(e: &Error) -> bool {
    match e {
        Error::Closed => true,
        Error::Io(io) => matches!(
            io.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionAborted
        ),
        _ => false,
    }
}

fn push_ignored_id(queue: &mut VecDeque<u64>, id: u64) {
    if queue.len() >= MAX_IGNORED_RPC_IDS {
        queue.pop_front();
    }
    queue.push_back(id);
}

fn take_ignored_id(queue: &mut VecDeque<u64>, id: u64) -> bool {
    if let Some(pos) = queue.iter().position(|&x| x == id) {
        queue.remove(pos);
        true
    } else {
        false
    }
}

async fn connect_once(
    cfg: &ClientConfig,
    try_agent: bool,
    require_agent: bool,
    send_configure: bool,
) -> std::result::Result<HandshakeSuccess, HandshakeError> {
    let stream = tokio::time::timeout(cfg.connect_timeout, TcpStream::connect(&cfg.endpoint))
        .await
        .map_err(|_| HandshakeError::Fatal(Error::Timeout("TCP connect".into())))?
        .map_err(|e| HandshakeError::Fatal(Error::Io(e)))?;
    stream
        .set_nodelay(true)
        .map_err(|e| HandshakeError::Fatal(Error::Io(e)))?;

    let (read_half, write_half) = stream.into_split();
    let mut reader = WireReader::new(read_half);
    let mut writer = WireWriter::new(write_half);
    let mut buffered = Vec::new();
    let mut next_rpc_id: u64 = 1;
    let mut ignored_rpc_ids = VecDeque::new();

    let configured_version_mask = cfg.version_rolling_mask.unwrap_or(0);
    let mut version_mask: u32 = 0;

    let wrap_agent_step = |e: Error| -> HandshakeError {
        if try_agent && !require_agent && is_drop_error(&e) {
            HandshakeError::DroppedOnAgent(e)
        } else {
            HandshakeError::Fatal(e)
        }
    };

    // 1. Optional BIP-310 `mining.configure`.
    if send_configure && (cfg.version_rolling_mask.is_some() || cfg.min_difficulty.is_some()) {
        let mut exts = Vec::new();
        let mut params_map = serde_json::Map::new();
        if let Some(mask) = cfg.version_rolling_mask {
            exts.push(Value::String("version-rolling".into()));
            params_map.insert(
                "version-rolling.mask".into(),
                Value::String(format!("{mask:08x}")),
            );
            params_map.insert("version-rolling.min-bit-count".into(), json!(2));
        }
        if let Some(min_diff) = cfg.min_difficulty {
            exts.push(Value::String("minimum-difficulty".into()));
            params_map.insert("minimum-difficulty.value".into(), json!(min_diff));
        }
        let id = next_rpc_id;
        next_rpc_id += 1;
        match rpc_call(
            &mut reader,
            &mut writer,
            &mut buffered,
            id,
            "mining.configure",
            json!([exts, Value::Object(params_map)]),
            cfg.reply_timeout,
        )
        .await
        {
            Ok(reply) => {
                if let Some(res) = reply.get("result").and_then(|v| v.as_object()) {
                    if res.get("version-rolling") == Some(&Value::Bool(true)) {
                        if let Some(mask_str) =
                            res.get("version-rolling.mask").and_then(|v| v.as_str())
                        {
                            if let Some(parsed) = parse_hex_u32(mask_str) {
                                version_mask = parsed & configured_version_mask;
                            }
                        }
                    }
                }
            }
            Err(Error::Timeout(_)) => {
                debug!("mining.configure timed out; continuing with version_mask = 0");
                push_ignored_id(&mut ignored_rpc_ids, id);
            }
            Err(e) if is_drop_error(&e) => {
                return Err(HandshakeError::DroppedAtConfigure(e));
            }
            Err(e) => return Err(HandshakeError::Fatal(e)),
        }
    }

    // 2. `mining.subscribe`.
    let ua = if try_agent {
        AGENT_USER_AGENT
    } else {
        STANDARD_USER_AGENT
    };
    let id = next_rpc_id;
    next_rpc_id += 1;
    let sub_reply = rpc_call(
        &mut reader,
        &mut writer,
        &mut buffered,
        id,
        "mining.subscribe",
        json!([ua]),
        cfg.reply_timeout,
    )
    .await
    .map_err(wrap_agent_step)?;

    if !reply_error_is_null(&sub_reply) {
        return Err(HandshakeError::Fatal(Error::Protocol(format!(
            "mining.subscribe failed: {}",
            format_rpc_error(&sub_reply)
        ))));
    }
    let (extranonce1, extranonce2_size) =
        parse_subscribe_result(&sub_reply).map_err(HandshakeError::Fatal)?;

    // 3. `mining.authorize` BEFORE `agent.get_capabilities`: real `btcpool`
    //    keeps `StratumMessageNullDispatcher` (where `setSubmitResponse(true)`
    //    is a no-op) until `mining.authorize` replaces it with
    //    `StratumMessageAgentDispatcher`.
    let id = next_rpc_id;
    next_rpc_id += 1;
    let auth_reply = rpc_call(
        &mut reader,
        &mut writer,
        &mut buffered,
        id,
        "mining.authorize",
        json!([cfg.user_identity, cfg.password]),
        cfg.reply_timeout,
    )
    .await
    .map_err(wrap_agent_step)?;

    if !reply_error_is_null(&auth_reply) || auth_reply.get("result") != Some(&Value::Bool(true)) {
        return Err(HandshakeError::Fatal(Error::AuthRefused(format_rpc_error(
            &auth_reply,
        ))));
    }

    // 4. Post-authorize `agent.get_capabilities` probe.
    //    In real `btcpool`, subscribing with `"btccom-agent/..."` selects
    //    `StratumMessageAgentDispatcher` at `mining.authorize`, which silently
    //    ignores JSON `mining.submit`. Therefore, whenever `try_agent` fails to
    //    negotiate `BtcAgent` for any reason in `Auto` mode, we drop this probe
    //    connection and reconnect once with `STANDARD_USER_AGENT`.
    let mut mode = NegotiatedMode::StandardSv1;
    if try_agent {
        if extranonce2_size != MIN_EXTRANONCE2_SIZE {
            let reason = format!(
                "pool extranonce2_size is {extranonce2_size}; btcagent requires {MIN_EXTRANONCE2_SIZE}"
            );
            if require_agent {
                return Err(HandshakeError::Fatal(Error::AgentUnsupported(reason)));
            }
            return Err(HandshakeError::FallbackToStandard(reason));
        }
        let id = next_rpc_id;
        next_rpc_id += 1;
        let probe_timeout = if require_agent {
            cfg.reply_timeout
        } else {
            cfg.reply_timeout.min(AUTO_CAPABILITIES_TIMEOUT)
        };
        match rpc_call(
            &mut reader,
            &mut writer,
            &mut buffered,
            id,
            "agent.get_capabilities",
            json!([["verrol", "subres"]]),
            probe_timeout,
        )
        .await
        {
            Ok(cap_reply) => {
                if reply_error_is_null(&cap_reply) {
                    if let Some(caps) = cap_reply
                        .get("result")
                        .and_then(|r| r.get("capabilities"))
                        .and_then(|c| c.as_array())
                    {
                        let has = |name: &str| caps.iter().any(|v| v.as_str() == Some(name));
                        if has("subres") {
                            mode = NegotiatedMode::BtcAgent {
                                verrol: has("verrol"),
                                subres: true,
                            };
                        }
                    }
                }
                if !matches!(mode, NegotiatedMode::BtcAgent { .. }) {
                    let reason = "pool did not advertise btcagent subres capability".to_string();
                    if require_agent {
                        return Err(HandshakeError::Fatal(Error::AgentUnsupported(reason)));
                    }
                    return Err(HandshakeError::FallbackToStandard(reason));
                }
            }
            Err(Error::Timeout(_)) if !require_agent => {
                return Err(HandshakeError::FallbackToStandard(
                    "agent.get_capabilities timed out".into(),
                ));
            }
            Err(e) => return Err(wrap_agent_step(e)),
        }
    }

    // 5. Optional `mining.suggest_difficulty` in StandardSv1 mode.
    if matches!(mode, NegotiatedMode::StandardSv1) {
        if let Some(diff) = cfg.suggest_difficulty {
            if diff.is_finite() && diff > 0.0 {
                let id = next_rpc_id;
                next_rpc_id += 1;
                push_ignored_id(&mut ignored_rpc_ids, id);
                tokio::time::timeout(
                    cfg.write_timeout,
                    writer.write_json(&json!({
                        "id": id,
                        "method": "mining.suggest_difficulty",
                        "params": [diff],
                    })),
                )
                .await
                .map_err(|_| {
                    HandshakeError::Fatal(Error::Timeout("mining.suggest_difficulty write".into()))
                })?
                .map_err(HandshakeError::Fatal)?;
            }
        }
    }

    info!(
        endpoint = %cfg.endpoint,
        ?mode,
        en1_len = extranonce1.len(),
        extranonce2_size,
        version_mask = format_args!("{version_mask:08x}"),
        "SV1 upstream session established"
    );

    Ok(HandshakeSuccess {
        reader,
        writer,
        info: SessionInfo {
            mode,
            extranonce1,
            extranonce2_size,
            version_mask,
            difficulty: 0.0,
        },
        configured_version_mask,
        next_rpc_id,
        ignored_rpc_ids,
        buffered,
    })
}

async fn rpc_call(
    reader: &mut WireReader<OwnedReadHalf>,
    writer: &mut WireWriter<OwnedWriteHalf>,
    buffered: &mut Vec<WireMsg>,
    id: u64,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value> {
    let req = json!({
        "id": id,
        "method": method,
        "params": params,
    });
    let deadline = Instant::now() + timeout;
    tokio::time::timeout(timeout, writer.write_json(&req))
        .await
        .map_err(|_| Error::Timeout(format!("{method} write")))??;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Timeout(method.into()));
        }
        let msg = tokio::time::timeout(remaining, reader.read_msg())
            .await
            .map_err(|_| Error::Timeout(method.into()))??;
        let Some(msg) = msg else {
            return Err(Error::Closed);
        };
        match msg {
            WireMsg::Json(v)
                if v.get("method").is_none() && v.get("id").and_then(json_id_u64) == Some(id) =>
            {
                return Ok(v);
            }
            other => {
                if buffered.len() >= MAX_HANDSHAKE_BUFFERED {
                    return Err(Error::Protocol(
                        "too many notifications during handshake".into(),
                    ));
                }
                buffered.push(other);
            }
        }
    }
}

fn json_id_u64(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
}

fn reply_error_is_null(v: &Value) -> bool {
    match v.get("error") {
        None | Some(Value::Null) => true,
        Some(_) => false,
    }
}

fn format_rpc_error(v: &Value) -> String {
    match v.get("error") {
        Some(Value::Array(arr)) => {
            let code = arr.first().and_then(|x| x.as_i64());
            let msg = arr.get(1).and_then(|x| x.as_str());
            match (code, msg) {
                (Some(c), Some(m)) if !m.is_empty() => format!("{c}:{m}"),
                (Some(c), _) => format!("code-{c}"),
                (None, Some(m)) if !m.is_empty() => m.to_string(),
                _ => "rejected".into(),
            }
        }
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(other) if !other.is_null() => other.to_string(),
        _ => "rejected".into(),
    }
}

fn parse_hex_u32(s: &str) -> Option<u32> {
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if s.is_empty() || s.len() > 8 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

fn parse_exact_hex_u32(s: &str) -> Option<u32> {
    if s.len() != 8 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

fn parse_subscribe_result(reply: &Value) -> Result<(Vec<u8>, usize)> {
    let arr = reply
        .get("result")
        .and_then(|v| v.as_array())
        .ok_or_else(|| Error::Protocol("mining.subscribe result is not an array".into()))?;
    if arr.len() < 3 {
        return Err(Error::Protocol(
            "mining.subscribe result has fewer than 3 elements".into(),
        ));
    }
    let en1_hex = arr[1]
        .as_str()
        .ok_or_else(|| Error::Protocol("mining.subscribe extranonce1 is not a string".into()))?;
    if en1_hex.len() % 2 != 0 {
        return Err(Error::Protocol(
            "mining.subscribe extranonce1 hex has odd length".into(),
        ));
    }
    let en1 = hex::decode(en1_hex)
        .map_err(|e| Error::Protocol(format!("mining.subscribe extranonce1 invalid hex: {e}")))?;
    if en1.len() > MAX_EXTRANONCE1_SIZE {
        return Err(Error::Protocol(format!(
            "mining.subscribe extranonce1 length {} exceeds max {MAX_EXTRANONCE1_SIZE}",
            en1.len()
        )));
    }
    let en2_size = arr[2].as_u64().ok_or_else(|| {
        Error::Protocol("mining.subscribe extranonce2_size is not an integer".into())
    })? as usize;
    if !(MIN_EXTRANONCE2_SIZE..=MAX_EXTRANONCE2_SIZE).contains(&en2_size) {
        return Err(Error::Protocol(format!(
            "mining.subscribe extranonce2_size {en2_size} outside {MIN_EXTRANONCE2_SIZE}..={MAX_EXTRANONCE2_SIZE}"
        )));
    }
    Ok((en1, en2_size))
}

struct PendingShare {
    tag: u64,
    submitted_at: Instant,
}

struct ParsedNotify {
    pool_job_id: String,
    short_job_id: Option<u8>,
    prevhash_stratum: String,
    prev_hash: Hash32,
    pool_coinb1: Vec<u8>,
    pool_coinb2: Vec<u8>,
    hub_coinb1: Vec<u8>,
    hub_coinb2: Vec<u8>,
    en2_pad_len: usize,
    merkle_branch: Vec<Hash32>,
    version: u32,
    nbits: u32,
    ntime: u32,
    clean_jobs: bool,
}

impl ParsedNotify {
    fn into_job(self, difficulty: f64, version_mask: u32) -> PoolJob {
        PoolJob {
            pool_job_id: self.pool_job_id,
            short_job_id: self.short_job_id,
            prevhash_stratum: self.prevhash_stratum,
            prev_hash: self.prev_hash,
            pool_coinb1: self.pool_coinb1,
            pool_coinb2: self.pool_coinb2,
            hub_coinb1: self.hub_coinb1,
            hub_coinb2: self.hub_coinb2,
            en2_pad_len: self.en2_pad_len,
            merkle_branch: self.merkle_branch,
            version: self.version,
            nbits: self.nbits,
            ntime: self.ntime,
            clean_jobs: self.clean_jobs,
            difficulty,
            version_mask,
        }
    }
}

struct SessionState {
    cfg: ClientConfig,
    mode: NegotiatedMode,
    extranonce1: Vec<u8>,
    extranonce2_size: usize,
    configured_version_mask: u32,
    version_mask: u32,
    current_difficulty: Option<f64>,
    session_diffs: HashMap<u16, f64>,
    pending_notify: Option<ParsedNotify>,
    registered: HashSet<u16>,
    next_submit_index: u16,
    pending_ex: HashMap<u16, PendingShare>,
    next_rpc_id: u64,
    pending_rpc: HashMap<u64, PendingShare>,
    ignored_rpc_ids: VecDeque<u64>,
    info: Arc<Mutex<SessionInfo>>,
}

impl SessionState {
    fn sync_info(&self) {
        let mut info = self.info.lock().unwrap();
        info.mode = self.mode;
        info.extranonce1 = self.extranonce1.clone();
        info.extranonce2_size = self.extranonce2_size;
        info.version_mask = self.version_mask;
        info.difficulty = self.current_difficulty.unwrap_or(0.0);
    }

    async fn emit(ev_tx: &mpsc::Sender<Event>, ev: Event) -> bool {
        ev_tx.send(ev).await.is_ok()
    }

    async fn write_json_timed(
        &self,
        writer: &mut WireWriter<OwnedWriteHalf>,
        val: &Value,
    ) -> Result<()> {
        tokio::time::timeout(self.cfg.write_timeout, writer.write_json(val))
            .await
            .map_err(|_| Error::Timeout("write".into()))?
    }

    async fn write_ex_timed(
        &self,
        writer: &mut WireWriter<OwnedWriteHalf>,
        frame: &ExFrame,
    ) -> Result<()> {
        tokio::time::timeout(self.cfg.write_timeout, writer.write_ex(frame))
            .await
            .map_err(|_| Error::Timeout("write".into()))?
    }

    fn parse_notify(&self, params: &[Value]) -> Result<ParsedNotify> {
        if params.len() < 9 {
            return Err(Error::Parse(format!(
                "mining.notify expects 9 params, got {}",
                params.len()
            )));
        }
        let pool_job_id = params[0]
            .as_str()
            .ok_or_else(|| Error::Parse("mining.notify job_id is not a string".into()))?;
        if pool_job_id.is_empty() || pool_job_id.len() > MAX_JOB_ID_LEN {
            return Err(Error::Parse(format!(
                "mining.notify job_id length {} invalid",
                pool_job_id.len()
            )));
        }
        let prevhash_stratum = params[1]
            .as_str()
            .ok_or_else(|| Error::Parse("mining.notify prevhash is not a string".into()))?;
        let prev_hash = coinbase::prevhash_from_stratum(prevhash_stratum)?;

        let coinb1_hex = params[2]
            .as_str()
            .ok_or_else(|| Error::Parse("mining.notify coinb1 is not a string".into()))?;
        let coinb2_hex = params[3]
            .as_str()
            .ok_or_else(|| Error::Parse("mining.notify coinb2 is not a string".into()))?;
        let pool_coinb1 = hex::decode(coinb1_hex)
            .map_err(|e| Error::Parse(format!("mining.notify coinb1 hex: {e}")))?;
        let pool_coinb2 = hex::decode(coinb2_hex)
            .map_err(|e| Error::Parse(format!("mining.notify coinb2 hex: {e}")))?;
        if pool_coinb1.is_empty() || pool_coinb2.is_empty() {
            return Err(Error::Parse(
                "mining.notify coinb1 and coinb2 must be non-empty".into(),
            ));
        }

        let branch_arr = params[4]
            .as_array()
            .ok_or_else(|| Error::Parse("mining.notify merkle_branch is not an array".into()))?;
        if branch_arr.len() > MAX_MERKLE_BRANCH {
            return Err(Error::Parse(format!(
                "mining.notify merkle_branch len {} exceeds {MAX_MERKLE_BRANCH}",
                branch_arr.len()
            )));
        }
        let mut merkle_branch = Vec::with_capacity(branch_arr.len());
        for entry in branch_arr {
            let s = entry.as_str().ok_or_else(|| {
                Error::Parse("mining.notify merkle_branch element is not a string".into())
            })?;
            if s.len() != 64 {
                return Err(Error::Parse(format!(
                    "mining.notify merkle_branch hash len {} != 64",
                    s.len()
                )));
            }
            let mut h = [0u8; 32];
            hex::decode_to_slice(s, &mut h)
                .map_err(|e| Error::Parse(format!("mining.notify merkle_branch hex: {e}")))?;
            merkle_branch.push(h);
        }

        let version = params[5]
            .as_str()
            .and_then(parse_exact_hex_u32)
            .ok_or_else(|| Error::Parse("mining.notify version must be 8 hex chars".into()))?;
        let nbits = params[6]
            .as_str()
            .and_then(parse_exact_hex_u32)
            .ok_or_else(|| Error::Parse("mining.notify nbits must be 8 hex chars".into()))?;
        let ntime = params[7]
            .as_str()
            .and_then(parse_exact_hex_u32)
            .ok_or_else(|| Error::Parse("mining.notify ntime must be 8 hex chars".into()))?;
        let clean_jobs = params[8]
            .as_bool()
            .ok_or_else(|| Error::Parse("mining.notify clean_jobs must be a bool".into()))?;

        let (hub_coinb1, hub_coinb2, en2_pad_len) = coinbase::sv1_parts(
            &pool_coinb1,
            &self.extranonce1,
            self.extranonce2_size,
            &pool_coinb2,
        )?;

        Ok(ParsedNotify {
            pool_job_id: pool_job_id.to_string(),
            short_job_id: coinbase::short_job_id(pool_job_id),
            prevhash_stratum: prevhash_stratum.to_ascii_lowercase(),
            prev_hash,
            pool_coinb1,
            pool_coinb2,
            hub_coinb1,
            hub_coinb2,
            en2_pad_len,
            merkle_branch,
            version,
            nbits,
            ntime,
            clean_jobs,
        })
    }

    async fn handle_wire_msg(
        &mut self,
        msg: WireMsg,
        writer: &mut WireWriter<OwnedWriteHalf>,
        ev_tx: &mpsc::Sender<Event>,
    ) -> Result<()> {
        match msg {
            WireMsg::Ex(frame) => match frame {
                ExFrame::MiningSetDiff {
                    diff_exp,
                    session_ids,
                } => {
                    if let Some(diff) = exmsg::diff_from_exp(diff_exp) {
                        for &sid in &session_ids {
                            self.session_diffs.insert(sid, diff);
                        }
                        let _ = Self::emit(
                            ev_tx,
                            Event::SessionDifficultyChanged {
                                session_ids,
                                difficulty: diff,
                            },
                        )
                        .await;
                    }
                }
                ExFrame::SubmitResponse { index, status } => {
                    if let Some(pending) = self.pending_ex.remove(&index) {
                        if exmsg::is_accepted_status(status) {
                            let _ = Self::emit(
                                ev_tx,
                                Event::ShareAccepted {
                                    tag: pending.tag,
                                    seq: index as u64,
                                },
                            )
                            .await;
                        } else {
                            let _ = Self::emit(
                                ev_tx,
                                Event::ShareRejected {
                                    tag: pending.tag,
                                    seq: index as u64,
                                    code: exmsg::status_reason(status),
                                },
                            )
                            .await;
                        }
                    } else {
                        debug!(index, status, "ignoring unsolicited SUBMIT_RESPONSE");
                    }
                }
                other => {
                    debug!(?other, "ignoring unexpected server ExMessage");
                }
            },
            WireMsg::Json(val) => {
                if let Some(method) = val.get("method").and_then(|m| m.as_str()) {
                    let params = val
                        .get("params")
                        .and_then(|p| p.as_array())
                        .map(|a| a.as_slice())
                        .unwrap_or(&[]);
                    match method {
                        "mining.set_difficulty" => {
                            if let Some(diff) = params
                                .first()
                                .and_then(|v| v.as_f64())
                                .filter(|d| d.is_finite() && *d > 0.0)
                            {
                                self.current_difficulty = Some(diff);
                                self.sync_info();
                                let _ = Self::emit(
                                    ev_tx,
                                    Event::DifficultyChanged { difficulty: diff },
                                )
                                .await;
                                if let Some(pending) = self.pending_notify.take() {
                                    let job = pending.into_job(diff, self.version_mask);
                                    let _ = Self::emit(ev_tx, Event::JobActive(job)).await;
                                }
                            } else {
                                warn!(?params, "ignoring invalid mining.set_difficulty");
                            }
                        }
                        "mining.set_version_mask" => {
                            if let Some(raw) = params
                                .first()
                                .and_then(|v| v.as_str())
                                .and_then(parse_hex_u32)
                            {
                                let mask = raw & self.configured_version_mask;
                                self.version_mask = mask;
                                self.sync_info();
                                let _ = Self::emit(ev_tx, Event::VersionMaskChanged { mask }).await;
                            } else {
                                warn!(?params, "ignoring invalid mining.set_version_mask");
                            }
                        }
                        "mining.notify" => match self.parse_notify(params) {
                            Ok(parsed) => {
                                if let Some(diff) = self.current_difficulty {
                                    let job = parsed.into_job(diff, self.version_mask);
                                    let _ = Self::emit(ev_tx, Event::JobActive(job)).await;
                                } else {
                                    self.pending_notify = Some(parsed);
                                }
                            }
                            Err(e) => {
                                warn!(%e, "ignoring malformed mining.notify");
                            }
                        },
                        "mining.set_extranonce" => {
                            if params.len() >= 2 {
                                if let (Some(en1_hex), Some(en2)) =
                                    (params[0].as_str(), params[1].as_u64())
                                {
                                    let en2 = en2 as usize;
                                    let en2_ok = match self.mode {
                                        NegotiatedMode::BtcAgent { .. } => {
                                            en2 == MIN_EXTRANONCE2_SIZE
                                        }
                                        NegotiatedMode::StandardSv1 => (MIN_EXTRANONCE2_SIZE
                                            ..=MAX_EXTRANONCE2_SIZE)
                                            .contains(&en2),
                                    };
                                    if en2_ok && en1_hex.len() % 2 == 0 {
                                        if let Ok(en1) = hex::decode(en1_hex) {
                                            if en1.len() <= MAX_EXTRANONCE1_SIZE {
                                                self.extranonce1 = en1;
                                                self.extranonce2_size = en2;
                                                self.sync_info();
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        "client.get_version" => {
                            if let Some(id) = val.get("id").filter(|v| !v.is_null()) {
                                let ua = match self.mode {
                                    NegotiatedMode::BtcAgent { .. } => AGENT_USER_AGENT,
                                    NegotiatedMode::StandardSv1 => STANDARD_USER_AGENT,
                                };
                                self.write_json_timed(
                                    writer,
                                    &json!({
                                        "id": id,
                                        "result": ua,
                                        "error": Value::Null,
                                    }),
                                )
                                .await?;
                            }
                        }
                        "mining.ping" => {
                            if let Some(id) = val.get("id").filter(|v| !v.is_null()) {
                                self.write_json_timed(
                                    writer,
                                    &json!({
                                        "id": id,
                                        "result": "pong",
                                        "error": Value::Null,
                                    }),
                                )
                                .await?;
                            }
                        }
                        other => {
                            debug!(method = other, "ignoring unhandled SV1 notification");
                        }
                    }
                } else if let Some(id) = val.get("id").and_then(json_id_u64) {
                    if take_ignored_id(&mut self.ignored_rpc_ids, id) {
                        return Ok(());
                    }
                    if let Some(pending) = self.pending_rpc.remove(&id) {
                        let accepted = reply_error_is_null(&val)
                            && val.get("result") == Some(&Value::Bool(true));
                        if accepted {
                            let _ = Self::emit(
                                ev_tx,
                                Event::ShareAccepted {
                                    tag: pending.tag,
                                    seq: id,
                                },
                            )
                            .await;
                        } else {
                            let _ = Self::emit(
                                ev_tx,
                                Event::ShareRejected {
                                    tag: pending.tag,
                                    seq: id,
                                    code: format_rpc_error(&val),
                                },
                            )
                            .await;
                        }
                    } else {
                        debug!(id, "ignoring unsolicited JSON-RPC response");
                    }
                }
            }
        }
        Ok(())
    }

    async fn handle_command(
        &mut self,
        cmd: Command,
        writer: &mut WireWriter<OwnedWriteHalf>,
        ev_tx: &mpsc::Sender<Event>,
    ) -> Result<()> {
        match cmd {
            Command::RegisterWorker {
                session_id,
                worker_name,
            } => {
                if matches!(self.mode, NegotiatedMode::BtcAgent { .. })
                    && session_id <= MAX_SESSION_ID
                {
                    let frame = ExFrame::RegisterWorker {
                        session_id,
                        client_agent: "hb".into(),
                        worker_name,
                    };
                    self.write_ex_timed(writer, &frame).await?;
                    self.registered.insert(session_id);
                }
            }
            Command::UnregisterWorker { session_id } => {
                if matches!(self.mode, NegotiatedMode::BtcAgent { .. })
                    && session_id <= MAX_SESSION_ID
                {
                    self.registered.remove(&session_id);
                    self.write_ex_timed(writer, &ExFrame::UnregisterWorker { session_id })
                        .await?;
                }
            }
            Command::SubmitShare { tag, share } => {
                self.submit_share(tag, share, writer, ev_tx).await?;
            }
            Command::SuggestDifficulty { diff } => {
                if matches!(self.mode, NegotiatedMode::StandardSv1)
                    && diff.is_finite()
                    && diff > 0.0
                {
                    let id = self.next_rpc_id;
                    self.next_rpc_id += 1;
                    push_ignored_id(&mut self.ignored_rpc_ids, id);
                    self.write_json_timed(
                        writer,
                        &json!({
                            "id": id,
                            "method": "mining.suggest_difficulty",
                            "params": [diff],
                        }),
                    )
                    .await?;
                }
            }
        }
        Ok(())
    }

    async fn submit_share(
        &mut self,
        tag: u64,
        share: Sv1Share,
        writer: &mut WireWriter<OwnedWriteHalf>,
        ev_tx: &mpsc::Sender<Event>,
    ) -> Result<()> {
        let vdiff = share.version ^ share.job_version;
        match self.mode {
            NegotiatedMode::BtcAgent { verrol, .. } => {
                if share.miner_en1[0..2] != [0, 0] {
                    let _ = Self::emit(
                        ev_tx,
                        Event::ShareDropped {
                            tag,
                            reason: "invalid-en1-prefix".into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
                let sid = u16::from_be_bytes([share.miner_en1[2], share.miner_en1[3]]);
                if sid > MAX_SESSION_ID {
                    let _ = Self::emit(
                        ev_tx,
                        Event::ShareDropped {
                            tag,
                            reason: "session-id-out-of-range".into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
                let Some(short_job_id) = share.short_job_id else {
                    let _ = Self::emit(
                        ev_tx,
                        Event::ShareDropped {
                            tag,
                            reason: "missing-short-job-id".into(),
                        },
                    )
                    .await;
                    return Ok(());
                };
                if vdiff != 0 {
                    let allowed = (verrol || share.job_version_mask != 0)
                        && (vdiff & !share.job_version_mask) == 0;
                    if !allowed {
                        let _ = Self::emit(
                            ev_tx,
                            Event::ShareDropped {
                                tag,
                                reason: "version-mask-violation".into(),
                            },
                        )
                        .await;
                        return Ok(());
                    }
                }
                // Enforce the in-flight cap. Note on `btcagent` wire protocol:
                // `ExFrame::SubmitShare` carries NO explicit `index` field —
                // the server assigns `0x10 SUBMIT_RESPONSE.index` via its own
                // implicit wrapping `u16` counter incremented once per received
                // `SubmitShare` frame, so the client MUST NOT skip `idx`
                // forward without sending a frame (which would permanently
                // desync every subsequent response on the connection). If the
                // 16-bit counter wraps all 65,536 shares back onto an ancient
                // unanswered slot (only possible past >1,092 shares/s within
                // `share_ack_timeout`), settle that stale slot as
                // `SharesUnconfirmed` rather than stalling `next_submit_index`
                // permanently (P-M7).
                let idx = self.next_submit_index;
                if self.pending_ex.len() >= MAX_PENDING_SHARES {
                    let _ = Self::emit(
                        ev_tx,
                        Event::ShareDropped {
                            tag,
                            reason: "in-flight-full".into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
                if let Some(old) = self.pending_ex.remove(&idx) {
                    let _ = Self::emit(
                        ev_tx,
                        Event::SharesUnconfirmed {
                            tags: vec![old.tag],
                        },
                    )
                    .await;
                }
                if !self.registered.contains(&sid) {
                    self.write_ex_timed(
                        writer,
                        &ExFrame::RegisterWorker {
                            session_id: sid,
                            client_agent: "hb".into(),
                            worker_name: format!("w-{sid:04x}"),
                        },
                    )
                    .await?;
                    self.registered.insert(sid);
                }
                let frame = ExFrame::SubmitShare {
                    short_job_id,
                    session_id: sid,
                    ex_nonce2: u32::from_be_bytes(share.miner_en2),
                    nonce: share.nonce,
                    ntime: (share.ntime != share.job_ntime).then_some(share.ntime),
                    version_mask: (vdiff != 0).then_some(vdiff),
                };
                self.write_ex_timed(writer, &frame).await?;
                self.next_submit_index = idx.wrapping_add(1);
                self.pending_ex.insert(
                    idx,
                    PendingShare {
                        tag,
                        submitted_at: Instant::now(),
                    },
                );
                let _ = Self::emit(
                    ev_tx,
                    Event::ShareSubmitted {
                        tag,
                        seq: idx as u64,
                    },
                )
                .await;
            }
            NegotiatedMode::StandardSv1 => {
                if vdiff != 0
                    && (share.job_version_mask == 0 || (vdiff & !share.job_version_mask) != 0)
                {
                    let _ = Self::emit(
                        ev_tx,
                        Event::ShareDropped {
                            tag,
                            reason: "version-mask-violation".into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
                if self.pending_rpc.len() >= MAX_PENDING_SHARES {
                    let _ = Self::emit(
                        ev_tx,
                        Event::ShareDropped {
                            tag,
                            reason: "in-flight-full".into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
                let rpc_id = self.next_rpc_id;
                self.next_rpc_id += 1;
                let en2_hex =
                    coinbase::encode_sv1_en2(&share.miner_en1, &share.miner_en2, share.en2_pad_len);
                let mut params = vec![
                    json!(self.cfg.user_identity),
                    json!(share.pool_job_id),
                    json!(en2_hex),
                    json!(format!("{:08x}", share.ntime)),
                    json!(format!("{:08x}", share.nonce)),
                ];
                if share.job_version_mask != 0 {
                    params.push(json!(format!(
                        "{:08x}",
                        share.version & share.job_version_mask
                    )));
                }
                self.write_json_timed(
                    writer,
                    &json!({
                        "id": rpc_id,
                        "method": "mining.submit",
                        "params": params,
                    }),
                )
                .await?;
                self.pending_rpc.insert(
                    rpc_id,
                    PendingShare {
                        tag,
                        submitted_at: Instant::now(),
                    },
                );
                let _ = Self::emit(ev_tx, Event::ShareSubmitted { tag, seq: rpc_id }).await;
            }
        }
        Ok(())
    }

    async fn sweep_unconfirmed(&mut self, now: Instant, ev_tx: &mpsc::Sender<Event>) {
        let timeout = self.cfg.share_ack_timeout;
        let mut expired = Vec::new();
        self.pending_ex.retain(|_, p| {
            if now.saturating_duration_since(p.submitted_at) >= timeout {
                expired.push(p.tag);
                false
            } else {
                true
            }
        });
        self.pending_rpc.retain(|_, p| {
            if now.saturating_duration_since(p.submitted_at) >= timeout {
                expired.push(p.tag);
                false
            } else {
                true
            }
        });
        if !expired.is_empty() {
            expired.sort_unstable();
            let _ = Self::emit(ev_tx, Event::SharesUnconfirmed { tags: expired }).await;
        }
    }
}

/// A graceful close: what the handle queued before it closed (a failback
/// hands the old pool its last shares just before closing it) is written
/// first, then the session ends.
async fn drain_and_close(
    state: &mut SessionState,
    writer: &mut WireWriter<OwnedWriteHalf>,
    cmd_rx: &mut mpsc::Receiver<Command>,
    ev_tx: &mpsc::Sender<Event>,
) -> String {
    while let Ok(c) = cmd_rx.try_recv() {
        match state.handle_command(c, writer, ev_tx).await {
            Ok(()) => {}
            Err(Error::Timeout(_)) => return "write-timeout".into(),
            Err(e) => return format!("write-error: {e}"),
        }
    }
    "closed".into()
}

async fn run_session(
    mut state: SessionState,
    mut reader: WireReader<OwnedReadHalf>,
    mut writer: WireWriter<OwnedWriteHalf>,
    mut cmd_rx: mpsc::Receiver<Command>,
    mut close_rx: watch::Receiver<bool>,
    ev_tx: mpsc::Sender<Event>,
) {
    let mut last_rx = Instant::now();
    let tick_period = Duration::from_secs(1)
        .min(state.cfg.share_ack_timeout.max(Duration::from_millis(25)))
        .min(state.cfg.read_idle_timeout.max(Duration::from_millis(25)));
    let mut ticker = tokio::time::interval(tick_period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let disconnect_reason = loop {
        if *close_rx.borrow() {
            break drain_and_close(&mut state, &mut writer, &mut cmd_rx, &ev_tx).await;
        }
        tokio::select! {
            _ = close_rx.changed() => {
                if *close_rx.borrow() {
                    break drain_and_close(&mut state, &mut writer, &mut cmd_rx, &ev_tx).await;
                }
            }
            msg = reader.read_msg() => {
                match msg {
                    Ok(Some(m)) => {
                        last_rx = Instant::now();
                        match state.handle_wire_msg(m, &mut writer, &ev_tx).await {
                            Ok(()) => {}
                            Err(Error::Timeout(_)) => break "write-timeout".into(),
                            Err(e) => break format!("wire-error: {e}"),
                        }
                    }
                    Ok(None) => {
                        break "eof".into();
                    }
                    Err(e) => {
                        break format!("read-error: {e}");
                    }
                }
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(c) => {
                        match state.handle_command(c, &mut writer, &ev_tx).await {
                            Ok(()) => {}
                            Err(Error::Timeout(_)) => break "write-timeout".into(),
                            Err(e) => break format!("write-error: {e}"),
                        }
                    }
                    None => break "handle-dropped".into(),
                }
            }
            _ = ticker.tick() => {
                let now = Instant::now();
                state.sweep_unconfirmed(now, &ev_tx).await;
                if now.saturating_duration_since(last_rx) >= state.cfg.read_idle_timeout {
                    break "idle-timeout".into();
                }
            }
        }
    };

    let _ = ev_tx
        .send(Event::Disconnected {
            reason: disconnect_reason,
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    /// P-M7: When `BtcAgent` 16-bit `next_submit_index` wraps `u16::MAX -> 0`
    /// onto an ancient unanswered slot in `pending_ex`, `handle_command` must
    /// settle the stale slot as `SharesUnconfirmed` and advance instead of
    /// stalling `next_submit_index` permanently.
    #[tokio::test]
    async fn p_m7_sv1_btcagent_wraparound_evicts_stale_occupied_slot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            sock
        });
        let client = TcpStream::connect(addr).await.unwrap();
        let _server = accept.await.unwrap();
        let (_, write_half) = client.into_split();
        let mut writer = WireWriter::new(write_half);
        let (ev_tx, mut ev_rx) = mpsc::channel(32);

        let info = SessionInfo {
            mode: NegotiatedMode::BtcAgent {
                subres: true,
                verrol: true,
            },
            extranonce1: vec![0, 0, 0, 1],
            extranonce2_size: 8,
            version_mask: 0x1fff_e000,
            difficulty: 1.0,
        };
        let mut state = SessionState {
            cfg: ClientConfig::new("127.0.0.1:3333", "u"),
            mode: info.mode,
            extranonce1: info.extranonce1.clone(),
            extranonce2_size: info.extranonce2_size,
            configured_version_mask: 0x1fff_e000,
            version_mask: 0x1fff_e000,
            current_difficulty: Some(1.0),
            session_diffs: HashMap::new(),
            pending_notify: None,
            registered: [1u16].into_iter().collect(),
            next_submit_index: u16::MAX - 1,
            pending_ex: HashMap::new(),
            next_rpc_id: 1,
            pending_rpc: HashMap::new(),
            ignored_rpc_ids: VecDeque::new(),
            info: Arc::new(Mutex::new(info)),
        };

        // Seed an ancient unanswered share at slot 0 (wrapped around 65,536 shares ago).
        state.pending_ex.insert(
            0,
            PendingShare {
                tag: 999,
                submitted_at: Instant::now(),
            },
        );

        let make_share = |nonce: u32| Sv1Share {
            pool_job_id: "1".into(),
            short_job_id: Some(1),
            job_ntime: 1_700_000_000,
            job_version: 0x2000_0000,
            miner_en1: [0, 0, 0, 1],
            miner_en2: [0, 0, 0, 2],
            en2_pad_len: 0,
            ntime: 1_700_000_000,
            nonce,
            version: 0x2000_0000,
            job_version_mask: 0x1fff_e000,
        };

        // Submit 4 shares across u16::MAX - 1, u16::MAX, 0 (collision!), and 1.
        for (i, tag) in [10u64, 11, 12, 13].into_iter().enumerate() {
            state
                .handle_command(
                    Command::SubmitShare {
                        tag,
                        share: make_share(i as u32),
                    },
                    &mut writer,
                    &ev_tx,
                )
                .await
                .unwrap();
        }
        assert_eq!(state.next_submit_index, 2);

        let mut events = Vec::new();
        while let Ok(ev) = ev_rx.try_recv() {
            events.push(ev);
        }
        assert!(
            events.contains(&Event::SharesUnconfirmed { tags: vec![999] }),
            "stale occupied slot 0 must be settled as SharesUnconfirmed: {events:?}"
        );
        for (tag, seq) in [
            (10, u16::MAX as u64 - 1),
            (11, u16::MAX as u64),
            (12, 0),
            (13, 1),
        ] {
            assert!(
                events.contains(&Event::ShareSubmitted { tag, seq }),
                "expected ShareSubmitted(tag={tag}, seq={seq}) in {events:?}"
            );
        }
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::ShareDropped { .. })),
            "wraparound must not drop shares: {events:?}"
        );
    }
}
