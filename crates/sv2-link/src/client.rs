//! The SV2 Job Declaration client session (TDR 06a §5).
//!
//! [`connect`] dials the pool's mining port and its JDS, runs
//! `SetupConnection` on both (Mining with `REQUIRES_WORK_SELECTION`, Job
//! Declaration with `DECLARE_TX_DATA`), opens one extended channel, allocates
//! a small pool of mining-job tokens, and then hands back a [`Sv2Handle`] for
//! commands and a stream of [`Event`]s. One session lives as long as both
//! connections: when either drops, the session ends with
//! [`Event::Disconnected`] and the event stream closes. Reconnecting (with
//! backoff) is the caller's loop, as the hub's `node_link` does.
//!
//! Per job set, [`Sv2Handle::declare_job`] takes a template and a coinbase
//! built for the channel ([`ChannelInfo`]), and the session runs
//! `DeclareMiningJob` → (`ProvideMissingTransactions` →) `.Success` →
//! `SetCustomMiningJob` at once (activated tokens live 10–20 s at SRI) →
//! `.Success`, reported as [`Event::JobActive`] with the pool's job id and the
//! target the pool bound to it. Shares submitted before that are cached
//! (optimistic mining) and sent once the job is active, or dropped if it
//! fails. Share verdicts arrive as SRI sends them: errors per share at once,
//! successes in batches.

use crate::coinbase::{self, Hash32, Sv2Coinbase, TxOut};
use crate::error::{Conn, Error, Result};
use crate::msg;
use crate::noise::{self, NoiseReader, NoiseWriter};
use common_messages_sv2::{Protocol, SetupConnectionOwned};
use job_declaration_sv2::{
    AllocateMiningJobTokenOwned, DeclareMiningJobOwned, ProvideMissingTransactionsSuccessOwned,
    PushSolutionOwned,
};
use mining_sv2::{
    OpenExtendedMiningChannelOwned, SetCustomMiningJobOwned, SubmitSharesExtendedOwned,
    UpdateChannelOwned,
};
use parsers_sv2::{AnyMessageOwned, CommonMessagesOwned, JobDeclarationOwned, MiningOwned};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

/// The session's local id for a job set.
pub type JobId = u64;

#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// The pool's mining port, `host:port`.
    pub pool_addr: String,
    /// The pool's JDS, `host:port`.
    pub jds_addr: String,
    /// The pool's authority key (x-only), from [`crate::parse_authority_pubkey`].
    pub authority: [u8; 32],
    /// `OpenExtendedMiningChannel.user_identity` and the tokens'
    /// `user_identifier` (one identity per session: SRI `main` binds tokens to
    /// it). Avoid SRI's `sri/…` payout syntax and address-like names.
    pub user_identity: String,
    /// h/s; the pool derives its first target from it (0.0 is allowed).
    pub nominal_hashrate: f32,
    /// LE target; the pool clamps its target to it. All `0xff`: no cap.
    pub max_target: Hash32,
    /// Bytes the hub needs to roll below the pool's prefix (8: fixed part
    /// plus extranonce1 4 + extranonce2 4, TDR 06 §5.2).
    pub min_extranonce_size: u16,
    /// Allocated tokens kept on hand (2 or 3; SRI's allocated tokens should
    /// not be stockpiled).
    pub token_pool: usize,
    /// Allocated tokens older than this are discarded and replaced (SRI keeps
    /// them 24 h today, "ideally 10 minutes").
    pub token_max_age: Duration,
    pub vendor: String,
    pub hardware_version: String,
    pub firmware: String,
    pub device_id: String,
    /// TCP connect and each handshake read.
    pub connect_timeout: Duration,
    /// Per-frame socket write timeout on pool and JDS connections (P-H14).
    pub write_timeout: Duration,
    /// Setup, channel open and the first tokens.
    pub reply_timeout: Duration,
    /// From `declare_job` to `DeclareMiningJob.Success` (waiting for a token
    /// and any `ProvideMissingTransactions` round included).
    pub declare_timeout: Duration,
    /// From `SetCustomMiningJob` to its `.Success`/`.Error`.
    pub custom_job_timeout: Duration,
    /// A submitted share with no verdict after this is reported unconfirmed
    /// (SRI acknowledges only every `share_batch_size` accepted shares).
    pub share_ack_timeout: Duration,
    /// Check each share against its job's target (and `min_ntime`) before
    /// sending it, and drop those that miss.
    pub check_share_target: bool,
    /// Shares cached per job while it is not yet active.
    pub max_cached_shares: usize,
}

impl ClientConfig {
    pub fn new(
        pool_addr: impl Into<String>,
        jds_addr: impl Into<String>,
        authority: [u8; 32],
        user_identity: impl Into<String>,
    ) -> Self {
        ClientConfig {
            pool_addr: pool_addr.into(),
            jds_addr: jds_addr.into(),
            authority,
            user_identity: user_identity.into(),
            nominal_hashrate: 0.0,
            max_target: [0xff; 32],
            min_extranonce_size: 8,
            token_pool: 2,
            token_max_age: Duration::from_secs(600),
            vendor: "hashbridge".into(),
            hardware_version: String::new(),
            firmware: concat!("hashbridge-sv2-link/", env!("CARGO_PKG_VERSION")).into(),
            device_id: String::new(),
            connect_timeout: Duration::from_secs(10),
            write_timeout: noise::DEFAULT_WRITE_TIMEOUT,
            reply_timeout: Duration::from_secs(10),
            declare_timeout: Duration::from_secs(10),
            custom_job_timeout: Duration::from_secs(10),
            share_ack_timeout: Duration::from_secs(600),
            check_share_target: true,
            max_cached_shares: 1024,
        }
    }
}

/// What the channel looks like now. Build coinbases with
/// `full_extranonce_len()` and the pool's outputs; the extranonce prefix goes
/// into Stratum V1 `coinb1` ([`Sv2Coinbase::sv1_parts`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelInfo {
    pub channel_id: u32,
    /// `P`, set by the pool (4 bytes at SRI).
    pub extranonce_prefix: Vec<u8>,
    /// `X`, the bytes the client rolls (16 at SRI).
    pub extranonce_size: usize,
    /// The channel's current target (LE); custom jobs set from now on are
    /// bound to it.
    pub target: Hash32,
    pub group_channel_id: u32,
    /// The pool's coinbase outputs from the latest token (the first is the
    /// payout output, at 0 sats: put the whole coinbase value there).
    pub pool_outputs: Vec<TxOut>,
    /// `SetupConnection.Success.flags` from the pool and the JDS.
    pub pool_flags: u32,
    pub jds_flags: u32,
}

impl ChannelInfo {
    /// `N = |P| + X`.
    pub fn full_extranonce_len(&self) -> usize {
        self.extranonce_prefix.len() + self.extranonce_size
    }
}

/// A transaction of the template, in block order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateTx {
    /// Internal byte order (GBT `txid`, reversed).
    pub txid: Hash32,
    /// Internal byte order (GBT `hash`, reversed).
    pub wtxid: Hash32,
    /// Network serialization with witness (GBT `data`): what
    /// `ProvideMissingTransactions` is answered with.
    pub data: Vec<u8>,
}

/// One job set to declare.
#[derive(Debug, Clone)]
pub struct JobRequest {
    /// Header version, unrolled.
    pub version: u32,
    /// Internal byte order. Must be the JDS node's tip, else `stale-chain-tip`.
    pub prev_hash: Hash32,
    pub nbits: u32,
    /// No share may have an earlier ntime. Note that SRI's pool marks every
    /// earlier job on the channel stale when a custom job arrives with a
    /// different `min_ntime` (or `nbits`, or `prev_hash`): keep it constant
    /// per tip so template refreshes do not stale older jobs.
    pub min_ntime: u32,
    /// Built for the channel's current `N` and the pool's outputs.
    pub coinbase: Sv2Coinbase,
    /// Every non-coinbase transaction, in block order.
    pub transactions: Vec<TemplateTx>,
}

/// A share on a job: what the miner rolled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    pub nonce: u32,
    pub ntime: u32,
    /// The full, possibly rolled, version.
    pub version: u32,
    /// The `X` bytes after the pool's prefix (`fixed || en1 || en2`).
    pub extranonce: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStage {
    /// Waiting for a token, `DeclareMiningJob`, `ProvideMissingTransactions`.
    Declare,
    /// `SetCustomMiningJob`.
    CustomJob,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// `DeclareMiningJob.Success`; `SetCustomMiningJob` has been sent.
    JobDeclared {
        job: JobId,
        missing_tx_rounds: u32,
    },
    /// The pool took the custom job: shares for it go out under
    /// `pool_job_id`, and must meet `target` (bound when the pool set it).
    JobActive {
        job: JobId,
        pool_job_id: u32,
        target: Hash32,
    },
    /// The job will never be active. Codes are the pool's or JDS's
    /// (`invalid-job`, `stale-chain-tip`, `missing-txs`,
    /// `invalid-mining-job-token`, …) or local: `timeout`, `disconnected`,
    /// `duplicate-token`, `extranonce-prefix-changed`,
    /// `stale-extranonce-size`, `pool-outputs-mismatch`, `invalid-request`.
    JobFailed {
        job: JobId,
        stage: JobStage,
        code: String,
    },
    /// The share went to the pool as `SubmitSharesExtended` with `seq`.
    ShareSubmitted {
        tag: u64,
        job: JobId,
        seq: u32,
    },
    /// `SubmitShares.Error` for one share.
    ShareRejected {
        tag: u64,
        seq: u32,
        code: String,
    },
    /// `SubmitShares.Success`: every listed share is accepted. `accepted_count`
    /// and `shares_sum` are the pool's fields as sent.
    SharesAccepted {
        shares: Vec<(u64, u32)>,
        last_seq: u32,
        accepted_count: u32,
        shares_sum: u64,
    },
    /// Submitted shares with no verdict before `share_ack_timeout` or the
    /// end of the session.
    SharesUnconfirmed {
        shares: Vec<(u64, u32)>,
    },
    /// Never sent: unknown or failed job, cache full, wrong extranonce size,
    /// below the job's target, ntime before `min_ntime`.
    ShareDropped {
        tag: u64,
        job: JobId,
        reason: String,
    },
    /// `SetTarget` (vardiff, or the answer to `UpdateChannel`): applies to
    /// jobs set from now on.
    TargetChanged {
        target: Hash32,
    },
    /// `SetExtranoncePrefix`: rebuild coinbases with the new prefix (and `N`).
    /// Jobs not yet active that were built with the old one fail.
    ExtranoncePrefixChanged {
        prefix: Vec<u8>,
        full_extranonce_len: usize,
    },
    /// A token came with different pool outputs.
    PoolOutputsChanged {
        outputs: Vec<TxOut>,
    },
    /// `UpdateChannel.Error`.
    ChannelError {
        code: String,
    },
    SolutionPushed {
        job: JobId,
    },
    SolutionNotPushed {
        job: JobId,
        reason: String,
    },
    /// The session is over; no event follows.
    Disconnected {
        reason: String,
    },
}

enum Command {
    Declare(JobId, Box<JobRequest>),
    Share { job: JobId, share: Share, tag: u64 },
    PushSolution { job: JobId, share: Share },
    UpdateChannel { hashrate: f32, max_target: Hash32 },
}

/// Commands into a running session. Cheap to clone; when every handle is
/// dropped, the session closes.
#[derive(Clone)]
pub struct Sv2Handle {
    cmd: mpsc::Sender<Command>,
    /// Held while a command that must leave the reserve free is queued: two at once would each
    /// see the last slot that is not of it.
    unreserved: Arc<Mutex<()>>,
    close_tx: watch::Sender<bool>,
    next_job: Arc<AtomicU64>,
    info: Arc<Mutex<ChannelInfo>>,
}

impl Sv2Handle {
    /// The channel as of the last message processed.
    pub fn channel_info(&self) -> ChannelInfo {
        self.info.lock().unwrap().clone()
    }

    pub fn is_closed(&self) -> bool {
        self.cmd.is_closed() || *self.close_tx.borrow()
    }

    /// Queues a job set for declaration. Progress arrives as `JobDeclared`,
    /// `JobActive` or `JobFailed` with the returned id. However many shares are queued, there is
    /// room for it ([`COMMAND_QUEUE_RESERVE`]).
    pub fn declare_job(&self, req: JobRequest) -> Result<JobId> {
        req.coinbase.check()?;
        let id = self.next_job.fetch_add(1, Ordering::Relaxed);
        self.send(Command::Declare(id, Box::new(req)))?;
        Ok(id)
    }

    /// Queues a share on `job`; `tag` is the caller's key, echoed in the
    /// share's events. Sent at once if the job is active, else cached until
    /// it is (or dropped if it fails).
    pub fn submit_share(&self, job: JobId, share: Share, tag: u64) -> Result<()> {
        self.send_unreserved(Command::Share { job, share, tag })
    }

    /// [`Self::submit_share`] for a share that is a block: a burst of others does not keep it out.
    pub fn submit_block_share(&self, job: JobId, share: Share, tag: u64) -> Result<()> {
        self.send(Command::Share { job, share, tag })
    }

    /// `PushSolution` to the JDS for a block found on `job` (send the block to
    /// your own node first; SRI v0.8.0 ignores this message). Only the most
    /// recently declared job qualifies (spec 6.4.9). However many shares are queued, there is room
    /// for it ([`COMMAND_QUEUE_RESERVE`]).
    pub fn push_solution(&self, job: JobId, share: Share) -> Result<()> {
        self.send(Command::PushSolution { job, share })
    }

    /// `UpdateChannel`; SRI answers with `SetTarget`.
    pub fn update_channel(&self, nominal_hashrate: f32, max_target: Hash32) -> Result<()> {
        self.send_unreserved(Command::UpdateChannel {
            hashrate: nominal_hashrate,
            max_target,
        })
    }

    /// Ends the session (events still drain, ending with `Disconnected`),
    /// succeeding even when the bounded command queue is full.
    pub fn close(&self) {
        let _ = self.close_tx.send(true);
    }

    /// Queue `c` if that leaves the reserve free. In the one queue, behind what is there: a share
    /// has to leave before the declaration that makes it stale.
    fn send_unreserved(&self, c: Command) -> Result<()> {
        let _one = self.unreserved.lock().unwrap();
        if !self.cmd.is_closed() && self.cmd.capacity() <= COMMAND_QUEUE_RESERVE {
            return Err(Error::QueueFull);
        }
        self.send(c)
    }

    fn send(&self, c: Command) -> Result<()> {
        self.cmd.try_send(c).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => Error::QueueFull,
            mpsc::error::TrySendError::Closed(_) => Error::SessionEnded,
        })
    }
}

fn split_host_port(addr: &str) -> (String, u16) {
    match addr.rsplit_once(':') {
        Some((h, p)) => (
            h.trim_matches(['[', ']']).to_string(),
            p.parse().unwrap_or(0),
        ),
        None => (addr.to_string(), 0),
    }
}

fn setup_msg(
    cfg: &ClientConfig,
    protocol: Protocol,
    flags: u32,
    addr: &str,
) -> Result<AnyMessageOwned> {
    let (host, port) = split_host_port(addr);
    Ok(msg::common(SetupConnectionOwned {
        protocol,
        min_version: msg::PROTOCOL_VERSION,
        max_version: msg::PROTOCOL_VERSION,
        flags,
        endpoint_host: msg::str0255(&host)?,
        endpoint_port: port,
        vendor: msg::str0255(&cfg.vendor)?,
        hardware_version: msg::str0255(&cfg.hardware_version)?,
        firmware: msg::str0255(&cfg.firmware)?,
        device_id: msg::str0255(&cfg.device_id)?,
    }))
}

/// The `DeclareMiningJob` the session sends for `req` with an allocated
/// token: the SegWit coinbase split around the full extranonce, every wtxid in
/// block order, no excess data.
pub fn declare_mining_job_msg(
    request_id: u32,
    token: Vec<u8>,
    req: &JobRequest,
) -> Result<DeclareMiningJobOwned> {
    let (prefix, suffix) = req.coinbase.segwit_parts();
    let wtxids: Vec<Hash32> = req.transactions.iter().map(|t| t.wtxid).collect();
    Ok(DeclareMiningJobOwned {
        request_id,
        mining_job_token: msg::b0255(token)?,
        version: req.version,
        coinbase_tx_prefix: msg::b064k(prefix)?,
        coinbase_tx_suffix: msg::b064k(suffix)?,
        wtxid_list: msg::seq064k_u256(&wtxids)?,
        excess_data: msg::b064k(Vec::new())?,
    })
}

/// The `SetCustomMiningJob` the session sends for `req` with an activated
/// token. `merkle_path` is `coinbase::merkle_branch` of the template's txids.
pub fn set_custom_mining_job_msg(
    channel_id: u32,
    request_id: u32,
    token: Vec<u8>,
    req: &JobRequest,
) -> Result<SetCustomMiningJobOwned> {
    let txids: Vec<Hash32> = req.transactions.iter().map(|t| t.txid).collect();
    custom_job_msg(
        channel_id,
        request_id,
        token,
        req,
        &coinbase::merkle_branch(&txids),
    )
}

fn custom_job_msg(
    channel_id: u32,
    request_id: u32,
    token: Vec<u8>,
    req: &JobRequest,
    merkle_path: &[Hash32],
) -> Result<SetCustomMiningJobOwned> {
    let cb = &req.coinbase;
    Ok(SetCustomMiningJobOwned {
        channel_id,
        request_id,
        token: msg::b0255(token)?,
        version: req.version,
        prev_hash: msg::u256(&req.prev_hash),
        min_ntime: req.min_ntime,
        nbits: req.nbits,
        coinbase_tx_version: cb.version,
        coinbase_prefix: msg::b0255(cb.coinbase_prefix())?,
        coinbase_tx_input_n_sequence: cb.sequence,
        coinbase_tx_outputs: msg::b064k(cb.outputs_bytes())?,
        coinbase_tx_locktime: cb.locktime,
        merkle_path: msg::seq0255_u256(merkle_path)?,
    })
}

/// Reads until `pick` returns `Some`, keeping everything else for later.
async fn expect<T>(
    r: &mut NoiseReader,
    deadline: Instant,
    what: &str,
    early: &mut Vec<AnyMessageOwned>,
    mut pick: impl FnMut(&AnyMessageOwned) -> Option<Result<T>>,
) -> Result<T> {
    loop {
        let m = tokio::time::timeout_at(deadline.into(), r.read_message())
            .await
            .map_err(|_| Error::Timeout(what.to_string()))??;
        if let Some(res) = pick(&m) {
            return res;
        }
        debug!("before the session: {}", msg::name(&m));
        if early.len() >= EARLY_MESSAGES {
            return Err(Error::Protocol(format!(
                "more than {EARLY_MESSAGES} messages before {what}"
            )));
        }
        early.push(m);
    }
}

/// Connects, sets up both connections, opens the channel and allocates the
/// first tokens. Returns once the channel is usable.
pub async fn connect(cfg: ClientConfig) -> Result<(Sv2Handle, mpsc::Receiver<Event>)> {
    let deadline = |cfg: &ClientConfig| Instant::now() + cfg.reply_timeout;

    // Pool: SetupConnection(Mining), OpenExtendedMiningChannel.
    let (mut pr, mut pw) =
        noise::connect(&cfg.pool_addr, cfg.authority, cfg.connect_timeout).await?;
    pw.set_write_timeout(cfg.write_timeout);
    pw.send(setup_msg(
        &cfg,
        Protocol::MiningProtocol,
        msg::MINING_FLAGS,
        &cfg.pool_addr,
    )?)
    .await?;
    let mut pool_early = Vec::new();
    let pool_flags = expect(
        &mut pr,
        deadline(&cfg),
        "the pool's SetupConnection reply",
        &mut pool_early,
        |m| match m {
            AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionSuccess(s)) => {
                Some(Ok(s.flags))
            }
            AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionError(e)) => {
                Some(Err(Error::SetupRefused {
                    conn: Conn::Pool,
                    code: msg::text(&e.error_code),
                }))
            }
            _ => None,
        },
    )
    .await?;
    pw.send(msg::mining(MiningOwned::OpenExtendedMiningChannel(
        OpenExtendedMiningChannelOwned {
            request_id: 1,
            user_identity: msg::str0255(&cfg.user_identity)?,
            nominal_hash_rate: cfg.nominal_hashrate,
            max_target: msg::u256(&cfg.max_target),
            min_extranonce_size: cfg.min_extranonce_size,
        },
    )))
    .await?;
    let open = expect(
        &mut pr,
        deadline(&cfg),
        "OpenExtendedMiningChannel.Success",
        &mut pool_early,
        |m| match m {
            AnyMessageOwned::Mining(MiningOwned::OpenExtendedMiningChannelSuccess(s))
                if s.request_id == 1 =>
            {
                Some(Ok(s.clone()))
            }
            AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e))
                if e.request_id == 1 =>
            {
                Some(Err(Error::ChannelRefused(msg::text(&e.error_code))))
            }
            _ => None,
        },
    )
    .await?;
    info!(
        channel_id = open.channel_id,
        extranonce_size = open.extranonce_size,
        prefix_len = open.extranonce_prefix.len(),
        "sv2: channel open at {}",
        cfg.pool_addr
    );

    // JDS: SetupConnection(JobDeclaration, DECLARE_TX_DATA), tokens.
    let (mut jr, mut jw) =
        noise::connect(&cfg.jds_addr, cfg.authority, cfg.connect_timeout).await?;
    jw.set_write_timeout(cfg.write_timeout);
    jw.send(setup_msg(
        &cfg,
        Protocol::JobDeclarationProtocol,
        msg::JDS_FLAGS_FULL_TEMPLATE,
        &cfg.jds_addr,
    )?)
    .await?;
    let mut jds_early = Vec::new();
    let jds_flags = expect(
        &mut jr,
        deadline(&cfg),
        "the JDS's SetupConnection reply",
        &mut jds_early,
        |m| match m {
            AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionSuccess(s)) => {
                Some(Ok(s.flags))
            }
            AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionError(e)) => {
                Some(Err(Error::SetupRefused {
                    conn: Conn::Jds,
                    code: msg::text(&e.error_code),
                }))
            }
            _ => None,
        },
    )
    .await?;
    let n_tokens = cfg.token_pool.max(1);
    let mut token_reqs = HashMap::new();
    for i in 0..n_tokens as u32 {
        let request_id = 1 + i;
        jw.send(msg::jd(JobDeclarationOwned::AllocateMiningJobToken(
            AllocateMiningJobTokenOwned {
                user_identifier: msg::str0255(&cfg.user_identity)?,
                request_id,
            },
        )))
        .await?;
        token_reqs.insert(request_id, Instant::now());
    }
    // Wait for the first token: its outputs are what coinbases need. The
    // session files the token itself, from the replayed message.
    let first = expect(
        &mut jr,
        deadline(&cfg),
        "AllocateMiningJobToken.Success",
        &mut jds_early,
        |m| match m {
            AnyMessageOwned::JobDeclaration(
                JobDeclarationOwned::AllocateMiningJobTokenSuccess(s),
            ) => {
                Some(coinbase::parse_outputs(s.coinbase_outputs.as_bytes()).map(|o| (o, m.clone())))
            }
            _ => None,
        },
    )
    .await?;
    let (first_outputs, first_token) = first;
    jds_early.push(first_token);

    let info = ChannelInfo {
        channel_id: open.channel_id,
        extranonce_prefix: open.extranonce_prefix.to_owned_bytes(),
        extranonce_size: open.extranonce_size as usize,
        target: msg::hash(&open.target),
        group_channel_id: open.group_channel_id,
        pool_outputs: first_outputs,
        pool_flags,
        jds_flags,
    };
    let info_shared = Arc::new(Mutex::new(info.clone()));
    let (ev_tx, ev_rx) = mpsc::channel(EVENT_QUEUE_CAP);
    let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_QUEUE_CAP + COMMAND_QUEUE_RESERVE);
    let (close_tx, close_rx) = watch::channel(false);
    let (in_tx, in_rx) = mpsc::channel(INBOUND_QUEUE);

    let session = Session {
        cfg,
        pool: pw,
        jds: jw,
        info: info_shared.clone(),
        ch: info,
        events: ev_tx,
        close_rx: close_rx.clone(),
        closing_deadline: None,
        tokens: VecDeque::new(),
        token_reqs,
        known_tokens: HashSet::new(),
        jobs: HashMap::new(),
        waiting: VecDeque::new(),
        declares: HashMap::new(),
        customs: HashMap::new(),
        next_jds_req: 1 + n_tokens as u32,
        next_pool_req: 2,
        next_seq: 1,
        pending: BTreeMap::new(),
        last_declared: None,
    };
    let readers = [
        spawn_reader(Conn::Pool, pr, in_tx.clone()),
        spawn_reader(Conn::Jds, jr, in_tx),
    ];
    tokio::spawn(async move {
        // Replay what arrived before the session (the first token included).
        let mut early: Vec<(Conn, AnyMessageOwned)> = Vec::new();
        early.extend(pool_early.into_iter().map(|m| (Conn::Pool, m)));
        early.extend(jds_early.into_iter().map(|m| (Conn::Jds, m)));
        session.run(early, cmd_rx, close_rx, in_rx, readers).await;
    });
    Ok((
        Sv2Handle {
            cmd: cmd_tx,
            unreserved: Arc::new(Mutex::new(())),
            close_tx,
            next_job: Arc::new(AtomicU64::new(1)),
            info: info_shared,
        },
        ev_rx,
    ))
}

/// The transactions a `ProvideMissingTransactions` asks for, by position in the
/// job's template, or the code it fails the job with. Sizes add up before anything
/// is copied, and a position asked twice is refused: one 131 KB request naming a
/// 400 KB transaction 65,535 times would otherwise copy 26 GB.
fn missing_txs(
    txs: &[TemplateTx],
    positions: impl IntoIterator<Item = u16>,
) -> std::result::Result<Vec<Vec<u8>>, &'static str> {
    let mut seen = HashSet::new();
    let mut picked = Vec::new();
    let mut size = 0usize;
    for pos in positions {
        let t = txs.get(pos as usize).ok_or("bad-missing-tx-position")?;
        if !seen.insert(pos) {
            return Err("bad-missing-tx-position");
        }
        size += t.data.len() + 3;
        // One reply per request, one frame (U24 payload).
        if size + 64 > (1 << 24) - 1 {
            return Err("missing-txs-too-large");
        }
        picked.push(t);
    }
    Ok(picked.into_iter().map(|t| t.data.clone()).collect())
}

/// Messages read but not yet handled, per session: a peer that sends faster than
/// the session handles them waits for it.
const INBOUND_QUEUE: usize = 1024;
/// Bounded command queue capacity (`Sv2Handle` -> `Session`, P-H14).
const COMMAND_QUEUE_CAP: usize = 1024;
/// Slots beyond those, which shares and channel updates leave to what must not wait for them: a
/// block's `PushSolution` and share, and the next declaration.
pub const COMMAND_QUEUE_RESERVE: usize = 64;
/// Bounded event queue capacity (`Session` -> caller, P-H14).
const EVENT_QUEUE_CAP: usize = 1024;
/// Bound for final shutdown events so a stalled consumer cannot pin `end()`.
const END_EVENT_TIMEOUT: Duration = Duration::from_secs(2);
/// Messages kept from before the session starts, while waiting for the setup
/// replies: far more than a pool or JDS sends then.
const EARLY_MESSAGES: usize = 256;

/// Map a 32-bit SV2 wire `sequence_number` to the unique monotonic `u64`
/// sequence number at or before `latest` (within the `2^31` modular window),
/// preserving strict ordering across `u32::MAX -> 0` wraparound (P-M7).
fn unwrap_seq(latest: u64, wire: u32) -> Option<u64> {
    if latest == 0 {
        return None;
    }
    let diff = (wire.wrapping_sub(latest as u32)) as i32;
    if diff > 0 {
        return None;
    }
    latest.checked_sub(u64::from(diff.unsigned_abs()))
}

type Inbound = (Conn, std::result::Result<AnyMessageOwned, Error>);

fn spawn_reader(conn: Conn, mut r: NoiseReader, tx: mpsc::Sender<Inbound>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match r.read_frame().await {
                Ok(f) => match msg::parse_frame(f) {
                    Ok(m) => {
                        if tx.send((conn, Ok(m))).await.is_err() {
                            break;
                        }
                    }
                    // The frame was consumed whole: the stream is still in step.
                    Err(e) => warn!("sv2 {conn}: skipping a message: {e}"),
                },
                Err(e) => {
                    let _ = tx.send((conn, Err(e))).await;
                    break;
                }
            }
        }
    })
}

struct Token {
    bytes: Vec<u8>,
    outputs: Vec<TxOut>,
    at: Instant,
}

#[derive(Debug, Clone, PartialEq)]
enum JobState {
    WaitingToken,
    Declaring { req_id: u32 },
    Setting { req_id: u32 },
    Active { pool_job_id: u32, target: Hash32 },
}

struct Job {
    req: JobRequest,
    merkle_path: Vec<Hash32>,
    /// `P` when the job was queued: the coinbase was built for it.
    prefix: Vec<u8>,
    state: JobState,
    since: Instant,
    pmt_rounds: u32,
    retried: bool,
    cached: Vec<(Share, u64)>,
}

struct Pending {
    tag: u64,
    at: Instant,
}

/// Active jobs kept for late shares (the pool keeps 16 past jobs per tip).
const MAX_ACTIVE_JOBS: usize = 32;

struct Session {
    cfg: ClientConfig,
    pool: NoiseWriter,
    jds: NoiseWriter,
    info: Arc<Mutex<ChannelInfo>>,
    ch: ChannelInfo,
    events: mpsc::Sender<Event>,
    close_rx: watch::Receiver<bool>,
    /// Shared overall shutdown deadline once closing begins (H1, L3).
    closing_deadline: Option<tokio::time::Instant>,
    tokens: VecDeque<Token>,
    token_reqs: HashMap<u32, Instant>,
    /// Every token the JDS handed out in this session: none is presented twice.
    known_tokens: HashSet<Vec<u8>>,
    jobs: HashMap<JobId, Job>,
    waiting: VecDeque<JobId>,
    declares: HashMap<u32, JobId>,
    customs: HashMap<u32, JobId>,
    next_jds_req: u32,
    next_pool_req: u32,
    /// Monotonic 64-bit share sequence counter; the low 32 bits go on the wire.
    next_seq: u64,
    /// In-flight shares keyed by monotonic `u64` sequence so `BTreeMap` order
    /// stays valid across `u32::MAX -> 0` wraparound (P-M7).
    pending: BTreeMap<u64, Pending>,
    last_declared: Option<JobId>,
}

impl Session {
    fn alloc_jds_req(&mut self) -> u32 {
        loop {
            let id = self.next_jds_req;
            self.next_jds_req = self.next_jds_req.wrapping_add(1);
            if !self.token_reqs.contains_key(&id) && !self.declares.contains_key(&id) {
                return id;
            }
        }
    }

    fn alloc_pool_req(&mut self) -> u32 {
        loop {
            let id = self.next_pool_req;
            self.next_pool_req = self.next_pool_req.wrapping_add(1);
            if !self.customs.contains_key(&id) {
                return id;
            }
        }
    }

    async fn run(
        mut self,
        early: Vec<(Conn, AnyMessageOwned)>,
        mut cmds: mpsc::Receiver<Command>,
        mut close_rx: watch::Receiver<bool>,
        mut inbound: mpsc::Receiver<Inbound>,
        readers: [JoinHandle<()>; 2],
    ) {
        let mut reason = None;
        for (conn, m) in early {
            if let Err(e) = self.on_message(conn, m).await {
                reason = Some(e.to_string());
                break;
            }
        }
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let reason = match reason {
            Some(r) => r,
            None => loop {
                if *close_rx.borrow() {
                    break self.drain_and_close(&mut cmds).await;
                }
                // Fair (non-biased) select so a chatty inbound peer cannot
                // starve outbound shares/solutions or `on_tick` timeouts (M2).
                tokio::select! {
                    changed = close_rx.changed() => {
                        if changed.is_err() || *close_rx.borrow() {
                            break self.drain_and_close(&mut cmds).await;
                        }
                    },
                    m = inbound.recv() => match m {
                        Some((conn, Ok(m))) => {
                            if let Err(e) = self.on_message(conn, m).await {
                                break e.to_string();
                            }
                        }
                        Some((conn, Err(e))) => break format!("{conn} connection: {e}"),
                        None => break "readers ended".to_string(),
                    },
                    c = cmds.recv() => match c {
                        None => break "every handle was dropped".to_string(),
                        Some(c) => {
                            if let Err(e) = self.on_command(c).await {
                                break e.to_string();
                            }
                        }
                    },
                    _ = tick.tick() => {
                        if let Err(e) = self.on_tick().await {
                            break e.to_string();
                        }
                    }
                }
            },
        };
        for r in readers {
            r.abort();
        }
        self.end(reason, &mut cmds).await;
    }

    /// Drain commands already queued before `close()` (e.g. a make-before-break
    /// failback's final shares and `PushSolution`) under one shared close
    /// deadline so `close()` never overtakes queued work (H1, L3).
    async fn drain_and_close(&mut self, cmds: &mut mpsc::Receiver<Command>) -> String {
        let deadline = tokio::time::Instant::now() + END_EVENT_TIMEOUT;
        self.closing_deadline = Some(deadline);
        let mut reason = "closed by the client".to_string();
        while let Ok(c) = cmds.try_recv() {
            let share_meta = match &c {
                Command::Share { job, tag, .. } => Some((*job, *tag)),
                _ => None,
            };
            let declare_id = match &c {
                Command::Declare(id, _) => Some(*id),
                _ => None,
            };
            let sol_job = match &c {
                Command::PushSolution { job, .. } => Some(*job),
                _ => None,
            };
            match tokio::time::timeout_at(deadline, self.on_command(c)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    self.drop_failed_command(share_meta, declare_id, sol_job, "disconnected")
                        .await;
                    reason = e.to_string();
                    break;
                }
                Err(_) => {
                    self.drop_failed_command(share_meta, declare_id, sol_job, "close-timeout")
                        .await;
                    reason = "closed by the client (drain timed out)".to_string();
                    break;
                }
            }
        }
        reason
    }

    async fn drop_failed_command(
        &self,
        share_meta: Option<(JobId, u64)>,
        declare_id: Option<JobId>,
        sol_job: Option<JobId>,
        reason: &str,
    ) {
        if let Some((job, tag)) = share_meta {
            if !self.pending.values().any(|p| p.tag == tag) {
                self.emit(Event::ShareDropped {
                    tag,
                    job,
                    reason: reason.into(),
                })
                .await;
            }
        } else if let Some(job) = declare_id {
            if !self.jobs.contains_key(&job) {
                self.emit(Event::JobFailed {
                    job,
                    stage: JobStage::Declare,
                    code: reason.into(),
                })
                .await;
            }
        } else if let Some(job) = sol_job {
            self.emit(Event::SolutionNotPushed {
                job,
                reason: reason.into(),
            })
            .await;
        }
    }

    async fn emit(&self, e: Event) {
        if let Some(deadline) = self.closing_deadline {
            let _ = tokio::time::timeout_at(deadline, self.events.send(e)).await;
            return;
        }
        let mut close = self.close_rx.clone();
        if *close.borrow() {
            let _ = self.events.try_send(e);
            return;
        }
        tokio::select! {
            _ = self.events.send(e) => {}
            _ = close.changed() => {}
        }
    }

    fn publish_info(&self) {
        *self.info.lock().unwrap() = self.ch.clone();
    }

    async fn end(mut self, reason: String, cmds: &mut mpsc::Receiver<Command>) {
        info!("sv2 session ended: {reason}");
        if self.closing_deadline.is_none() {
            self.closing_deadline = Some(tokio::time::Instant::now() + END_EVENT_TIMEOUT);
        }
        // Settle any commands still sitting in the bounded command channel so
        // no queued share tag is ever orphaned on error or drain timeout (H1).
        while let Ok(c) = cmds.try_recv() {
            match c {
                Command::Share { job, tag, .. } => {
                    self.emit(Event::ShareDropped {
                        tag,
                        job,
                        reason: "disconnected".into(),
                    })
                    .await;
                }
                Command::Declare(job, _) => {
                    self.emit(Event::JobFailed {
                        job,
                        stage: JobStage::Declare,
                        code: "disconnected".into(),
                    })
                    .await;
                }
                Command::PushSolution { job, .. } => {
                    self.emit(Event::SolutionNotPushed {
                        job,
                        reason: "disconnected".into(),
                    })
                    .await;
                }
                Command::UpdateChannel { .. } => {}
            }
        }
        let ids: Vec<JobId> = self
            .jobs
            .iter()
            .filter(|(_, j)| !matches!(j.state, JobState::Active { .. }))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let stage = match self.jobs[&id].state {
                JobState::Setting { .. } => JobStage::CustomJob,
                _ => JobStage::Declare,
            };
            self.fail_job(id, stage, "disconnected").await;
        }
        let shares: Vec<(u64, u32)> = std::mem::take(&mut self.pending)
            .into_iter()
            .map(|(mono, p)| (p.tag, mono as u32))
            .collect();
        if !shares.is_empty() {
            self.emit(Event::SharesUnconfirmed { shares }).await;
        }
        self.emit(Event::Disconnected { reason }).await;
        self.pool.shutdown().await;
        self.jds.shutdown().await;
    }

    // ---- commands ----

    async fn on_command(&mut self, c: Command) -> Result<()> {
        match c {
            Command::Declare(id, req) => self.queue_job(id, *req).await,
            Command::Share { job, share, tag } => self.on_share(job, share, tag).await,
            Command::PushSolution { job, share } => self.push_solution(job, share).await,
            Command::UpdateChannel {
                hashrate,
                max_target,
            } => {
                self.pool
                    .send(msg::mining(MiningOwned::UpdateChannel(
                        UpdateChannelOwned {
                            channel_id: self.ch.channel_id,
                            nominal_hash_rate: hashrate,
                            maximum_target: msg::u256(&max_target),
                        },
                    )))
                    .await
            }
        }
    }

    async fn queue_job(&mut self, id: JobId, req: JobRequest) -> Result<()> {
        let fail = |code: String| Event::JobFailed {
            job: id,
            stage: JobStage::Declare,
            code,
        };
        if let Err(e) = req.coinbase.check() {
            self.emit(fail(format!("invalid-request: {e}"))).await;
            return Ok(());
        }
        if req.coinbase.full_extranonce_len != self.ch.full_extranonce_len() {
            self.emit(fail("stale-extranonce-size".into())).await;
            return Ok(());
        }
        if req.transactions.len() > u16::MAX as usize {
            self.emit(fail("invalid-request: more than 65535 transactions".into()))
                .await;
            return Ok(());
        }
        let txids: Vec<Hash32> = req.transactions.iter().map(|t| t.txid).collect();
        let job = Job {
            merkle_path: coinbase::merkle_branch(&txids),
            req,
            prefix: self.ch.extranonce_prefix.clone(),
            state: JobState::WaitingToken,
            since: Instant::now(),
            pmt_rounds: 0,
            retried: false,
            cached: Vec::new(),
        };
        self.jobs.insert(id, job);
        self.waiting.push_back(id);
        self.start_waiting().await
    }

    /// Declares waiting jobs while there are tokens; asks for more.
    async fn start_waiting(&mut self) -> Result<()> {
        while let Some(&id) = self.waiting.front() {
            if self.tokens.is_empty() {
                break;
            }
            self.waiting.pop_front();
            let Some(job) = self.jobs.get(&id) else {
                continue;
            };
            // A token whose outputs the coinbase carries (scripts; values may
            // differ: the payout output carries the coinbase value).
            let outs = &job.req.coinbase.outputs;
            let pos = self.tokens.iter().position(|t| {
                let mut avail: Vec<&Vec<u8>> = outs.iter().map(|o| &o.script).collect();
                t.outputs.iter().all(|po| {
                    if let Some(i) = avail.iter().position(|s| **s == po.script) {
                        avail.swap_remove(i);
                        true
                    } else {
                        false
                    }
                })
            });
            match pos {
                Some(i) => {
                    let token = self.tokens.remove(i).expect("index from position");
                    self.declare(id, token).await?;
                }
                None => {
                    self.fail_job(id, JobStage::Declare, "pool-outputs-mismatch")
                        .await
                }
            }
        }
        self.refill().await
    }

    async fn refill(&mut self) -> Result<()> {
        let want = self.cfg.token_pool.max(1);
        while self.tokens.len() + self.token_reqs.len() < want {
            let request_id = self.alloc_jds_req();
            self.jds
                .send(msg::jd(JobDeclarationOwned::AllocateMiningJobToken(
                    AllocateMiningJobTokenOwned {
                        user_identifier: msg::str0255(&self.cfg.user_identity)?,
                        request_id,
                    },
                )))
                .await?;
            self.token_reqs.insert(request_id, Instant::now());
        }
        Ok(())
    }

    async fn declare(&mut self, id: JobId, token: Token) -> Result<()> {
        let req_id = self.alloc_jds_req();
        let job = self.jobs.get(&id).expect("declared job exists");
        let n_txs = job.req.transactions.len();
        let built = declare_mining_job_msg(req_id, token.bytes.clone(), &job.req);
        let m = match built {
            Ok(m) => msg::jd(JobDeclarationOwned::DeclareMiningJob(m)),
            Err(e) => {
                // The token was not presented: keep it.
                self.tokens.push_front(token);
                self.fail_job(id, JobStage::Declare, &format!("invalid-request: {e}"))
                    .await;
                return Ok(());
            }
        };
        debug!(job = id, req_id, txs = n_txs, "sv2: DeclareMiningJob");
        self.jds.send(m).await?;
        let job = self.jobs.get_mut(&id).expect("declared job exists");
        job.state = JobState::Declaring { req_id };
        job.since = Instant::now();
        self.declares.insert(req_id, id);
        Ok(())
    }

    async fn on_share(&mut self, job_id: JobId, share: Share, tag: u64) -> Result<()> {
        let x = self.ch.extranonce_size;
        let max_cached = self.cfg.max_cached_shares;
        let drop_ev = |reason: &str| Event::ShareDropped {
            tag,
            job: job_id,
            reason: reason.to_string(),
        };
        let Some(job) = self.jobs.get_mut(&job_id) else {
            self.emit(drop_ev("unknown-job")).await;
            return Ok(());
        };
        if share.extranonce.len() != x {
            self.emit(drop_ev("bad-extranonce-size")).await;
            return Ok(());
        }
        match job.state {
            JobState::Active { .. } => self.send_share(job_id, share, tag).await,
            _ => {
                if job.cached.len() >= max_cached {
                    self.emit(drop_ev("cache-full")).await;
                } else {
                    job.cached.push((share, tag));
                }
                Ok(())
            }
        }
    }

    async fn send_share(&mut self, job_id: JobId, share: Share, tag: u64) -> Result<()> {
        let job = &self.jobs[&job_id];
        let JobState::Active {
            pool_job_id,
            target,
        } = job.state
        else {
            unreachable!("only active jobs send shares")
        };
        if self.cfg.check_share_target {
            let reason = if share.ntime < job.req.min_ntime {
                Some("ntime-before-min-ntime")
            } else {
                let full = [&job.prefix[..], &share.extranonce].concat();
                match coinbase::share_hash(
                    &job.req.coinbase,
                    &full,
                    &job.merkle_path,
                    share.version,
                    &job.req.prev_hash,
                    share.ntime,
                    job.req.nbits,
                    share.nonce,
                ) {
                    Ok(h) if coinbase::meets_target(&h, &target) => None,
                    Ok(_) => Some("below-target"),
                    Err(_) => Some("bad-extranonce-size"),
                }
            };
            if let Some(reason) = reason {
                self.emit(Event::ShareDropped {
                    tag,
                    job: job_id,
                    reason: reason.into(),
                })
                .await;
                return Ok(());
            }
        }
        let mono = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = mono as u32;
        let extranonce = match msg::b032(share.extranonce) {
            Ok(e) => e,
            Err(_) => {
                self.emit(Event::ShareDropped {
                    tag,
                    job: job_id,
                    reason: "bad-extranonce-size".into(),
                })
                .await;
                return Ok(());
            }
        };
        self.pool
            .send(msg::mining(MiningOwned::SubmitSharesExtended(
                SubmitSharesExtendedOwned {
                    channel_id: self.ch.channel_id,
                    sequence_number: seq,
                    job_id: pool_job_id,
                    nonce: share.nonce,
                    ntime: share.ntime,
                    version: share.version,
                    extranonce,
                },
            )))
            .await?;
        self.pending.insert(
            mono,
            Pending {
                tag,
                at: Instant::now(),
            },
        );
        self.emit(Event::ShareSubmitted {
            tag,
            job: job_id,
            seq,
        })
        .await;
        Ok(())
    }

    async fn push_solution(&mut self, job_id: JobId, share: Share) -> Result<()> {
        let not = |reason: &str| Event::SolutionNotPushed {
            job: job_id,
            reason: reason.into(),
        };
        let Some(job) = self.jobs.get(&job_id) else {
            self.emit(not("unknown-job")).await;
            return Ok(());
        };
        if self.last_declared != Some(job_id) {
            // The JDS applies a solution to its latest declaration.
            self.emit(not("not-the-latest-declared-job")).await;
            return Ok(());
        }
        let full = [&job.prefix[..], &share.extranonce].concat();
        let m = match msg::b032(full) {
            Ok(extranonce) => msg::jd(JobDeclarationOwned::PushSolution(PushSolutionOwned {
                extranonce,
                prev_hash: msg::u256(&job.req.prev_hash),
                nonce: share.nonce,
                ntime: share.ntime,
                nbits: job.req.nbits,
                version: share.version,
            })),
            Err(_) => {
                self.emit(not("bad-extranonce-size")).await;
                return Ok(());
            }
        };
        self.jds.send(m).await?;
        self.emit(Event::SolutionPushed { job: job_id }).await;
        Ok(())
    }

    // ---- inbound ----

    async fn on_message(&mut self, conn: Conn, m: AnyMessageOwned) -> Result<()> {
        match m {
            AnyMessageOwned::JobDeclaration(m) => self.on_jds(m).await,
            AnyMessageOwned::Mining(m) => self.on_pool(m).await,
            AnyMessageOwned::Common(CommonMessagesOwned::Reconnect(r)) => {
                Err(Error::Protocol(format!(
                    "{conn} asked to reconnect to {}:{} (not followed)",
                    msg::text(&r.new_host),
                    r.new_port
                )))
            }
            other => {
                debug!("sv2 {conn}: ignoring {}", msg::name(&other));
                Ok(())
            }
        }
    }

    async fn on_jds(&mut self, m: JobDeclarationOwned) -> Result<()> {
        match m {
            JobDeclarationOwned::AllocateMiningJobTokenSuccess(s) => {
                self.token_reqs.remove(&s.request_id);
                let bytes = s.mining_job_token.to_owned_bytes();
                if !self.known_tokens.insert(bytes.clone()) {
                    warn!("sv2: the JDS handed out a token it handed out before; discarded");
                    return self.refill().await;
                }
                let outputs = match coinbase::parse_outputs(s.coinbase_outputs.as_bytes()) {
                    Ok(o) => o,
                    Err(e) => {
                        warn!("sv2: token with unreadable coinbase_outputs ({e}); discarded");
                        return self.refill().await;
                    }
                };
                if outputs != self.ch.pool_outputs {
                    self.ch.pool_outputs = outputs.clone();
                    self.publish_info();
                    self.emit(Event::PoolOutputsChanged {
                        outputs: outputs.clone(),
                    })
                    .await;
                }
                self.tokens.push_back(Token {
                    bytes,
                    outputs,
                    at: Instant::now(),
                });
                self.start_waiting().await
            }
            JobDeclarationOwned::ProvideMissingTransactions(p) => {
                let Some(&id) = self.declares.get(&p.request_id) else {
                    warn!(
                        req_id = p.request_id,
                        "sv2: ProvideMissingTransactions for no pending declaration"
                    );
                    return Ok(());
                };
                let job = self
                    .jobs
                    .get_mut(&id)
                    .expect("pending declaration has a job");
                let positions = p.unknown_tx_position_list.iter().copied();
                let list = match missing_txs(&job.req.transactions, positions) {
                    Ok(list) => list,
                    Err(code) => {
                        self.declares.remove(&p.request_id);
                        self.fail_job(id, JobStage::Declare, code).await;
                        return Ok(());
                    }
                };
                job.pmt_rounds += 1;
                let transaction_list = list
                    .into_iter()
                    .map(msg::b016m)
                    .collect::<Result<Vec<_>>>()
                    .and_then(|v| {
                        binary_sv2::Seq064KOwned::new(v)
                            .map_err(|e| Error::Encode(format!("SEQ0_64K: {e:?}")))
                    });
                let transaction_list = match transaction_list {
                    Ok(l) => l,
                    Err(e) => {
                        self.declares.remove(&p.request_id);
                        self.fail_job(id, JobStage::Declare, &format!("invalid-request: {e}"))
                            .await;
                        return Ok(());
                    }
                };
                debug!(
                    job = id,
                    n = p.unknown_tx_position_list.len(),
                    "sv2: ProvideMissingTransactions"
                );
                self.jds
                    .send(msg::jd(
                        JobDeclarationOwned::ProvideMissingTransactionsSuccess(
                            ProvideMissingTransactionsSuccessOwned {
                                request_id: p.request_id,
                                transaction_list,
                            },
                        ),
                    ))
                    .await
            }
            JobDeclarationOwned::DeclareMiningJobSuccess(s) => {
                let Some(id) = self.declares.remove(&s.request_id) else {
                    debug!(
                        req_id = s.request_id,
                        "sv2: late DeclareMiningJob.Success ignored"
                    );
                    return Ok(());
                };
                let token = s.new_mining_job_token.to_owned_bytes();
                if !self.known_tokens.insert(token.clone()) {
                    self.fail_job(id, JobStage::CustomJob, "duplicate-token")
                        .await;
                    return Ok(());
                }
                self.set_custom_job(id, token).await
            }
            JobDeclarationOwned::DeclareMiningJobError(e) => {
                let Some(id) = self.declares.remove(&e.request_id) else {
                    return Ok(());
                };
                let code = msg::text(&e.error_code);
                let job = self
                    .jobs
                    .get_mut(&id)
                    .expect("pending declaration has a job");
                if code
                    == job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_MINING_JOB_TOKEN
                    && !job.retried
                {
                    // Most likely expired tokens: start over with fresh ones, once.
                    info!(job = id, "sv2: token refused; retrying with a fresh token");
                    job.retried = true;
                    job.state = JobState::WaitingToken;
                    job.since = Instant::now();
                    self.tokens.clear();
                    self.waiting.push_front(id);
                    return self.start_waiting().await;
                }
                self.fail_job(id, JobStage::Declare, &code).await;
                Ok(())
            }
            other => {
                debug!("sv2 jds: ignoring {other}");
                Ok(())
            }
        }
    }

    /// `SetCustomMiningJob` right after `DeclareMiningJob.Success`.
    async fn set_custom_job(&mut self, id: JobId, token: Vec<u8>) -> Result<()> {
        if self.jobs.get(&id).expect("declared job exists").prefix != self.ch.extranonce_prefix {
            self.fail_job(id, JobStage::CustomJob, "extranonce-prefix-changed")
                .await;
            return Ok(());
        }
        let req_id = self.alloc_pool_req();
        let job = self.jobs.get(&id).expect("declared job exists");
        let rounds = job.pmt_rounds;
        let built = custom_job_msg(
            self.ch.channel_id,
            req_id,
            token,
            &job.req,
            &job.merkle_path,
        );
        let m = match built {
            Ok(m) => msg::mining(MiningOwned::SetCustomMiningJob(m)),
            Err(e) => {
                self.fail_job(id, JobStage::CustomJob, &format!("invalid-request: {e}"))
                    .await;
                return Ok(());
            }
        };
        self.pool.send(m).await?;
        let job = self.jobs.get_mut(&id).expect("declared job exists");
        job.state = JobState::Setting { req_id };
        job.since = Instant::now();
        self.customs.insert(req_id, id);
        self.last_declared = Some(id);
        self.emit(Event::JobDeclared {
            job: id,
            missing_tx_rounds: rounds,
        })
        .await;
        Ok(())
    }

    async fn on_pool(&mut self, m: MiningOwned) -> Result<()> {
        match m {
            MiningOwned::SetCustomMiningJobSuccess(s) => {
                let Some(id) = self.customs.remove(&s.request_id) else {
                    debug!(
                        req_id = s.request_id,
                        "sv2: late SetCustomMiningJob.Success ignored"
                    );
                    return Ok(());
                };
                // Under FIFO pool processing order on the single mining TCP
                // stream, the pool built this job with both the extranonce
                // prefix AND target in force when it emitted `.Success` (any
                // `SetTarget` emitted before `.Success` took effect before the
                // pool processed `SetCustomMiningJob`, and any `SetTarget`
                // emitted after `.Success` applies only to later jobs).
                if self.jobs[&id].prefix != self.ch.extranonce_prefix {
                    self.fail_job(id, JobStage::CustomJob, "extranonce-prefix-changed")
                        .await;
                    return Ok(());
                }
                let target = self.ch.target;
                let job = self.jobs.get_mut(&id).expect("set job exists");
                job.state = JobState::Active {
                    pool_job_id: s.job_id,
                    target,
                };
                job.since = Instant::now();
                let cached = std::mem::take(&mut job.cached);
                info!(
                    job = id,
                    pool_job_id = s.job_id,
                    cached = cached.len(),
                    "sv2: custom job active"
                );
                self.emit(Event::JobActive {
                    job: id,
                    pool_job_id: s.job_id,
                    target,
                })
                .await;
                for (share, tag) in cached {
                    self.send_share(id, share, tag).await?;
                }
                self.prune_jobs();
                Ok(())
            }
            MiningOwned::SetCustomMiningJobError(e) => {
                if let Some(id) = self.customs.remove(&e.request_id) {
                    self.fail_job(id, JobStage::CustomJob, &msg::text(&e.error_code))
                        .await;
                }
                Ok(())
            }
            MiningOwned::SubmitSharesSuccess(s) => {
                let last = s.last_sequence_number;
                let mut shares = Vec::new();
                if let Some(last_mono) = unwrap_seq(self.next_seq.saturating_sub(1), last) {
                    while let Some((&mono, _)) = self.pending.first_key_value() {
                        if mono > last_mono {
                            break;
                        }
                        let p = self.pending.remove(&mono).expect("first key");
                        shares.push((p.tag, mono as u32));
                    }
                }
                if shares.len() != s.new_submits_accepted_count as usize {
                    debug!(
                        matched = shares.len(),
                        count = s.new_submits_accepted_count,
                        "sv2: batch acknowledgement count differs from pending shares"
                    );
                }
                self.emit(Event::SharesAccepted {
                    shares,
                    last_seq: last,
                    accepted_count: s.new_submits_accepted_count,
                    shares_sum: s.new_shares_sum,
                })
                .await;
                Ok(())
            }
            MiningOwned::SubmitSharesError(e) => {
                let code = msg::text(&e.error_code);
                let removed = unwrap_seq(self.next_seq.saturating_sub(1), e.sequence_number)
                    .and_then(|mono| self.pending.remove(&mono));
                match removed {
                    Some(p) => {
                        self.emit(Event::ShareRejected {
                            tag: p.tag,
                            seq: e.sequence_number,
                            code,
                        })
                        .await
                    }
                    None => warn!(
                        seq = e.sequence_number,
                        "sv2: rejection for an unknown share: {code}"
                    ),
                }
                Ok(())
            }
            MiningOwned::SetTarget(t) => {
                if t.channel_id == self.ch.channel_id {
                    self.ch.target = msg::hash(&t.maximum_target);
                    self.publish_info();
                    self.emit(Event::TargetChanged {
                        target: self.ch.target,
                    })
                    .await;
                }
                Ok(())
            }
            MiningOwned::SetExtranoncePrefix(p) => {
                if p.channel_id != self.ch.channel_id {
                    return Ok(());
                }
                self.ch.extranonce_prefix = p.extranonce_prefix.to_owned_bytes();
                self.publish_info();
                self.emit(Event::ExtranoncePrefixChanged {
                    prefix: self.ch.extranonce_prefix.clone(),
                    full_extranonce_len: self.ch.full_extranonce_len(),
                })
                .await;
                // Jobs not declared yet were built for the old prefix.
                let stale: Vec<JobId> = self
                    .waiting
                    .iter()
                    .copied()
                    .filter(|id| self.jobs[id].prefix != self.ch.extranonce_prefix)
                    .collect();
                for id in stale {
                    self.fail_job(id, JobStage::Declare, "extranonce-prefix-changed")
                        .await;
                }
                Ok(())
            }
            MiningOwned::UpdateChannelError(e) => {
                self.emit(Event::ChannelError {
                    code: msg::text(&e.error_code),
                })
                .await;
                Ok(())
            }
            MiningOwned::CloseChannel(c) if c.channel_id == self.ch.channel_id => {
                Err(Error::Protocol(format!(
                    "the pool closed the channel: {}",
                    msg::text(&c.reason_code)
                )))
            }
            other => {
                debug!("sv2 pool: ignoring {other}");
                Ok(())
            }
        }
    }

    // ---- housekeeping ----

    async fn fail_job(&mut self, id: JobId, stage: JobStage, code: &str) {
        self.waiting.retain(|j| *j != id);
        if let Some(job) = self.jobs.remove(&id) {
            match job.state {
                JobState::Declaring { req_id } => {
                    self.declares.remove(&req_id);
                }
                JobState::Setting { req_id } => {
                    self.customs.remove(&req_id);
                }
                _ => {}
            }
            info!(job = id, ?stage, code, "sv2: job failed");
            self.emit(Event::JobFailed {
                job: id,
                stage,
                code: code.to_string(),
            })
            .await;
            for (_, tag) in job.cached {
                self.emit(Event::ShareDropped {
                    tag,
                    job: id,
                    reason: "job-failed".into(),
                })
                .await;
            }
        }
    }

    fn prune_jobs(&mut self) {
        let mut active: Vec<(Instant, JobId)> = self
            .jobs
            .iter()
            .filter(|(_, j)| matches!(j.state, JobState::Active { .. }))
            .map(|(id, j)| (j.since, *id))
            .collect();
        if active.len() > MAX_ACTIVE_JOBS {
            active.sort();
            for (_, id) in &active[..active.len() - MAX_ACTIVE_JOBS] {
                self.jobs.remove(id);
            }
        }
    }

    async fn on_tick(&mut self) -> Result<()> {
        let now = Instant::now();
        let mut expired = Vec::new();
        for (id, j) in &self.jobs {
            match j.state {
                JobState::WaitingToken | JobState::Declaring { .. }
                    if now.duration_since(j.since) > self.cfg.declare_timeout =>
                {
                    expired.push((*id, JobStage::Declare))
                }
                JobState::Setting { .. }
                    if now.duration_since(j.since) > self.cfg.custom_job_timeout =>
                {
                    expired.push((*id, JobStage::CustomJob))
                }
                _ => {}
            }
        }
        for (id, stage) in expired {
            self.fail_job(id, stage, "timeout").await;
        }
        let old: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, p)| now.duration_since(p.at) > self.cfg.share_ack_timeout)
            .map(|(mono, _)| *mono)
            .collect();
        if !old.is_empty() {
            let shares = old
                .into_iter()
                .map(|mono| (self.pending.remove(&mono).expect("listed").tag, mono as u32))
                .collect();
            self.emit(Event::SharesUnconfirmed { shares }).await;
        }
        let max_age = self.cfg.token_max_age;
        let before = self.tokens.len();
        self.tokens.retain(|t| now.duration_since(t.at) <= max_age);
        // A token request the JDS never answered frees its slot after a while.
        let reply = self.cfg.reply_timeout;
        self.token_reqs
            .retain(|_, at| now.duration_since(*at) <= reply);
        if self.tokens.len() != before
            || self.tokens.len() + self.token_reqs.len() < self.cfg.token_pool.max(1)
        {
            self.refill().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx(n: usize) -> TemplateTx {
        TemplateTx {
            txid: [n as u8; 32],
            wtxid: [n as u8; 32],
            data: vec![n as u8; n],
        }
    }

    #[test]
    fn missing_transactions_are_sized_first_and_named_once() {
        let txs = vec![tx(10), tx(20), tx(400_000)];
        assert_eq!(
            missing_txs(&txs, [1, 0]).unwrap(),
            vec![txs[1].data.clone(), txs[0].data.clone()]
        );
        assert_eq!(missing_txs(&txs, [3]), Err("bad-missing-tx-position"));
        // The same position twice, as a JDS out to exhaust the hub would ask.
        assert_eq!(missing_txs(&txs, [2, 2]), Err("bad-missing-tx-position"));
        assert_eq!(
            missing_txs(&txs, std::iter::repeat_n(2, 65_535)),
            Err("bad-missing-tx-position")
        );
        // More than one frame holds, refused before it is copied.
        let big: Vec<TemplateTx> = (0..50).map(|_| tx(400_000)).collect();
        assert_eq!(missing_txs(&big, 0..50u16), Err("missing-txs-too-large"));
        assert_eq!(missing_txs(&big, 0..41u16).unwrap().len(), 41);
    }

    /// P-M7: Monotonic `u64` pending keys + `unwrap_seq` must preserve exact
    /// cumulative acknowledgement, single-share rejection, and non-eviction of
    /// newer wrapped shares across `u32::MAX - 2 .. 2`.
    #[test]
    fn p_m7_sv2_pending_sequence_wraparound_preserves_order_and_pruning() {
        let mut next_seq: u64 = u64::from(u32::MAX - 2);
        let mut pending: BTreeMap<u64, Pending> = BTreeMap::new();
        let mut sent = Vec::new();
        for tag in 10..16u64 {
            let mono = next_seq;
            next_seq += 1;
            let wire = mono as u32;
            pending.insert(
                mono,
                Pending {
                    tag,
                    at: Instant::now(),
                },
            );
            sent.push((tag, mono, wire));
        }
        // Wire sequence numbers wrapped cleanly: MAX-2, MAX-1, MAX, 0, 1, 2.
        assert_eq!(
            sent.iter().map(|s| s.2).collect::<Vec<_>>(),
            vec![u32::MAX - 2, u32::MAX - 1, u32::MAX, 0, 1, 2]
        );
        let latest = next_seq - 1;

        // 1. Reject share at wire `u32::MAX - 1` (tag 11).
        let rej_mono = unwrap_seq(latest, u32::MAX - 1).expect("known seq");
        assert_eq!(pending.remove(&rej_mono).unwrap().tag, 11);

        // 2. Cumulative ack at wire `u32::MAX`: must accept MAX-2 (tag 10) and
        //    MAX (tag 12) ONLY — MUST NOT touch wrapped shares 0, 1, 2!
        let ack1_mono = unwrap_seq(latest, u32::MAX).expect("valid ack");
        let mut batch1 = Vec::new();
        while let Some((&mono, _)) = pending.first_key_value() {
            if mono > ack1_mono {
                break;
            }
            let p = pending.remove(&mono).unwrap();
            batch1.push((p.tag, mono as u32));
        }
        assert_eq!(batch1, vec![(10, u32::MAX - 2), (12, u32::MAX)]);
        assert_eq!(
            pending.len(),
            3,
            "wrapped shares 0, 1, 2 must remain pending"
        );

        // 3. Cumulative ack at wire `0`: must accept 0 (tag 13) and leave 1, 2.
        let ack2_mono = unwrap_seq(latest, 0).expect("valid wrapped ack");
        let mut batch2 = Vec::new();
        while let Some((&mono, _)) = pending.first_key_value() {
            if mono > ack2_mono {
                break;
            }
            let p = pending.remove(&mono).unwrap();
            batch2.push((p.tag, mono as u32));
        }
        assert_eq!(batch2, vec![(13, 0)]);
        assert_eq!(
            pending.values().map(|p| p.tag).collect::<Vec<_>>(),
            vec![14, 15]
        );

        // 4. Bogus future ack (wire 10, ahead of latest wire 2) must be ignored.
        assert_eq!(unwrap_seq(latest, 10), None);
    }
}
