//! Native downstream Stratum V2 Noise ingress listener (`[[stratum]] protocol = "sv2"`).
//!
//! A connection is a Noise NX responder stream (ephemeral static key per
//! connection certified by the hub's `[identity] sv2_authority_key_file` for
//! 3,600 s, 10 s handshake timeout, 2 KiB inbound frame cap checked before
//! allocating payload buffers) driving a pure protocol state machine
//! ([`Conn::on_message`]) over [`EngineView`].
//!
//! Each open mining channel (Standard or Extended) owns its own [`Session`]
//! (recycled 16-bit [`En1Slot`], `btcagent` [`Registration`], vardiff, header-
//! space difficulty pinning, and [`crate::split::Router`]), sharing the same
//! [`ShareBatcher`] and engine validation/receipt/block-submission pipeline as
//! Stratum V1 ([`crate::stratum`]).

use crate::accounts::{self, AccountGuard, AccountSignal};
use crate::config::{HubConfig, StratumCfg, Sv2AuthorityKey};
use crate::engine::{Accepted, JobNotify, SubmitError, Username, VERSION_ROLLING_MASK};
use crate::split::{self, Serves, Split, ALL_BPS};
use crate::stratum::RouteEvent;
use crate::stratum::{
    changed, evicted, get_or_spawn_batcher, is_urgent_share_at, Admission, Admitted, En1Slot,
    Every, Feeds, NotifyDecision, PendingSubmit, Registration, Session, ShareBatcher,
    WRITE_TIMEOUT,
};
use crate::SharedEngine;
use hubledger::btc::{self, EXTRANONCE2_SIZE};
use hubledger::hash::Hash32;
use hubledger::target::{difficulty_from_target, normalize, target_from_difficulty, U256};
use hubledger::types::Path;
use hubledger::Key32;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sv2_link::common_messages_sv2::{
    Protocol, SetupConnectionErrorOwned, SetupConnectionOwned, SetupConnectionSuccess,
};
use sv2_link::mining_sv2::{
    CloseChannelOwned, NewExtendedMiningJobOwned, NewMiningJobOwned,
    OpenExtendedMiningChannelOwned, OpenExtendedMiningChannelSuccessOwned,
    OpenMiningChannelErrorOwned, OpenStandardMiningChannelOwned,
    OpenStandardMiningChannelSuccessOwned, SetNewPrevHashOwned, SetTargetOwned,
    SubmitSharesErrorOwned, SubmitSharesExtendedOwned, SubmitSharesStandardOwned,
    SubmitSharesSuccessOwned, UpdateChannelErrorOwned, UpdateChannelOwned,
};
use sv2_link::msg::{
    self, MINING_FLAG_REQUIRES_STANDARD_JOBS, MINING_FLAG_REQUIRES_VERSION_ROLLING,
    MINING_SUCCESS_FLAG_REQUIRES_FIXED_VERSION, PROTOCOL_VERSION,
};
use sv2_link::noise::{self, NoiseReader, NoiseWriter};
use sv2_link::noise_sv2::Responder;
use sv2_link::parsers_sv2::{AnyMessageOwned, CommonMessagesOwned, MiningOwned};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

/// Noise certificate lifetime per connection (matches SRI `pool_sv2`).
const CERT_VALIDITY: Duration = Duration::from_secs(3_600);

/// Maximum time allowed for the Noise NX handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Hard upper bound on channels per SV2 connection (also bounded by the
/// listener-wide `max_sessions` and per-IP `max_sessions_per_ip` budgets).
pub const MAX_CHANNELS_PER_CONN: usize = 256;
/// Maximum asynchronous Arrangement-2 account channel opens in flight per SV2
/// connection so one slow pool open never stalls sibling channels (`M7`).
pub const MAX_INFLIGHT_ACCOUNT_OPENS: usize = 4;

/// Disconnect after this many protocol violations (pre-setup messages,
/// unknown channel IDs on `CloseChannel`/`UpdateChannel`, or unhandled message
/// types). Normal open/capacity/identity refusals do not increment this counter.
pub const MAX_UNHANDLED: u32 = 16;

/// Flush `SubmitSharesSuccess` immediately once this many shares are batched.
const ACK_BATCH_MAX: u32 = 16;

/// Maximum time an accepted share waits for a batched `SubmitSharesSuccess`.
const ACK_FLUSH_INTERVAL: Duration = Duration::from_millis(50);

/// Maximum byte length of `user_identity` (SV2 `STR0_255`).
const MAX_USER_IDENTITY_LEN: usize = 255;

/// Maximum byte length of the `?options` suffix in `user_identity`.
const MAX_OPTIONS_LEN: usize = 128;

/// Allowed `SetupConnection.flags` for Mining Protocol (`REQUIRES_STANDARD_JOBS | REQUIRES_VERSION_ROLLING`).
const ALLOWED_MINING_FLAGS: u32 =
    MINING_FLAG_REQUIRES_STANDARD_JOBS | MINING_FLAG_REQUIRES_VERSION_ROLLING;

/// Maximum plaintext payload bytes accepted from a downstream mining client.
/// All valid client-to-server Common/Mining messages fit well under 2 KiB
/// (`SetupConnection` max ~1.3 KiB; `Open*`/`Submit*`/`Update`/`Close` < 300 B).
pub const MAX_DOWNSTREAM_PAYLOAD: usize = 2_048;

/// Bounded queue between the dedicated Noise reader task and the session loop
/// (`16 * 2 KiB = 32 KiB` max buffered inbound bytes per connection).
const READER_CHAN_CAP: usize = 16;

/// Per-connection token bucket governing `Open*MiningChannel` requests.
/// Sized so a 256-channel `translator_sv2` proxy absorbs startup bursts and
/// refills at 16 opens/s without disconnecting healthy channels.
const OPEN_BURST: f64 = 64.0;
const OPEN_REFILL_PER_SEC: f64 = 16.0;

/// Minimum interval between accepted `UpdateChannel` messages on a single channel.
const UPDATE_COOLDOWN: Duration = Duration::from_secs(5);

struct TokenBucket {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(now: Instant) -> Self {
        Self {
            tokens: OPEN_BURST,
            last: now,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * OPEN_REFILL_PER_SEC).min(OPEN_BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Parse SV2 `user_identity = <address | npub | alias>[.<worker>][?<options>]`.
///
/// Splits at the first `'?'`: the prefix goes to `Engine::resolve_username`,
/// the suffix (at most 128 bytes, forbidding further `'?'`, defaulting to `"x"`
/// when omitted) goes to [`split::parse_password`].
pub fn parse_user_identity(raw: &str) -> Result<(&str, &str), &'static str> {
    if raw.is_empty() || raw.len() > MAX_USER_IDENTITY_LEN {
        return Err("user_identity must be 1 to 255 bytes");
    }
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err("user_identity contains control characters");
    }
    match raw.split_once('?') {
        Some((user, opts)) => {
            if user.is_empty() {
                return Err("empty username before '?'");
            }
            if opts.contains('?') {
                return Err("user_identity may contain at most one '?'");
            }
            if opts.len() > MAX_OPTIONS_LEN {
                return Err("routing options exceed 128 bytes");
            }
            Ok((user, opts))
        }
        None => Ok((raw, "x")),
    }
}

/// Small trait the pure SV2 state machine calls into; implemented by
/// [`SharedEngine`] in production and by a stub in unit/fuzz tests.
pub(crate) trait EngineView {
    fn default_split(&self) -> Split;
    fn auto_available(&self) -> bool;
    fn resolve_username(&self, user: &str) -> Result<Username, String>;
    fn split_bps(&self, split: Split) -> u16;
    fn upstream_routes_federation(&self) -> bool;
    /// Why the worker may not mine the hub's own upstream path (B11).
    fn operator_refusal(&self, _miner: &Key32, _peer: IpAddr, _split: Split) -> Option<String> {
        None
    }
    fn account_routes_federation(&self, _account_id: &Key32) -> bool {
        false
    }
    fn admit(&self, _s: &Session, _ip: IpAddr, _miner: Key32, _cfg: &StratumCfg) -> Option<f64> {
        Some(0.0)
    }
    fn dispatch(
        &self,
        s: &mut Session,
        event: RouteEvent,
        cfg: &StratumCfg,
    ) -> (u16, Option<split::Send>) {
        let (bps, work) = route_channel(s, s.serves, self);
        let send = event.apply(&mut s.router, bps, work);
        if let Some(job) = &send {
            s.set_job_bounds(job, cfg);
        }
        (bps, send)
    }
    fn note_route(
        &self,
        session_id: u32,
        workers: &[(Key32, String)],
        split: Split,
        bps: u16,
        path: Path,
        switched: bool,
    );
    #[allow(clippy::too_many_arguments)]
    fn note_route_with_account(
        &self,
        session_id: u32,
        workers: &[(Key32, String)],
        split: Split,
        bps: u16,
        path: Path,
        switched: bool,
        _account: Option<Key32>,
    ) {
        self.note_route(session_id, workers, split, bps, path, switched);
    }
    fn end_route(&self, session_id: u32, workers: &[(Key32, String)]);
    fn register_downstream_session(&self, sid: u16) -> Option<Registration>;
    fn take_en1_slot(&self, needs_u16: bool) -> En1Slot {
        En1Slot::take_for(needs_u16)
    }
}

impl EngineView for SharedEngine {
    fn default_split(&self) -> Split {
        self.lock().unwrap().default_split()
    }

    fn auto_available(&self) -> bool {
        self.lock().unwrap().auto_available()
    }

    fn resolve_username(&self, user: &str) -> Result<Username, String> {
        self.lock().unwrap().resolve_username(user)
    }

    fn split_bps(&self, split: Split) -> u16 {
        self.lock().unwrap().split_bps(split)
    }

    fn upstream_routes_federation(&self) -> bool {
        self.lock().unwrap().upstream_routes_federation()
    }

    fn operator_refusal(&self, miner: &Key32, peer: IpAddr, split: Split) -> Option<String> {
        self.lock().unwrap().operator_refusal(miner, peer, split)
    }

    fn account_routes_federation(&self, account_id: &Key32) -> bool {
        self.lock().unwrap().account_routes_federation(account_id)
    }

    fn admit(&self, s: &Session, ip: IpAddr, miner: Key32, cfg: &StratumCfg) -> Option<f64> {
        self.lock().unwrap().open_worker(
            s.id(),
            ip,
            miner,
            s.split?,
            s.account_id,
            cfg.vardiff_target_secs,
            cfg.path == "split",
        )
    }
    fn dispatch(
        &self,
        s: &mut Session,
        event: RouteEvent,
        cfg: &StratumCfg,
    ) -> (u16, Option<split::Send>) {
        s.dispatch(self, event, cfg)
    }
    fn note_route(
        &self,
        session_id: u32,
        workers: &[(Key32, String)],
        split: Split,
        bps: u16,
        path: Path,
        switched: bool,
    ) {
        self.lock()
            .unwrap()
            .note_route(session_id, workers, split, bps, path, switched);
    }

    fn note_route_with_account(
        &self,
        session_id: u32,
        workers: &[(Key32, String)],
        split: Split,
        bps: u16,
        path: Path,
        switched: bool,
        account: Option<Key32>,
    ) {
        self.lock()
            .unwrap()
            .note_route_with_account(session_id, workers, split, bps, path, switched, account);
    }

    fn end_route(&self, session_id: u32, workers: &[(Key32, String)]) {
        self.lock().unwrap().end_route(session_id, workers);
    }

    fn register_downstream_session(&self, sid: u16) -> Option<Registration> {
        self.lock().unwrap().downstream_session_opened(sid);
        Some(Registration::new(self.clone(), sid))
    }
}

/// Share submission emitted by [`Conn::on_message`] for the async batcher.
pub(crate) struct ShareWork {
    pub(crate) channel_id: u32,
    pub(crate) sequence_number: u32,
    pub(crate) credited_diff: f64,
    pub(crate) pending: PendingSubmit,
}

/// Output actions produced by the pure SV2 state machine.
pub(crate) enum Out {
    Send(AnyMessageOwned),
    SubmitShare(ShareWork),
    Close(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChannelKind {
    Standard,
    Extended,
}

#[derive(Default)]
struct AckBatch {
    last_seq: u32,
    count: u32,
    shares_sum: u64,
    first_at: Option<Instant>,
}

impl AckBatch {
    fn push(&mut self, seq: u32, diff: f64) -> Option<SubmitSharesSuccessOwned> {
        self.last_seq = seq;
        self.count = self.count.saturating_add(1);
        let work = if diff.is_finite() && diff >= 1.0 {
            diff.round().min(u64::MAX as f64) as u64
        } else {
            1
        };
        self.shares_sum = self.shares_sum.saturating_add(work);
        if self.first_at.is_none() {
            self.first_at = Some(Instant::now());
        }
        None
    }

    fn take(&mut self, channel_id: u32) -> Option<SubmitSharesSuccessOwned> {
        if self.count == 0 {
            return None;
        }
        let msg = SubmitSharesSuccessOwned {
            channel_id,
            last_sequence_number: self.last_seq,
            new_submits_accepted_count: self.count,
            new_shares_sum: self.shares_sum,
        };
        *self = AckBatch::default();
        Some(msg)
    }
}

struct Channel {
    channel_id: u32,
    kind: ChannelKind,
    who: Username,
    session: Session,
    ack: AckBatch,
    /// When the last `UpdateChannel` was processed on this channel (per-channel
    /// cooldown to prevent job/diff churn without affecting other channels).
    last_update: Option<Instant>,
    /// True once `UpdateChannel` raises difficulty; cleared when the channel
    /// submits a valid accepted share. Suppresses `Conn::heard` refresh during
    /// idle vardiff halvings so a client cannot keep an idle connection alive
    /// forever via repeated difficulty raises.
    client_raised: bool,
    /// Per-channel Arrangement 2 feed/status forwarder task (aborted on close).
    account_forwarder: Option<AbortOnDrop>,
}

struct AccountOpenRequest {
    request_id: u32,
    kind: ChannelKind,
    raw_identity: String,
    nominal_hash_rate: f32,
    max_target: Hash32,
    min_extranonce_size: u16,
    who: Username,
    pool_user: String,
}

enum AccountEvent {
    Opened {
        req: Box<AccountOpenRequest>,
        res: std::result::Result<Box<accounts::AccountAcquire>, String>,
    },
    Job(u32, Option<Arc<JobNotify>>),
    Reroute(u32),
    Refused(u32, String),
}

/// Pure SV2 connection state machine.
pub(crate) struct Conn {
    cfg: StratumCfg,
    serves: Serves,
    max_channels: usize,
    setup_done: bool,
    setup_flags: u32,
    fixed_version: bool,
    closed: bool,
    unhandled: u32,
    next_channel_id: u32,
    channels: HashMap<u32, Channel>,
    latest: [Option<Arc<JobNotify>>; 2],
    opened: Instant,
    heard: Instant,
    open_bucket: TokenBucket,
    slot: Option<Admitted>,
    /// Where it comes from: miners are suspended by address too (B11).
    peer: Option<IpAddr>,
}

impl Conn {
    pub(crate) fn new(cfg: StratumCfg, slot: Option<Admitted>) -> Self {
        let serves = HubConfig::serves(&cfg);
        let max_channels = if cfg.max_workers_per_session == 0 {
            MAX_CHANNELS_PER_CONN
        } else {
            (cfg.max_workers_per_session as usize).min(MAX_CHANNELS_PER_CONN)
        };
        let now = Instant::now();
        Self {
            cfg,
            serves,
            max_channels,
            setup_done: false,
            setup_flags: 0,
            fixed_version: false,
            closed: false,
            unhandled: 0,
            next_channel_id: 1,
            channels: HashMap::new(),
            latest: [None, None],
            opened: now,
            heard: now,
            open_bucket: TokenBucket::new(now),
            slot,
            peer: None,
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed
    }

    pub(crate) fn record_initial_job(&mut self, path: Path, job: Arc<JobNotify>) {
        self.latest[path.byte() as usize] = Some(job);
    }

    fn alloc_channel_id(&mut self) -> u32 {
        loop {
            let id = self.next_channel_id;
            self.next_channel_id = self.next_channel_id.wrapping_add(1);
            if self.next_channel_id == 0 {
                self.next_channel_id = 1;
            }
            if !self.channels.contains_key(&id) {
                return id;
            }
        }
    }

    fn note_unhandled(&mut self) -> Vec<Out> {
        self.unhandled = self.unhandled.saturating_add(1);
        if self.unhandled >= MAX_UNHANDLED {
            self.closed = true;
            return vec![Out::Close("too many unhandled SV2 messages")];
        }
        Vec::new()
    }

    /// True when `job` supports the full BIP-320 general-purpose version-rolling mask.
    fn job_supports_full_version_rolling(job: &JobNotify) -> bool {
        let mask = job.version_mask.unwrap_or(VERSION_ROLLING_MASK);
        (mask & VERSION_ROLLING_MASK) == VERSION_ROLLING_MASK
    }

    /// True when every currently-known job on paths served by this listener
    /// supports the full BIP-320 general-purpose version-rolling mask.
    fn full_version_rolling_available(&self) -> bool {
        for path in [Path::Federation, Path::Upstream] {
            if !self.serves.has(path) {
                continue;
            }
            if let Some(job) = &self.latest[path.byte() as usize] {
                if !Self::job_supports_full_version_rolling(job) {
                    return false;
                }
            }
        }
        true
    }

    /// True when a Standard SV2 channel on a connection that did NOT negotiate
    /// `REQUIRES_FIXED_VERSION` cannot safely mine `job` because `NewMiningJob`
    /// has no per-job version-rolling bit to communicate a narrower mask (P-M6).
    fn standard_mask_incompatible(fixed_version: bool, kind: ChannelKind, job: &JobNotify) -> bool {
        kind == ChannelKind::Standard
            && !fixed_version
            && !Self::job_supports_full_version_rolling(job)
    }

    /// Close a Standard channel (and optionally the connection so the miner
    /// reconnects and negotiates `REQUIRES_FIXED_VERSION`) when a narrower
    /// upstream SV1 version mask arrives mid-connection.
    fn close_standard_for_narrow_mask(
        &mut self,
        channel_id: u32,
        close_conn: bool,
        eng: &dyn EngineView,
    ) -> Vec<Out> {
        let mut out = Vec::new();
        if let Some(mut ch) = self.channels.remove(&channel_id) {
            if let Some(ack) = ch.ack.take(ch.channel_id) {
                out.push(Out::Send(msg::mining(MiningOwned::SubmitSharesSuccess(
                    ack,
                ))));
            }
            let workers = [(ch.who.miner, ch.who.worker.clone())];
            eng.end_route(ch.session.id(), &workers);
            if !self.channels.is_empty() {
                if let Some(slot) = &self.slot {
                    slot.remove_channel();
                }
            }
            drop(ch);
            out.push(Out::Send(msg::mining(MiningOwned::CloseChannel(
                CloseChannelOwned {
                    channel_id,
                    reason_code: s255("version-rolling-not-allowed"),
                },
            ))));
        }
        if close_conn {
            self.closed = true;
            out.push(Out::Close(
                "upstream version-rolling mask narrowed; reconnect for fixed-version negotiation",
            ));
        }
        out
    }

    /// Process one inbound SV2 message. Returns no actions once closed.
    pub(crate) fn on_message(&mut self, m: AnyMessageOwned, eng: &dyn EngineView) -> Vec<Out> {
        if self.closed {
            return Vec::new();
        }
        if !self.setup_done {
            return match m {
                AnyMessageOwned::Common(CommonMessagesOwned::SetupConnection(s)) => {
                    self.on_setup(s)
                }
                _ => self.note_unhandled(),
            };
        }
        match m {
            AnyMessageOwned::Mining(MiningOwned::OpenStandardMiningChannel(o)) => {
                self.on_open_standard(o, eng)
            }
            AnyMessageOwned::Mining(MiningOwned::OpenExtendedMiningChannel(o)) => {
                self.on_open_extended(o, eng)
            }
            AnyMessageOwned::Mining(MiningOwned::SubmitSharesStandard(s)) => {
                self.on_submit_standard(s)
            }
            AnyMessageOwned::Mining(MiningOwned::SubmitSharesExtended(s)) => {
                self.on_submit_extended(s)
            }
            AnyMessageOwned::Mining(MiningOwned::UpdateChannel(u)) => self.on_update_channel(u),
            AnyMessageOwned::Mining(MiningOwned::CloseChannel(c)) => self.on_close_channel(c, eng),
            _ => self.note_unhandled(),
        }
    }

    fn on_setup(&mut self, s: SetupConnectionOwned) -> Vec<Out> {
        let refuse = |this: &mut Self, flags: u32, code: &str| {
            this.closed = true;
            vec![
                Out::Send(msg::common(SetupConnectionErrorOwned {
                    flags,
                    error_code: s255(code),
                })),
                Out::Close("SetupConnection refused"),
            ]
        };
        if s.protocol != Protocol::MiningProtocol {
            return refuse(self, 0, "unsupported-protocol");
        }
        if !(s.min_version..=s.max_version).contains(&PROTOCOL_VERSION) {
            return refuse(self, 0, "protocol-version-mismatch");
        }
        let bad_flags = s.flags & !ALLOWED_MINING_FLAGS;
        if bad_flags != 0 {
            return refuse(self, bad_flags, "unsupported-feature-flags");
        }
        let full_vr = self.full_version_rolling_available();
        if (s.flags & MINING_FLAG_REQUIRES_VERSION_ROLLING) != 0 && !full_vr {
            return refuse(
                self,
                MINING_FLAG_REQUIRES_VERSION_ROLLING,
                "unsupported-feature-flags",
            );
        }
        self.setup_done = true;
        self.setup_flags = s.flags;
        self.fixed_version = !full_vr;
        let success_flags = if self.fixed_version {
            MINING_SUCCESS_FLAG_REQUIRES_FIXED_VERSION
        } else {
            0
        };
        vec![Out::Send(msg::common(SetupConnectionSuccess {
            used_version: PROTOCOL_VERSION,
            flags: success_flags,
        }))]
    }

    fn on_open_standard(
        &mut self,
        o: OpenStandardMiningChannelOwned,
        eng: &dyn EngineView,
    ) -> Vec<Out> {
        let ident = msg::text(&o.user_identity);
        let max_target = msg::hash(&o.max_target);
        self.open_channel(
            ChannelKind::Standard,
            o.request_id,
            &ident,
            o.nominal_hash_rate,
            max_target,
            0,
            eng,
        )
    }

    fn on_open_extended(
        &mut self,
        o: OpenExtendedMiningChannelOwned,
        eng: &dyn EngineView,
    ) -> Vec<Out> {
        let ident = msg::text(&o.user_identity);
        let max_target = msg::hash(&o.max_target);
        self.open_channel(
            ChannelKind::Extended,
            o.request_id,
            &ident,
            o.nominal_hash_rate,
            max_target,
            o.min_extranonce_size,
            eng,
        )
    }

    /// Inspect an inbound message before [`Conn::on_message`]: if it is an
    /// `Open*MiningChannel` requesting an Arrangement 2 `upstream=<pool_user>`,
    /// validate all synchronous prerequisites and return `Some(Ok(req))` so the
    /// async session loop can acquire the account link off-lock before opening
    /// the channel. Returns `None` for all non-account messages.
    fn precheck_account_open(
        &mut self,
        m: &AnyMessageOwned,
        eng: &dyn EngineView,
    ) -> Option<Result<AccountOpenRequest, Vec<Out>>> {
        if self.closed || !self.setup_done {
            return None;
        }
        let (kind, request_id, raw_identity, nominal_hash_rate, max_target, min_extranonce_size) =
            match m {
                AnyMessageOwned::Mining(MiningOwned::OpenStandardMiningChannel(o)) => (
                    ChannelKind::Standard,
                    o.request_id,
                    msg::text(&o.user_identity),
                    o.nominal_hash_rate,
                    msg::hash(&o.max_target),
                    0u16,
                ),
                AnyMessageOwned::Mining(MiningOwned::OpenExtendedMiningChannel(o)) => (
                    ChannelKind::Extended,
                    o.request_id,
                    msg::text(&o.user_identity),
                    o.nominal_hash_rate,
                    msg::hash(&o.max_target),
                    o.min_extranonce_size,
                ),
                _ => return None,
            };
        let (user, opts) = parse_user_identity(&raw_identity).ok()?;
        let route = split::parse_password(opts, self.serves, eng.default_split()).ok()?;
        let pool_user = route.account?;

        if !self.open_bucket.take(Instant::now()) {
            return Some(Err(vec![open_error(request_id, "rate-limit-exceeded")]));
        }
        if kind == ChannelKind::Extended && min_extranonce_size as usize > EXTRANONCE2_SIZE {
            return Some(Err(vec![open_error(
                request_id,
                "min-extranonce-size-too-large",
            )]));
        }
        if !nominal_hash_rate.is_finite() || nominal_hash_rate < 0.0 {
            return Some(Err(vec![open_error(
                request_id,
                "invalid-nominal-hashrate",
            )]));
        }
        if U256::from_little_endian(&max_target).is_zero() {
            return Some(Err(vec![open_error(request_id, "max-target-out-of-range")]));
        }
        if self.channels.len() >= self.max_channels {
            return Some(Err(vec![open_error(
                request_id,
                "channel-capacity-exhausted",
            )]));
        }
        if route.split == Split::Auto && self.serves == Serves::Both && !eng.auto_available() {
            return Some(Err(vec![open_error(request_id, "invalid-user-identity")]));
        }
        let who = match eng.resolve_username(user) {
            Ok(u) => u,
            Err(_) => return Some(Err(vec![open_error(request_id, "invalid-user-identity")])),
        };
        Some(Ok(AccountOpenRequest {
            request_id,
            kind,
            raw_identity,
            nominal_hash_rate,
            max_target,
            min_extranonce_size,
            who,
            pool_user,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn open_channel(
        &mut self,
        kind: ChannelKind,
        request_id: u32,
        raw_identity: &str,
        nominal_hash_rate: f32,
        max_target: Hash32,
        min_extranonce_size: u16,
        eng: &dyn EngineView,
    ) -> Vec<Out> {
        self.open_channel_inner(
            kind,
            request_id,
            raw_identity,
            nominal_hash_rate,
            max_target,
            min_extranonce_size,
            eng,
            true,
            None,
        )
        .1
    }

    fn open_channel_with_account(
        &mut self,
        req: AccountOpenRequest,
        eng: &dyn EngineView,
        account_id: Key32,
        guard: AccountGuard,
        initial_job: Option<Arc<JobNotify>>,
    ) -> (Option<u32>, Vec<Out>) {
        self.open_channel_inner(
            req.kind,
            req.request_id,
            &req.raw_identity,
            req.nominal_hash_rate,
            req.max_target,
            req.min_extranonce_size,
            eng,
            false,
            Some((req.pool_user, account_id, guard, initial_job)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_channel_inner(
        &mut self,
        kind: ChannelKind,
        request_id: u32,
        raw_identity: &str,
        nominal_hash_rate: f32,
        max_target: Hash32,
        min_extranonce_size: u16,
        eng: &dyn EngineView,
        check_bucket: bool,
        account_info: Option<(String, Key32, AccountGuard, Option<Arc<JobNotify>>)>,
    ) -> (Option<u32>, Vec<Out>) {
        if check_bucket && !self.open_bucket.take(Instant::now()) {
            return (None, vec![open_error(request_id, "rate-limit-exceeded")]);
        }
        if kind == ChannelKind::Extended && min_extranonce_size as usize > EXTRANONCE2_SIZE {
            return (
                None,
                vec![open_error(request_id, "min-extranonce-size-too-large")],
            );
        }
        if !nominal_hash_rate.is_finite() || nominal_hash_rate < 0.0 {
            return (
                None,
                vec![open_error(request_id, "invalid-nominal-hashrate")],
            );
        }
        let max_target_u256 = U256::from_little_endian(&max_target);
        if max_target_u256.is_zero() {
            return (
                None,
                vec![open_error(request_id, "max-target-out-of-range")],
            );
        }
        if self.channels.len() >= self.max_channels {
            return (
                None,
                vec![open_error(request_id, "channel-capacity-exhausted")],
            );
        }
        let (user, opts) = match parse_user_identity(raw_identity) {
            Ok(x) => x,
            Err(_) => return (None, vec![open_error(request_id, "invalid-user-identity")]),
        };
        let route = match split::parse_password(opts, self.serves, eng.default_split()) {
            Ok(r) => r,
            Err(_) => return (None, vec![open_error(request_id, "invalid-user-identity")]),
        };
        if route.account.is_some() && account_info.is_none() {
            return (None, vec![open_error(request_id, "invalid-user-identity")]);
        }
        let split = route.split;
        if split == Split::Auto && self.serves == Serves::Both && !eng.auto_available() {
            return (None, vec![open_error(request_id, "invalid-user-identity")]);
        }
        let who = match eng.resolve_username(user) {
            Ok(u) => u,
            Err(_) => return (None, vec![open_error(request_id, "invalid-user-identity")]),
        };

        let is_account = account_info.is_some();
        if let (false, true, Some(peer)) = (is_account, self.serves.has(Path::Upstream), self.peer)
        {
            if let Some(why) = eng.operator_refusal(&who.miner, peer, split) {
                tracing::info!(%peer, "upstream channel refused: {why}");
                return (
                    None,
                    vec![open_error(request_id, "upstream-needs-own-pool-account")],
                );
            }
        }
        let needs_u16 = self.serves.has(Path::Upstream) && !is_account;
        let en1_slot = eng.take_en1_slot(needs_u16);
        if needs_u16 && en1_slot.sid().is_none() {
            drop(en1_slot);
            return (
                None,
                vec![open_error(request_id, "channel-capacity-exhausted")],
            );
        }
        // Exempt each connection's first open channel from the shared
        // extra-channel budget because the connection itself occupies an
        // Admission session slot and participates in idle eviction.
        if !self.channels.is_empty() {
            if let Some(a) = &self.slot {
                if !a.add_channel() {
                    drop(en1_slot);
                    return (
                        None,
                        vec![open_error(request_id, "channel-capacity-exhausted")],
                    );
                }
            }
        }

        let mut session = Session::new(en1_slot.en1, &self.cfg);
        session.en1_slot = Some(en1_slot);
        session.version_mask = if self.fixed_version {
            0
        } else {
            VERSION_ROLLING_MASK
        };
        session.split = Some(split);
        session.bps = eng.split_bps(split);

        let max_target_diff = difficulty_from_target(max_target_u256);
        if max_target_diff.is_finite() && max_target_diff > 0.0 {
            session.client_min_diff = max_target_diff;
        }
        let initial_want = if nominal_hash_rate > 0.0 {
            hashrate_to_diff(nominal_hash_rate, self.cfg.vardiff_target_secs)
        } else {
            session.diff
        };
        session.apply_diff_hint(initial_want, &self.cfg);

        if let Some(job) = &self.latest[Path::Federation.byte() as usize] {
            session.router.record(Path::Federation, job.clone());
        }
        if let Some((pool_user, account_id, guard, initial_acct_job)) = account_info {
            session.account_user = Some(pool_user);
            session.account_id = Some(account_id);
            session.account_guard = Some(guard);
            if let Some(job) = initial_acct_job {
                session.router.record(Path::Upstream, job);
            }
        } else {
            if let Some(job) = &self.latest[Path::Upstream.byte() as usize] {
                session.router.record(Path::Upstream, job.clone());
            }
            if self.serves.has(Path::Upstream) {
                if let Some(sid) = session.sid() {
                    session.registered = eng.register_downstream_session(sid);
                }
            }
        }

        if let Some(ip) = self.peer {
            let Some(floor) = eng.admit(&session, ip, who.miner, &self.cfg) else {
                if !self.channels.is_empty() {
                    if let Some(slot) = &self.slot {
                        slot.remove_channel();
                    }
                }
                return (None, vec![open_error(request_id, "conflicting-split")]);
            };
            session.diff = session.clamp(session.diff.max(floor), &self.cfg);
        }
        let (_, initial_send) = eng.dispatch(&mut session, RouteEvent::Start, &self.cfg);
        // P-M6: If this connection negotiated full version rolling (not
        // `REQUIRES_FIXED_VERSION`) and a Standard channel would mine a
        // narrower upstream SV1 mask, refuse opening it (and close the
        // connection when the listener's own feed narrowed) so the miner
        // reconnects and negotiates `REQUIRES_FIXED_VERSION`.
        if kind == ChannelKind::Standard
            && !self.fixed_version
            && ((!is_account && !self.full_version_rolling_available())
                || initial_send
                    .as_ref()
                    .is_some_and(|s| !Self::job_supports_full_version_rolling(&s.job)))
        {
            if !self.channels.is_empty() {
                if let Some(slot) = &self.slot {
                    slot.remove_channel();
                }
            }
            let workers = [(who.miner, who.worker.clone())];
            eng.end_route(session.id(), &workers);
            let mut out = vec![open_error(request_id, "version-rolling-not-allowed")];
            if !is_account && !self.full_version_rolling_available() {
                self.closed = true;
                out.push(Out::Close(
                    "upstream version-rolling mask narrowed; reconnect for fixed-version negotiation",
                ));
            }
            return (None, out);
        }
        if let Some(ref send) = initial_send {
            session.set_job_bounds(send, &self.cfg);
        }

        let initial_diff = session.diff;
        session.announced = Some(initial_diff);
        let target_bytes = diff_to_sv2_target(initial_diff);
        let channel_id = self.alloc_channel_id();

        let mut out = Vec::with_capacity(4);
        match kind {
            ChannelKind::Standard => {
                let mut prefix = Vec::with_capacity(8);
                prefix.extend_from_slice(&session.en1);
                prefix.extend_from_slice(&[0u8; EXTRANONCE2_SIZE]);
                out.push(Out::Send(msg::mining(
                    MiningOwned::OpenStandardMiningChannelSuccess(
                        OpenStandardMiningChannelSuccessOwned {
                            request_id,
                            channel_id,
                            target: msg::u256(&target_bytes),
                            extranonce_prefix: msg::b032(prefix).expect("8 <= 32"),
                            group_channel_id: 0,
                        },
                    ),
                )));
            }
            ChannelKind::Extended => {
                out.push(Out::Send(msg::mining(
                    MiningOwned::OpenExtendedMiningChannelSuccess(
                        OpenExtendedMiningChannelSuccessOwned {
                            request_id,
                            channel_id,
                            target: msg::u256(&target_bytes),
                            extranonce_size: EXTRANONCE2_SIZE as u16,
                            extranonce_prefix: msg::b032(session.en1.to_vec()).expect("4 <= 32"),
                            group_channel_id: 0,
                        },
                    ),
                )));
            }
        }

        if let Some(send) = initial_send {
            let workers = [(who.miner, who.worker.clone())];
            eng.note_route_with_account(
                session.id(),
                &workers,
                split,
                session.bps,
                send.path,
                false,
                session.account_id,
            );
            let dec = session.notify_decision(&send.job, send.clean);
            for m in render_sv2_job(channel_id, kind, &session.en1, session.version_mask, &dec) {
                out.push(Out::Send(m));
            }
        }

        self.channels.insert(
            channel_id,
            Channel {
                channel_id,
                kind,
                who,
                session,
                ack: AckBatch::default(),
                last_update: None,
                client_raised: false,
                account_forwarder: None,
            },
        );
        (Some(channel_id), out)
    }

    fn on_submit_standard(&mut self, s: SubmitSharesStandardOwned) -> Vec<Out> {
        self.prepare_share(
            s.channel_id,
            ChannelKind::Standard,
            s.sequence_number,
            s.job_id,
            s.nonce,
            s.ntime,
            s.version,
            vec![0u8; EXTRANONCE2_SIZE],
        )
    }

    fn on_submit_extended(&mut self, s: SubmitSharesExtendedOwned) -> Vec<Out> {
        let en2 = s.extranonce.as_ref().to_vec();
        if en2.len() != EXTRANONCE2_SIZE {
            return vec![share_error(
                s.channel_id,
                s.sequence_number,
                "bad-extranonce-size",
            )];
        }
        self.prepare_share(
            s.channel_id,
            ChannelKind::Extended,
            s.sequence_number,
            s.job_id,
            s.nonce,
            s.ntime,
            s.version,
            en2,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_share(
        &mut self,
        channel_id: u32,
        expected_kind: ChannelKind,
        sequence_number: u32,
        job_id: u32,
        nonce: u32,
        ntime: u32,
        version: u32,
        extranonce2: Vec<u8>,
    ) -> Vec<Out> {
        let Some(ch) = self.channels.get_mut(&channel_id) else {
            return vec![share_error(
                channel_id,
                sequence_number,
                "invalid-channel-id",
            )];
        };
        if ch.kind != expected_kind {
            return vec![share_error(
                channel_id,
                sequence_number,
                "invalid-channel-id",
            )];
        }

        let credited = ch.session.credit_sv2(job_id);
        let sent_notify = ch.session.sent_notify_sv2(job_id);
        let raw_mask = sent_notify.map_or(ch.session.version_mask, |(_, m)| m);
        // SV2 communicates only full BIP-320 rolling or fixed version (0), never
        // an arbitrary partial mask; enforce mask = 0 whenever the full BIP-320
        // mask is unavailable so server and client agree (P-M6).
        let mask = if (raw_mask & VERSION_ROLLING_MASK) != VERSION_ROLLING_MASK {
            0
        } else {
            raw_mask
        };

        if let Some((n, _)) = sent_notify {
            if let Ok(job_version) = u32::from_str_radix(&n.version, 16) {
                if (version & !mask) != (job_version & !mask) {
                    let mut out = Vec::with_capacity(2);
                    if let Some(ack) = ch.ack.take(channel_id) {
                        out.push(Out::Send(msg::mining(MiningOwned::SubmitSharesSuccess(
                            ack,
                        ))));
                    }
                    out.push(share_error(
                        channel_id,
                        sequence_number,
                        "version-rolling-not-allowed",
                    ));
                    return out;
                }
            }
        }

        let urgent = sent_notify.is_some_and(|(n, _)| {
            is_urgent_share_at(
                n,
                ch.session.job_ceiling(n),
                &ch.session.en1,
                &extranonce2,
                ntime,
                nonce,
                Some(version),
                mask,
            )
        });
        let sends_of = match credited {
            Some((job, _)) => ch.session.sends_of(job),
            None => format!("not among the {} ids it keeps", ch.session.sent_len()),
        };
        let credited_diff = credited.map_or(ch.session.diff, |(_, d)| d);
        let (dummy_tx, _) = oneshot::channel();
        let pending = PendingSubmit {
            who: ch.who.clone(),
            named_job_id: format!("sv2:{job_id}"),
            credited,
            sends_of,
            current_job_id: ch.session.router.sent().map(|n| n.job_id.clone()),
            current_path: ch.session.router.current().unwrap_or(Path::Federation),
            extranonce1: ch.session.en1.to_vec(),
            extranonce2,
            ntime,
            nonce,
            vbits: Some(version),
            version_mask: mask,
            urgent,
            reply: dummy_tx,
        };
        vec![Out::SubmitShare(ShareWork {
            channel_id,
            sequence_number,
            credited_diff,
            pending,
        })]
    }

    /// Feed a share batcher verdict back into the state machine.
    pub(crate) fn on_share_result(
        &mut self,
        channel_id: u32,
        sequence_number: u32,
        credited_diff: f64,
        res: Result<Accepted, SubmitError>,
    ) -> Vec<Out> {
        if self.closed {
            return Vec::new();
        }
        let Some(ch) = self.channels.get_mut(&channel_id) else {
            return Vec::new();
        };
        match res {
            Ok(_) => {
                ch.client_raised = false;
                self.heard = Instant::now();
                if let Some(slot) = &self.slot {
                    slot.shared();
                }
                let mut out = Vec::new();
                ch.ack.push(sequence_number, credited_diff);
                if ch.ack.count >= ACK_BATCH_MAX {
                    if let Some(ack) = ch.ack.take(channel_id) {
                        out.push(Out::Send(msg::mining(MiningOwned::SubmitSharesSuccess(
                            ack,
                        ))));
                    }
                }
                if let Some(dec) = ch.session.record_accepted_share(credited_diff, &self.cfg) {
                    for m in render_sv2_job(
                        channel_id,
                        ch.kind,
                        &ch.session.en1,
                        ch.session.version_mask,
                        &dec,
                    ) {
                        out.push(Out::Send(m));
                    }
                }
                out
            }
            Err(e) => {
                let mut out = Vec::with_capacity(2);
                if let Some(ack) = ch.ack.take(channel_id) {
                    out.push(Out::Send(msg::mining(MiningOwned::SubmitSharesSuccess(
                        ack,
                    ))));
                }
                out.push(share_error(
                    channel_id,
                    sequence_number,
                    submit_error_code(&e),
                ));
                out
            }
        }
    }

    fn on_update_channel(&mut self, u: UpdateChannelOwned) -> Vec<Out> {
        let Some(ch) = self.channels.get_mut(&u.channel_id) else {
            let mut out = vec![update_error(u.channel_id, "invalid-channel-id")];
            out.extend(self.note_unhandled());
            return out;
        };
        let now = Instant::now();
        if ch
            .last_update
            .is_some_and(|t| now.saturating_duration_since(t) < UPDATE_COOLDOWN)
        {
            return Vec::new();
        }
        ch.last_update = Some(now);
        if !u.nominal_hash_rate.is_finite() || u.nominal_hash_rate < 0.0 {
            return vec![update_error(u.channel_id, "invalid-nominal-hashrate")];
        }
        let max_target_u256 = U256::from_little_endian(&msg::hash(&u.maximum_target));
        if max_target_u256.is_zero() {
            return vec![update_error(u.channel_id, "max-target-out-of-range")];
        }
        let prev_diff = ch.session.diff;
        let max_target_diff = difficulty_from_target(max_target_u256);
        ch.session.client_min_diff = if max_target_diff.is_finite() && max_target_diff > 0.0 {
            max_target_diff
        } else {
            0.0
        };
        let want = if u.nominal_hash_rate > 0.0 {
            hashrate_to_diff(u.nominal_hash_rate, self.cfg.vardiff_target_secs)
        } else {
            ch.session.diff
        };
        let new_diff = ch.session.apply_diff_hint(want, &self.cfg);
        if new_diff > prev_diff {
            ch.client_raised = true;
        }
        if new_diff.to_bits() == prev_diff.to_bits() {
            // Clamped target unchanged: no-op.
            return Vec::new();
        }
        if let Some(dec) = ch.session.renotify_decision() {
            // Difficulty fell below the current space: emit SetTarget + fresh job immediately.
            return render_sv2_job(
                ch.channel_id,
                ch.kind,
                &ch.session.en1,
                ch.session.version_mask,
                &dec,
            )
            .into_iter()
            .map(Out::Send)
            .collect();
        }
        // Difficulty rose (or no job sent yet): leave `announced` unchanged and hold the
        // raise until the next job in a new header space carries SetTarget(higher) + the
        // new job atomically so shares on the new job are credited at `new_diff`.
        Vec::new()
    }

    fn on_close_channel(&mut self, c: CloseChannelOwned, eng: &dyn EngineView) -> Vec<Out> {
        // Never rate-limit a valid CloseChannel: it frees En1Slot, Registration,
        // and extra-channel budget. Only unknown channel IDs count as unhandled.
        let Some(mut ch) = self.channels.remove(&c.channel_id) else {
            return self.note_unhandled();
        };
        let mut out = Vec::new();
        if let Some(ack) = ch.ack.take(ch.channel_id) {
            out.push(Out::Send(msg::mining(MiningOwned::SubmitSharesSuccess(
                ack,
            ))));
        }
        let workers = [(ch.who.miner, ch.who.worker.clone())];
        eng.end_route(ch.session.id(), &workers);
        // Admission holds `channels.len().saturating_sub(1)` extra channels.
        // Because one channel was just removed, if at least one remains open,
        // one extra-channel slot was freed.
        if !self.channels.is_empty() {
            if let Some(slot) = &self.slot {
                slot.remove_channel();
            }
        }
        // Dropping `ch` drops `ch.session.registered` before `ch.session.en1_slot`.
        drop(ch);
        out
    }

    /// A job feed published a new job.
    pub(crate) fn on_feed(
        &mut self,
        path: Path,
        job: Option<Arc<JobNotify>>,
        eng: &dyn EngineView,
    ) -> Vec<Out> {
        if self.closed {
            return Vec::new();
        }
        self.latest[path.byte() as usize] = job.clone();
        let Some(job) = job else {
            return Vec::new();
        };
        let mut ids: Vec<u32> = self.channels.keys().copied().collect();
        ids.sort_unstable();
        let mut out = Vec::new();
        for cid in ids {
            let Some(ch) = self.channels.get_mut(&cid) else {
                continue;
            };
            // Arrangement 2 channels follow their own account upstream feed,
            // never the hub's Arrangement 1 upstream feed.
            if path == Path::Upstream && ch.session.account_id.is_some() {
                continue;
            }
            let started = ch.session.router.current().is_some();
            let (_, send) = eng.dispatch(
                &mut ch.session,
                RouteEvent::Job(path, job.clone()),
                &self.cfg,
            );
            let Some(send) = send else {
                continue;
            };
            if Self::standard_mask_incompatible(self.fixed_version, ch.kind, &send.job) {
                let close_conn = ch.session.account_id.is_none();
                out.extend(self.close_standard_for_narrow_mask(cid, close_conn, eng));
                if close_conn {
                    break;
                }
                continue;
            }
            if send.switched || !started {
                if let Some(split) = ch.session.split {
                    let workers = [(ch.who.miner, ch.who.worker.clone())];
                    eng.note_route_with_account(
                        ch.session.id(),
                        &workers,
                        split,
                        ch.session.bps,
                        send.path,
                        send.switched,
                        ch.session.account_id,
                    );
                }
            }
            let dec = ch.session.job_decision(&send, &self.cfg);
            for m in render_sv2_job(
                ch.channel_id,
                ch.kind,
                &ch.session.en1,
                ch.session.version_mask,
                &dec,
            ) {
                out.push(Out::Send(m));
            }
        }
        out
    }

    /// Per-channel Arrangement 2 upstream job update.
    fn on_account_job(
        &mut self,
        channel_id: u32,
        job: Option<Arc<JobNotify>>,
        eng: &dyn EngineView,
    ) -> Vec<Out> {
        if self.closed {
            return Vec::new();
        }
        let Some(job) = job else {
            return self.on_account_reroute(channel_id, eng);
        };
        let Some(ch) = self.channels.get_mut(&channel_id) else {
            return Vec::new();
        };
        let started = ch.session.router.current().is_some();
        let (_, send) = eng.dispatch(
            &mut ch.session,
            RouteEvent::Job(Path::Upstream, job),
            &self.cfg,
        );
        let Some(send) = send else {
            return Vec::new();
        };
        if Self::standard_mask_incompatible(self.fixed_version, ch.kind, &send.job) {
            return self.close_standard_for_narrow_mask(channel_id, false, eng);
        }
        if send.switched || !started {
            if let Some(split) = ch.session.split {
                let workers = [(ch.who.miner, ch.who.worker.clone())];
                eng.note_route_with_account(
                    ch.session.id(),
                    &workers,
                    split,
                    ch.session.bps,
                    send.path,
                    send.switched,
                    ch.session.account_id,
                );
            }
        }
        let dec = ch.session.job_decision(&send, &self.cfg);
        render_sv2_job(
            ch.channel_id,
            ch.kind,
            &ch.session.en1,
            ch.session.version_mask,
            &dec,
        )
        .into_iter()
        .map(Out::Send)
        .collect()
    }

    /// Per-channel Arrangement 2 status change (outage / recovery reroute).
    fn on_account_reroute(&mut self, channel_id: u32, eng: &dyn EngineView) -> Vec<Out> {
        if self.closed {
            return Vec::new();
        }
        let Some(ch) = self.channels.get_mut(&channel_id) else {
            return Vec::new();
        };
        let (_, pending) = eng.dispatch(&mut ch.session, RouteEvent::Tick, &self.cfg);
        let Some(send) = pending else {
            return Vec::new();
        };
        if Self::standard_mask_incompatible(self.fixed_version, ch.kind, &send.job) {
            return self.close_standard_for_narrow_mask(channel_id, false, eng);
        }
        if let Some(split) = ch.session.split {
            let workers = [(ch.who.miner, ch.who.worker.clone())];
            eng.note_route_with_account(
                ch.session.id(),
                &workers,
                split,
                ch.session.bps,
                send.path,
                send.switched,
                ch.session.account_id,
            );
        }
        let dec = ch.session.job_decision(&send, &self.cfg);
        render_sv2_job(
            ch.channel_id,
            ch.kind,
            &ch.session.en1,
            ch.session.version_mask,
            &dec,
        )
        .into_iter()
        .map(Out::Send)
        .collect()
    }

    /// M3 + L7: the primary pool refused this channel's Arrangement-2 account
    /// on reconnect; close only this channel immediately (keeping any sibling
    /// channels on a multi-channel proxy alive) and notify the downstream device.
    fn on_account_refused(
        &mut self,
        channel_id: u32,
        code: &str,
        eng: &dyn EngineView,
    ) -> Vec<Out> {
        if self.closed {
            return Vec::new();
        }
        let Some(mut ch) = self.channels.remove(&channel_id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(ack) = ch.ack.take(ch.channel_id) {
            out.push(Out::Send(msg::mining(MiningOwned::SubmitSharesSuccess(
                ack,
            ))));
        }
        let workers = [(ch.who.miner, ch.who.worker.clone())];
        eng.end_route(ch.session.id(), &workers);
        if !self.channels.is_empty() {
            if let Some(slot) = &self.slot {
                slot.remove_channel();
            }
        }
        drop(ch);
        let reason = sanitize_sv2_error(&format!("upstream account refused by pool: {code}"));
        let reason_code = msg::str0255(&reason)
            .unwrap_or_else(|_| msg::str0255("account-refused").expect("static ASCII fits"));
        out.push(Out::Send(msg::mining(MiningOwned::CloseChannel(
            CloseChannelOwned {
                channel_id,
                reason_code,
            },
        ))));
        out
    }

    /// Periodic 5 s maintenance tick: timeouts, outage rerouting, and idle vardiff.
    pub(crate) fn on_idle_tick(&mut self, eng: &dyn EngineView) -> Vec<Out> {
        if self.closed {
            return Vec::new();
        }
        let past = |t: Instant, secs: u64| secs > 0 && t.elapsed() >= Duration::from_secs(secs);
        if self.channels.is_empty() && past(self.opened, self.cfg.authorize_timeout_secs) {
            self.closed = true;
            return vec![Out::Close("no channel opened in time")];
        }
        let idle = match self.cfg.idle_timeout_secs {
            0 => 0,
            secs => secs.max(5 * self.cfg.vardiff_target_secs),
        };
        if past(self.heard, idle) {
            self.closed = true;
            return vec![Out::Close("no share accepted in time")];
        }

        let mut ids: Vec<u32> = self.channels.keys().copied().collect();
        ids.sort_unstable();
        let mut out = Vec::new();
        for cid in ids {
            let Some(ch) = self.channels.get_mut(&cid) else {
                continue;
            };
            let mut moved = false;
            if self.serves != Serves::One(Path::Federation) {
                let (_, pending) = eng.dispatch(&mut ch.session, RouteEvent::Tick, &self.cfg);
                if let Some(send) = pending {
                    if Self::standard_mask_incompatible(self.fixed_version, ch.kind, &send.job) {
                        let close_conn = ch.session.account_id.is_none();
                        out.extend(self.close_standard_for_narrow_mask(cid, close_conn, eng));
                        if close_conn {
                            break;
                        }
                        continue;
                    }
                    if let Some(split) = ch.session.split {
                        let workers = [(ch.who.miner, ch.who.worker.clone())];
                        eng.note_route_with_account(
                            ch.session.id(),
                            &workers,
                            split,
                            ch.session.bps,
                            send.path,
                            send.switched,
                            ch.session.account_id,
                        );
                    }
                    let dec = ch.session.job_decision(&send, &self.cfg);
                    for m in render_sv2_job(
                        ch.channel_id,
                        ch.kind,
                        &ch.session.en1,
                        ch.session.version_mask,
                        &dec,
                    ) {
                        out.push(Out::Send(m));
                    }
                    moved = true;
                }
            }
            if !moved && ch.session.vardiff(&self.cfg, true).is_some() {
                if let Some(dec) = ch.session.renotify_decision() {
                    for m in render_sv2_job(
                        ch.channel_id,
                        ch.kind,
                        &ch.session.en1,
                        ch.session.version_mask,
                        &dec,
                    ) {
                        out.push(Out::Send(m));
                    }
                    // Preserve slow-miner initial vardiff descent without letting
                    // client-driven UpdateChannel raises keep an idle connection alive.
                    if !ch.client_raised {
                        self.heard = Instant::now();
                    }
                }
            }
        }
        out
    }

    /// Earliest deadline by which a pending batched `SubmitSharesSuccess` must flush.
    pub(crate) fn next_ack_deadline(&self) -> Option<Instant> {
        self.channels
            .values()
            .filter_map(|c| c.ack.first_at.map(|t| t + ACK_FLUSH_INTERVAL))
            .min()
    }

    /// Flush every channel's pending `SubmitSharesSuccess` batch.
    pub(crate) fn flush_acks(&mut self) -> Vec<Out> {
        if self.closed {
            return Vec::new();
        }
        let mut ids: Vec<u32> = self.channels.keys().copied().collect();
        ids.sort_unstable();
        let mut out = Vec::new();
        for cid in ids {
            if let Some(ch) = self.channels.get_mut(&cid) {
                if let Some(ack) = ch.ack.take(cid) {
                    out.push(Out::Send(msg::mining(MiningOwned::SubmitSharesSuccess(
                        ack,
                    ))));
                }
            }
        }
        out
    }

    /// Deregister every remaining channel on connection close.
    pub(crate) fn close_all(&mut self, eng: &dyn EngineView) {
        self.closed = true;
        for (_, ch) in self.channels.drain() {
            let workers = [(ch.who.miner, ch.who.worker.clone())];
            eng.end_route(ch.session.id(), &workers);
            drop(ch);
        }
        if let Some(slot) = &self.slot {
            slot.clear_channels();
        }
    }
}

fn route_channel(
    session: &mut Session,
    serves: Serves,
    eng: &(impl EngineView + ?Sized),
) -> (u16, [u128; 2]) {
    let routed = match session.account_id {
        Some(aid) => eng.account_routes_federation(&aid),
        None => eng.upstream_routes_federation(),
    };
    match serves {
        Serves::One(Path::Federation) => return (session.bps, [0, 0]),
        Serves::One(Path::Upstream) => {
            return (if routed { 0 } else { session.bps }, [0, 0]);
        }
        Serves::Both => {}
    }
    if let Some(split) = session.split {
        session.bps = eng.split_bps(split);
    }
    let bps = if routed { 0 } else { session.bps };
    if bps == 0 || bps >= ALL_BPS {
        return (bps, [0, 0]);
    }
    (bps, [0; 2])
}

fn hashrate_to_diff(nominal_hash_rate: f32, vardiff_target_secs: u64) -> f64 {
    (nominal_hash_rate as f64) * (vardiff_target_secs.max(1) as f64) / 4_294_967_296.0
}

fn diff_to_sv2_target(diff: f64) -> Hash32 {
    let t = normalize(target_from_difficulty(diff));
    let mut out = [0u8; 32];
    t.to_little_endian(&mut out);
    out
}

fn s255(s: &str) -> sv2_link::binary_sv2::Str0255Owned {
    msg::str0255(s).expect("static SV2 error code <= 255 bytes")
}

fn sanitize_sv2_error(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(255));
    for c in s.chars() {
        let ch = if c.is_ascii() && !c.is_ascii_control() {
            c
        } else {
            ' '
        };
        if out.len() + ch.len_utf8() > 255 {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        "invalid-user-identity".into()
    } else {
        out
    }
}

fn open_error(request_id: u32, code: &str) -> Out {
    Out::Send(msg::mining(MiningOwned::OpenMiningChannelError(
        OpenMiningChannelErrorOwned {
            request_id,
            error_code: s255(code),
        },
    )))
}

fn share_error(channel_id: u32, sequence_number: u32, code: &str) -> Out {
    Out::Send(msg::mining(MiningOwned::SubmitSharesError(
        SubmitSharesErrorOwned {
            channel_id,
            sequence_number,
            error_code: s255(code),
        },
    )))
}

fn update_error(channel_id: u32, code: &str) -> Out {
    Out::Send(msg::mining(MiningOwned::UpdateChannelError(
        UpdateChannelErrorOwned {
            channel_id,
            error_code: s255(code),
        },
    )))
}

fn submit_error_code(e: &SubmitError) -> &'static str {
    match e {
        SubmitError::JobNotFound => "invalid-job-id",
        SubmitError::Stale => "stale-share",
        SubmitError::Duplicate(_) => "duplicate-share",
        SubmitError::LowDifficulty => "difficulty-too-low",
        SubmitError::Invalid(m) if m.contains("version") => "version-rolling-not-allowed",
        SubmitError::Invalid(m) if m.contains("extranonce") => "bad-extranonce-size",
        SubmitError::Invalid(_) => "invalid-share",
    }
}

/// Render a [`NotifyDecision`] as SV2 `SetTarget` / `New[Extended]MiningJob` /
/// `SetNewPrevHash` messages.
fn render_sv2_job(
    channel_id: u32,
    kind: ChannelKind,
    en1: &[u8; 4],
    session_version_mask: u32,
    dec: &NotifyDecision,
) -> Vec<AnyMessageOwned> {
    let mut out = Vec::with_capacity(3);
    if let Some(d) = dec.diff_changed {
        out.push(msg::mining(MiningOwned::SetTarget(SetTargetOwned {
            channel_id,
            maximum_target: msg::u256(&diff_to_sv2_target(d)),
        })));
    }
    let Ok(prev_hash) = btc::prevhash_from_stratum(&dec.job.prevhash) else {
        tracing::error!(job = %dec.job.job_id, "invalid prevhash in JobNotify");
        return out;
    };
    let (Ok(coinb1), Ok(coinb2)) = (hex::decode(&dec.job.coinb1), hex::decode(&dec.job.coinb2))
    else {
        tracing::error!(job = %dec.job.job_id, "invalid coinbase hex in JobNotify");
        return out;
    };
    let mut branch = Vec::with_capacity(dec.job.branch.len());
    for h in &dec.job.branch {
        let Ok(b) = hex::decode(h) else {
            tracing::error!(job = %dec.job.job_id, "invalid merkle branch hex in JobNotify");
            return out;
        };
        let Ok(arr): Result<Hash32, _> = b.try_into() else {
            tracing::error!(job = %dec.job.job_id, "invalid merkle branch hash len in JobNotify");
            return out;
        };
        branch.push(arr);
    }
    let (Ok(version), Ok(nbits), Ok(ntime)) = (
        u32::from_str_radix(&dec.job.version, 16),
        u32::from_str_radix(&dec.job.nbits, 16),
        u32::from_str_radix(&dec.job.ntime, 16),
    ) else {
        tracing::error!(job = %dec.job.job_id, "invalid header hex fields in JobNotify");
        return out;
    };

    let min_ntime = if dec.new_tip { None } else { Some(ntime) };
    match kind {
        ChannelKind::Standard => {
            let coinbase = btc::assemble_coinbase(&coinb1, en1, &[0u8; EXTRANONCE2_SIZE], &coinb2);
            let merkle_root = btc::merkle_root_from_branch(&btc::txid(&coinbase), &branch);
            out.push(msg::mining(MiningOwned::NewMiningJob(NewMiningJobOwned {
                channel_id,
                job_id: dec.sv2_job_id,
                min_ntime: msg::sv2_option_u32(min_ntime),
                version,
                merkle_root: msg::u256(&merkle_root),
            })));
        }
        ChannelKind::Extended => {
            let effective_mask =
                session_version_mask & dec.job.version_mask.unwrap_or(VERSION_ROLLING_MASK);
            let version_rolling_allowed =
                (effective_mask & VERSION_ROLLING_MASK) == VERSION_ROLLING_MASK;
            let (Ok(merkle_path), Ok(prefix), Ok(suffix)) = (
                msg::seq0255_u256(&branch),
                msg::b064k(coinb1),
                msg::b064k(coinb2),
            ) else {
                tracing::error!(job = %dec.job.job_id, "extended job exceeds SV2 field caps");
                return out;
            };
            out.push(msg::mining(MiningOwned::NewExtendedMiningJob(
                NewExtendedMiningJobOwned {
                    channel_id,
                    job_id: dec.sv2_job_id,
                    min_ntime: msg::sv2_option_u32(min_ntime),
                    version,
                    version_rolling_allowed,
                    merkle_path,
                    coinbase_tx_prefix: prefix,
                    coinbase_tx_suffix: suffix,
                },
            )));
        }
    }
    if dec.new_tip {
        out.push(msg::mining(MiningOwned::SetNewPrevHash(
            SetNewPrevHashOwned {
                channel_id,
                job_id: dec.sv2_job_id,
                prev_hash: msg::u256(&prev_hash),
                min_ntime: ntime,
                nbits,
            },
        )));
    }
    out
}

/// Serve one Stratum V2 Noise ingress listener on `feeds`.
pub async fn serve(
    engine: SharedEngine,
    listener: TcpListener,
    cfg: StratumCfg,
    feeds: Feeds,
    authority: Sv2AuthorityKey,
) -> std::io::Result<()> {
    let admission = Admission::new_sv2(&cfg);
    let batcher = get_or_spawn_batcher(&engine);
    let authority = Arc::new(authority);
    let (mut accept_warned, mut full_warned) = (Every::new(10), Every::new(60));
    loop {
        let (sock, addr) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                if accept_warned.due() {
                    tracing::warn!(listen = %cfg.listen, "sv2 accept failed: {e}");
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if admission.ip_full(addr.ip()) || !engine.lock().unwrap().allow_open(addr.ip()) {
            continue;
        }
        let (admitted, evicted) = match admission.admit(addr.ip()) {
            Some(x) => x,
            None => {
                if full_warned.due() {
                    tracing::warn!(
                        listen = %cfg.listen, %addr,
                        "sv2 connection refused: max_sessions_per_ip reached"
                    );
                }
                continue;
            }
        };
        if evicted && full_warned.due() {
            tracing::warn!(
                listen = %cfg.listen,
                "sv2 max_sessions reached: closing the connections longest without an accepted share"
            );
        }
        let (engine, cfg, feeds, batcher, authority) = (
            engine.clone(),
            cfg.clone(),
            feeds.clone(),
            batcher.clone(),
            authority.clone(),
        );
        tokio::spawn(async move {
            if let Err(e) = handle(
                sock,
                addr.ip(),
                admitted,
                engine,
                cfg,
                feeds,
                batcher,
                &authority,
            )
            .await
            {
                tracing::debug!(%addr, "sv2 session ended: {e}");
            }
        });
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle(
    sock: TcpStream,
    peer_ip: IpAddr,
    admitted: Admitted,
    engine: SharedEngine,
    cfg: StratumCfg,
    mut feeds: Feeds,
    batcher: ShareBatcher,
    authority: &Sv2AuthorityKey,
) -> Result<(), sv2_link::Error> {
    let responder =
        Responder::from_authority_kp(&authority.public, authority.secret_bytes(), CERT_VALIDITY)
            .map_err(|e| sv2_link::Error::Handshake(format!("{e:?}")))?;
    let (reader, mut writer) = noise::accept(sock, responder, None, HANDSHAKE_TIMEOUT).await?;

    let mut conn = Conn::new(cfg, Some(admitted));
    conn.peer = Some(peer_ip);
    let res = session_loop(
        reader,
        &mut writer,
        peer_ip,
        &mut conn,
        &engine,
        &mut feeds,
        &batcher,
    )
    .await;
    conn.close_all(&engine);
    writer.shutdown().await;
    res
}

async fn session_loop(
    mut reader: NoiseReader,
    writer: &mut NoiseWriter,
    peer_ip: IpAddr,
    conn: &mut Conn,
    engine: &SharedEngine,
    feeds: &mut Feeds,
    batcher: &ShareBatcher,
) -> Result<(), sv2_link::Error> {
    for path in [Path::Federation, Path::Upstream] {
        if let Some(job) = feeds.get(path).and_then(|f| f.borrow().clone()) {
            conn.record_initial_job(path, job);
        }
    }

    // `NoiseReader::read_frame_bounded` is not cancel-safe: isolate it in
    // its own task feeding a bounded channel. Reject oversize frames (> 2 KiB)
    // and non-client-to-server message types / extensions before queueing.
    let (in_tx, mut in_rx) =
        mpsc::channel::<Result<AnyMessageOwned, sv2_link::Error>>(READER_CHAN_CAP);
    let reader_task = tokio::spawn(async move {
        loop {
            let res = match reader.read_frame_bounded(MAX_DOWNSTREAM_PAYLOAD).await {
                Ok(f) => msg::parse_downstream_mining_frame(f),
                Err(e) => Err(e),
            };
            let done = res.is_err();
            if in_tx.send(res).await.is_err() || done {
                break;
            }
        }
    });
    let _abort_reader = AbortOnDrop(reader_task.abort_handle());

    let (acct_tx, mut acct_rx) = mpsc::unbounded_channel::<AccountEvent>();
    let mut inflight_opens: HashMap<u32, AbortOnDrop> = HashMap::new();

    let mut idle = tokio::time::interval(Duration::from_secs(5));
    idle.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let ack_sleep = async {
            match conn.next_ack_deadline() {
                Some(deadline) => {
                    let wait = deadline.saturating_duration_since(Instant::now());
                    tokio::time::sleep(wait).await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        let actions = tokio::select! {
            msg = in_rx.recv() => {
                match msg {
                    Some(Ok(m)) => {
                        match conn.precheck_account_open(&m, engine) {
                            None => conn.on_message(m, engine),
                            Some(Err(out)) => out,
                            Some(Ok(req)) => {
                                let req_id = req.request_id;
                                if inflight_opens.contains_key(&req_id) {
                                    vec![open_error(req_id, "duplicate-request-id")]
                                } else if inflight_opens.len() >= MAX_INFLIGHT_ACCOUNT_OPENS {
                                    vec![open_error(req_id, "too-many-pending-account-opens")]
                                } else if conn.channels.len() + inflight_opens.len() >= conn.max_channels {
                                    vec![open_error(req_id, "channel-capacity-exhausted")]
                                } else {
                                    // M7: run account acquisition asynchronously so sibling channels
                                    // on this SV2 connection keep submitting shares and receiving
                                    // jobs with zero stall.
                                    let eng = engine.clone();
                                    let tx = acct_tx.clone();
                                    let h = tokio::spawn(async move {
                                        let res = accounts::acquire_and_wait(
                                            &eng,
                                            peer_ip,
                                            req.who.miner,
                                            &req.pool_user,
                                        )
                                        .await
                                        .map(Box::new);
                                        let _ = tx.send(AccountEvent::Opened {
                                            req: Box::new(req),
                                            res,
                                        });
                                    });
                                    inflight_opens.insert(req_id, AbortOnDrop(h.abort_handle()));
                                    Vec::new()
                                }
                            }
                        }
                    }
                    Some(Err(sv2_link::Error::Closed)) | None => return Ok(()),
                    Some(Err(e)) => return Err(e),
                }
            }
            Some(ev) = acct_rx.recv() => {
                match ev {
                    AccountEvent::Opened { req, res } => {
                        let req = *req;
                        inflight_opens.remove(&req.request_id);
                        match res {
                            Err(e) => vec![open_error(req.request_id, &sanitize_sv2_error(&e))],
                            Ok(acq) => {
                                let mut acq = *acq;
                                let initial_job = acq.feed_rx.borrow_and_update().clone();
                                let _ = acq.status_rx.borrow_and_update().clone();
                                let (cid, out) = conn.open_channel_with_account(
                                    req,
                                    engine,
                                    acq.account_id,
                                    acq.guard,
                                    initial_job,
                                );
                                if let Some(channel_id) = cid {
                                    let mut feed = acq.feed_rx;
                                    let mut status = acq.status_rx;
                                    let tx = acct_tx.clone();
                                    let h = tokio::spawn(async move {
                                        loop {
                                            tokio::select! {
                                                r = feed.changed() => {
                                                    if r.is_err() {
                                                        // L7: forward closed feed immediately.
                                                        let sig = status.borrow().clone();
                                                        let ev = match sig {
                                                            AccountSignal::Refused(code) => AccountEvent::Refused(channel_id, code),
                                                            _ => AccountEvent::Reroute(channel_id),
                                                        };
                                                        let _ = tx.send(ev);
                                                        break;
                                                    }
                                                    let job = feed.borrow().clone();
                                                    if tx.send(AccountEvent::Job(channel_id, job)).is_err() {
                                                        break;
                                                    }
                                                }
                                                r = status.changed() => {
                                                    let sig = status.borrow().clone();
                                                    match sig {
                                                        AccountSignal::Refused(code) => {
                                                            let _ = tx.send(AccountEvent::Refused(channel_id, code));
                                                            break;
                                                        }
                                                        AccountSignal::Down | AccountSignal::Active => {
                                                            if tx.send(AccountEvent::Reroute(channel_id)).is_err() {
                                                                break;
                                                            }
                                                        }
                                                        AccountSignal::Pending => {}
                                                    }
                                                    if r.is_err() {
                                                        let _ = tx.send(AccountEvent::Reroute(channel_id));
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    });
                                    if let Some(ch) = conn.channels.get_mut(&channel_id) {
                                        ch.account_forwarder = Some(AbortOnDrop(h.abort_handle()));
                                    } else {
                                        h.abort();
                                    }
                                }
                                out
                            }
                        }
                    }
                    AccountEvent::Job(cid, job) => conn.on_account_job(cid, job, engine),
                    AccountEvent::Reroute(cid) => conn.on_account_reroute(cid, engine),
                    AccountEvent::Refused(cid, code) => conn.on_account_refused(cid, &code, engine),
                }
            }
            _ = evicted(&conn.slot) => {
                tracing::debug!("closing sv2 session: its place went to a new connection");
                return Ok(());
            }
            ch = changed(&mut feeds.federation) => {
                if ch.is_err() {
                    return Ok(());
                }
                let job = feeds.get(Path::Federation).and_then(|f| f.borrow().clone());
                conn.on_feed(Path::Federation, job, engine)
            }
            ch = changed(&mut feeds.upstream) => {
                if ch.is_err() {
                    return Ok(());
                }
                let job = feeds.get(Path::Upstream).and_then(|f| f.borrow().clone());
                conn.on_feed(Path::Upstream, job, engine)
            }
            _ = ack_sleep => {
                conn.flush_acks()
            }
            _ = idle.tick() => {
                if !inflight_opens.is_empty() {
                    conn.heard = Instant::now();
                }
                if conn.channels.is_empty() && !inflight_opens.is_empty() {
                    Vec::new()
                } else {
                    conn.on_idle_tick(engine)
                }
            }
        };

        if !dispatch(actions, conn, writer, batcher).await? {
            return Ok(());
        }
    }
}

/// Execute actions returned by [`Conn`]. Returns `Ok(false)` when the
/// connection should close cleanly.
async fn dispatch(
    actions: Vec<Out>,
    conn: &mut Conn,
    writer: &mut NoiseWriter,
    batcher: &ShareBatcher,
) -> Result<bool, sv2_link::Error> {
    for action in actions {
        match action {
            Out::Send(m) => send_timed(writer, m).await?,
            Out::SubmitShare(work) => {
                let res = batcher.submit(work.pending).await;
                let follow = conn.on_share_result(
                    work.channel_id,
                    work.sequence_number,
                    work.credited_diff,
                    res,
                );
                for a in follow {
                    match a {
                        Out::Send(m) => send_timed(writer, m).await?,
                        Out::Close(_) => return Ok(false),
                        Out::SubmitShare(_) => {}
                    }
                }
            }
            Out::Close(why) => {
                tracing::debug!("closing sv2 session: {why}");
                return Ok(false);
            }
        }
    }
    Ok(true)
}

async fn send_timed(writer: &mut NoiseWriter, m: AnyMessageOwned) -> Result<(), sv2_link::Error> {
    match tokio::time::timeout(WRITE_TIMEOUT, writer.send(m)).await {
        Ok(r) => r,
        Err(_) => Err(sv2_link::Error::Timeout("client stopped reading".into())),
    }
}

/// Pure protocol harness for coverage-guided fuzzing of [`Conn`] without I/O
/// (`fuzz/fuzz_targets/sv2_ingress.rs`).
#[doc(hidden)]
pub mod fuzz_support {
    use super::*;
    use hubledger::btc::TxOut;
    use hubledger::target::to_compact;
    use std::net::{IpAddr, Ipv4Addr};

    pub enum FuzzOut {
        Send(AnyMessageOwned),
        SubmitShare {
            channel_id: u32,
            sequence_number: u32,
            credited_diff: f64,
        },
        Close,
    }

    struct FuzzEngine {
        default: Split,
        auto_ok: bool,
        auto_bps: u16,
        overflow_en1: bool,
    }

    impl EngineView for FuzzEngine {
        fn default_split(&self) -> Split {
            self.default
        }
        fn auto_available(&self) -> bool {
            self.auto_ok
        }
        fn resolve_username(&self, user: &str) -> Result<Username, String> {
            if user.is_empty() || user.starts_with("bad") {
                return Err("unknown user".into());
            }
            let (name, worker) = user.split_once('.').unwrap_or((user, "default"));
            if name.is_empty() {
                return Err("empty name".into());
            }
            let mut k = [0u8; 32];
            for (i, b) in name.bytes().take(32).enumerate() {
                k[i] = b;
            }
            Ok(Username {
                miner: Key32(k),
                worker: worker.into(),
                address_script: None,
            })
        }
        fn split_bps(&self, split: Split) -> u16 {
            split.upstream_bps(self.auto_bps)
        }
        fn upstream_routes_federation(&self) -> bool {
            false
        }
        fn note_route(&self, _: u32, _: &[(Key32, String)], _: Split, _: u16, _: Path, _: bool) {}
        fn end_route(&self, _: u32, _: &[(Key32, String)]) {}
        fn register_downstream_session(&self, _sid: u16) -> Option<Registration> {
            None
        }
        fn take_en1_slot(&self, needs_u16: bool) -> En1Slot {
            if self.overflow_en1 {
                En1Slot::overflow_for_test()
            } else {
                En1Slot::take_for(needs_u16)
            }
        }
    }

    fn make_job(id: u64, prev_byte: u8, narrow_mask: bool) -> Arc<JobNotify> {
        let prev = [prev_byte; 32];
        let (coinb1, coinb2) = btc::coinbase_parts(
            100,
            &[TxOut {
                value: 5_000_000_000,
                script: vec![
                    0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
                    20,
                ],
            }],
        );
        let bits = to_compact(target_from_difficulty(1.0 / 64.0));
        Arc::new(JobNotify {
            job_id: format!("{id:x}"),
            prevhash: btc::stratum_prevhash(&prev),
            coinb1: hex::encode(coinb1),
            coinb2: hex::encode(coinb2),
            branch: vec![],
            version: "20000000".into(),
            nbits: format!("{bits:08x}"),
            ntime: format!("{:08x}", 1_760_000_000u32.wrapping_add(id as u32)),
            clean: true,
            max_difficulty: None,
            space: id,
            version_mask: narrow_mask.then_some(0x00ff_e000),
            session_ceilings: None,
        })
    }

    fn map_out(actions: Vec<Out>) -> Vec<FuzzOut> {
        actions
            .into_iter()
            .map(|a| match a {
                Out::Send(m) => FuzzOut::Send(m),
                Out::SubmitShare(w) => FuzzOut::SubmitShare {
                    channel_id: w.channel_id,
                    sequence_number: w.sequence_number,
                    credited_diff: w.credited_diff,
                },
                Out::Close(_) => FuzzOut::Close,
            })
            .collect()
    }

    pub struct FuzzConn {
        conn: Conn,
        eng: FuzzEngine,
        _admission: Arc<Admission>,
    }

    impl FuzzConn {
        pub fn new(
            path: &str,
            max_workers: u32,
            with_initial_jobs: bool,
            narrow_mask: bool,
            overflow_en1: bool,
        ) -> Self {
            let cfg = StratumCfg {
                protocol: "sv2".into(),
                path: path.into(),
                max_sessions: 16,
                max_sessions_per_ip: 0,
                max_workers_per_session: max_workers,
                start_difficulty: 1.0 / 65536.0,
                min_difficulty: 1.0 / 65536.0,
                max_difficulty: 0.0,
                ..StratumCfg::default()
            };
            let admission = Admission::new_sv2(&cfg);
            let (slot, _) = admission
                .admit(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
                .expect("fresh admission");
            let mut conn = Conn::new(cfg, Some(slot));
            if with_initial_jobs {
                conn.record_initial_job(Path::Federation, make_job(1, 0x11, narrow_mask));
                conn.record_initial_job(Path::Upstream, make_job(2, 0x22, narrow_mask));
            }
            Self {
                conn,
                eng: FuzzEngine {
                    default: Split::Fixed(5_000),
                    auto_ok: true,
                    auto_bps: 7_500,
                    overflow_en1,
                },
                _admission: admission,
            }
        }

        pub fn is_closed(&self) -> bool {
            self.conn.is_closed()
        }

        pub fn open_channels(&self) -> usize {
            self.conn.channels.len()
        }

        pub fn max_channels(&self) -> usize {
            self.conn.max_channels
        }

        pub fn channel_ids(&self) -> Vec<u32> {
            self.conn.channels.keys().copied().collect()
        }

        pub fn on_message(&mut self, msg: AnyMessageOwned) -> Vec<FuzzOut> {
            map_out(self.conn.on_message(msg, &self.eng))
        }

        pub fn on_share_verdict(
            &mut self,
            channel_id: u32,
            sequence_number: u32,
            credited_diff: f64,
            accepted: bool,
            err_kind: u8,
        ) -> Vec<FuzzOut> {
            let res = if accepted {
                Ok(Accepted {
                    share_hash: Key32([0u8; 32]),
                    credited_compact: 0x1d00_ffff,
                    meets_federation: false,
                    meets_bitcoin: false,
                    block_result: None,
                })
            } else {
                Err(match err_kind % 5 {
                    0 => SubmitError::JobNotFound,
                    1 => SubmitError::Stale,
                    2 => SubmitError::LowDifficulty,
                    3 => SubmitError::Duplicate(crate::engine::DuplicateOf {
                        by: crate::engine::DuplicateBy::Submission,
                        job: Some(1),
                        accepted_ms: 0,
                    }),
                    _ => SubmitError::Invalid("bad".into()),
                })
            };
            map_out(
                self.conn
                    .on_share_result(channel_id, sequence_number, credited_diff, res),
            )
        }

        pub fn on_feed(
            &mut self,
            upstream: bool,
            job_id: u64,
            prev_byte: u8,
            narrow_mask: bool,
        ) -> Vec<FuzzOut> {
            let path = if upstream {
                Path::Upstream
            } else {
                Path::Federation
            };
            let job = (job_id > 0).then(|| make_job(job_id, prev_byte, narrow_mask));
            map_out(self.conn.on_feed(path, job, &self.eng))
        }

        pub fn on_idle_tick(&mut self) -> Vec<FuzzOut> {
            map_out(self.conn.on_idle_tick(&self.eng))
        }

        pub fn flush_acks(&mut self) -> Vec<FuzzOut> {
            map_out(self.conn.flush_acks())
        }

        pub fn close_all(&mut self) {
            self.conn.close_all(&self.eng);
        }
    }

    impl Drop for FuzzConn {
        fn drop(&mut self) {
            self.conn.close_all(&self.eng);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hubledger::btc::TxOut;
    use hubledger::target::to_compact;

    struct StubEngine {
        default: Split,
        auto_ok: bool,
        auto_bps: u16,
        overflow_en1: bool,
    }

    impl Default for StubEngine {
        fn default() -> Self {
            Self {
                default: Split::Fixed(5_000),
                auto_ok: true,
                auto_bps: 7_500,
                overflow_en1: false,
            }
        }
    }

    impl EngineView for StubEngine {
        fn default_split(&self) -> Split {
            self.default
        }
        fn auto_available(&self) -> bool {
            self.auto_ok
        }
        fn resolve_username(&self, user: &str) -> Result<Username, String> {
            if user == "baduser" {
                return Err("unknown user".into());
            }
            let (name, worker) = user.split_once('.').unwrap_or((user, "default"));
            let mut k = [0u8; 32];
            for (i, b) in name.bytes().take(32).enumerate() {
                k[i] = b;
            }
            Ok(Username {
                miner: Key32(k),
                worker: worker.into(),
                address_script: None,
            })
        }
        fn split_bps(&self, split: Split) -> u16 {
            split.upstream_bps(self.auto_bps)
        }
        fn upstream_routes_federation(&self) -> bool {
            false
        }
        fn note_route(&self, _: u32, _: &[(Key32, String)], _: Split, _: u16, _: Path, _: bool) {}
        fn end_route(&self, _: u32, _: &[(Key32, String)]) {}
        fn register_downstream_session(&self, _sid: u16) -> Option<Registration> {
            None
        }
        fn take_en1_slot(&self, needs_u16: bool) -> En1Slot {
            if self.overflow_en1 {
                En1Slot::overflow_for_test()
            } else {
                En1Slot::take_for(needs_u16)
            }
        }
    }

    fn sample_job(id: u64, prev_byte: u8) -> Arc<JobNotify> {
        let prev = [prev_byte; 32];
        let (coinb1, coinb2) = btc::coinbase_parts(
            100,
            &[TxOut {
                value: 5_000_000_000,
                script: vec![
                    0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
                    20,
                ],
            }],
        );
        let bits = to_compact(target_from_difficulty(1.0 / 64.0));
        Arc::new(JobNotify {
            job_id: format!("{id:x}"),
            prevhash: btc::stratum_prevhash(&prev),
            coinb1: hex::encode(coinb1),
            coinb2: hex::encode(coinb2),
            branch: vec![],
            version: "20000000".into(),
            nbits: format!("{bits:08x}"),
            ntime: format!("{:08x}", 1_760_000_000u32 + id as u32),
            clean: true,
            max_difficulty: None,
            space: id,
            version_mask: None,
            session_ceilings: None,
        })
    }

    fn setup_msg(flags: u32) -> AnyMessageOwned {
        msg::common(SetupConnectionOwned {
            protocol: Protocol::MiningProtocol,
            min_version: 2,
            max_version: 2,
            flags,
            endpoint_host: s255("127.0.0.1"),
            endpoint_port: 3336,
            vendor: s255("test"),
            hardware_version: s255("v1"),
            firmware: s255("0.1"),
            device_id: s255("d1"),
        })
    }

    #[test]
    fn user_identity_grammar() {
        assert_eq!(
            parse_user_identity("bc1qabc.rig1"),
            Ok(("bc1qabc.rig1", "x"))
        );
        assert_eq!(
            parse_user_identity("bc1qabc.rig1?split=50"),
            Ok(("bc1qabc.rig1", "split=50"))
        );
        assert_eq!(
            parse_user_identity("alice.s19?path=upstream"),
            Ok(("alice.s19", "path=upstream"))
        );
        assert!(parse_user_identity("").is_err());
        assert!(parse_user_identity("?split=50").is_err());
        assert!(parse_user_identity("alice?split=50?extra").is_err());
        assert!(parse_user_identity("alice\nrig").is_err());
        let long_opts = format!("alice?{}", "a".repeat(129));
        assert!(parse_user_identity(&long_opts).is_err());
        let too_long = "a".repeat(256);
        assert!(parse_user_identity(&too_long).is_err());
    }

    #[test]
    fn setup_connection_flag_and_version_checks() {
        let eng = StubEngine::default();
        // REQUIRES_WORK_SELECTION refused with unsupported-feature-flags and Close.
        let mut c = Conn::new(StratumCfg::default(), None);
        let out = c.on_message(setup_msg(msg::MINING_FLAG_REQUIRES_WORK_SELECTION), &eng);
        assert!(c.is_closed());
        assert!(matches!(
            &out[0],
            Out::Send(AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionError(e)))
                if msg::text(&e.error_code) == "unsupported-feature-flags"
        ));
        assert!(matches!(out[1], Out::Close(_)));
        // Invariant: nothing sent after close.
        assert!(c.on_message(setup_msg(0), &eng).is_empty());

        // REQUIRES_STANDARD_JOBS | REQUIRES_VERSION_ROLLING accepted.
        let mut c = Conn::new(StratumCfg::default(), None);
        let out = c.on_message(
            setup_msg(MINING_FLAG_REQUIRES_STANDARD_JOBS | MINING_FLAG_REQUIRES_VERSION_ROLLING),
            &eng,
        );
        assert!(!c.is_closed());
        assert!(matches!(
            &out[0],
            Out::Send(AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionSuccess(ok)))
                if ok.used_version == 2 && ok.flags == 0
        ));
    }

    #[test]
    fn open_extended_rejects_large_min_extranonce_size_and_enforces_cap() {
        let eng = StubEngine::default();
        let cfg = StratumCfg {
            protocol: "sv2".into(),
            max_workers_per_session: 2,
            start_difficulty: 1.0 / 65536.0,
            min_difficulty: 1.0 / 65536.0,
            ..StratumCfg::default()
        };
        let mut c = Conn::new(cfg, None);
        c.record_initial_job(Path::Federation, sample_job(1, 0x11));
        c.on_message(setup_msg(0), &eng);

        // min_extranonce_size = 16 refused.
        let out = c.on_message(
            msg::mining(MiningOwned::OpenExtendedMiningChannel(
                OpenExtendedMiningChannelOwned {
                    request_id: 1,
                    user_identity: s255("alice.rig1"),
                    nominal_hash_rate: 0.0,
                    max_target: msg::u256(&[0xff; 32]),
                    min_extranonce_size: 16,
                },
            )),
            &eng,
        );
        assert!(matches!(
            &out[0],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e)))
                if e.request_id == 1 && msg::text(&e.error_code) == "min-extranonce-size-too-large"
        ));

        // Open 2 channels up to cap; 3rd is refused with channel-capacity-exhausted.
        for req_id in [2, 3] {
            let out = c.on_message(
                msg::mining(MiningOwned::OpenExtendedMiningChannel(
                    OpenExtendedMiningChannelOwned {
                        request_id: req_id,
                        user_identity: s255("alice.rig"),
                        nominal_hash_rate: 0.0,
                        max_target: msg::u256(&[0xff; 32]),
                        min_extranonce_size: 4,
                    },
                )),
                &eng,
            );
            assert!(matches!(
                &out[0],
                Out::Send(AnyMessageOwned::Mining(
                    MiningOwned::OpenExtendedMiningChannelSuccess(ok)
                )) if ok.request_id == req_id && ok.extranonce_size == 4
            ));
            // First job on new tip: future NewExtendedMiningJob + SetNewPrevHash.
            assert!(matches!(
                &out[1],
                Out::Send(AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(j)))
                    if j.is_future()
            ));
            assert!(matches!(
                &out[2],
                Out::Send(AnyMessageOwned::Mining(MiningOwned::SetNewPrevHash(_)))
            ));
        }

        let out = c.on_message(
            msg::mining(MiningOwned::OpenStandardMiningChannel(
                OpenStandardMiningChannelOwned {
                    request_id: 4,
                    user_identity: s255("alice.rig3"),
                    nominal_hash_rate: 0.0,
                    max_target: msg::u256(&[0xff; 32]),
                },
            )),
            &eng,
        );
        assert!(matches!(
            &out[0],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e)))
                if e.request_id == 4 && msg::text(&e.error_code) == "channel-capacity-exhausted"
        ));

        // Same-tip job refresh emits active job (min_ntime = Some(_)) with no SetNewPrevHash.
        let out = c.on_feed(Path::Federation, Some(sample_job(2, 0x11)), &eng);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|o| matches!(
            o,
            Out::Send(AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(j)))
                if !j.is_future()
        )));

        // Close channel 1, then a share on channel 1 is rejected with invalid-channel-id.
        c.on_message(
            msg::mining(MiningOwned::CloseChannel(CloseChannelOwned {
                channel_id: 1,
                reason_code: s255("done"),
            })),
            &eng,
        );
        let out = c.on_message(
            msg::mining(MiningOwned::SubmitSharesExtended(
                SubmitSharesExtendedOwned {
                    channel_id: 1,
                    sequence_number: 1,
                    job_id: 1,
                    nonce: 0,
                    ntime: 1_760_000_001,
                    version: 0x2000_0000,
                    extranonce: msg::b032(vec![0, 0, 0, 1]).unwrap(),
                },
            )),
            &eng,
        );
        assert!(matches!(
            &out[0],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::SubmitSharesError(e)))
                if e.channel_id == 1 && msg::text(&e.error_code) == "invalid-channel-id"
        ));
    }

    #[test]
    fn disconnects_after_sixteen_unhandled_messages() {
        let eng = StubEngine::default();
        let mut c = Conn::new(StratumCfg::default(), None);
        let junk = msg::mining(MiningOwned::CloseChannel(CloseChannelOwned {
            channel_id: 999,
            reason_code: s255("none"),
        }));
        for i in 1..=MAX_UNHANDLED {
            let out = c.on_message(junk.clone(), &eng);
            if i < MAX_UNHANDLED {
                assert!(out.is_empty(), "step {i}");
                assert!(!c.is_closed());
            } else {
                assert!(matches!(out.as_slice(), [Out::Close(_)]));
                assert!(c.is_closed());
            }
        }
    }

    #[test]
    fn en1_overflow_refused_on_upstream_and_split_ports() {
        let eng = StubEngine {
            overflow_en1: true,
            ..Default::default()
        };
        for path in ["upstream", "split"] {
            let cfg = StratumCfg {
                protocol: "sv2".into(),
                path: path.into(),
                start_difficulty: 1.0 / 65536.0,
                min_difficulty: 1.0 / 65536.0,
                ..StratumCfg::default()
            };
            let mut c = Conn::new(cfg, None);
            c.record_initial_job(Path::Upstream, sample_job(1, 0x11));
            c.on_message(setup_msg(0), &eng);

            let out = c.on_message(
                msg::mining(MiningOwned::OpenStandardMiningChannel(
                    OpenStandardMiningChannelOwned {
                        request_id: 1,
                        user_identity: s255("alice.rig1"),
                        nominal_hash_rate: 0.0,
                        max_target: msg::u256(&[0xff; 32]),
                    },
                )),
                &eng,
            );
            assert!(
                matches!(
                    &out[0],
                    Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e)))
                        if e.request_id == 1 && msg::text(&e.error_code) == "channel-capacity-exhausted"
                ),
                "{path} standard open must be refused on En1Slot overflow"
            );

            let out = c.on_message(
                msg::mining(MiningOwned::OpenExtendedMiningChannel(
                    OpenExtendedMiningChannelOwned {
                        request_id: 2,
                        user_identity: s255("alice.rig2"),
                        nominal_hash_rate: 0.0,
                        max_target: msg::u256(&[0xff; 32]),
                        min_extranonce_size: 4,
                    },
                )),
                &eng,
            );
            assert!(
                matches!(
                    &out[0],
                    Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e)))
                        if e.request_id == 2 && msg::text(&e.error_code) == "channel-capacity-exhausted"
                ),
                "{path} extended open must be refused on En1Slot overflow"
            );
            assert!(c.channels.is_empty());
        }

        // Federation-only port does not depend on 16-bit btcagent session IDs.
        let cfg = StratumCfg {
            protocol: "sv2".into(),
            path: "federation".into(),
            start_difficulty: 1.0 / 65536.0,
            min_difficulty: 1.0 / 65536.0,
            ..StratumCfg::default()
        };
        let mut c = Conn::new(cfg, None);
        c.record_initial_job(Path::Federation, sample_job(1, 0x11));
        c.on_message(setup_msg(0), &eng);
        let out = c.on_message(
            msg::mining(MiningOwned::OpenStandardMiningChannel(
                OpenStandardMiningChannelOwned {
                    request_id: 3,
                    user_identity: s255("alice.fed"),
                    nominal_hash_rate: 0.0,
                    max_target: msg::u256(&[0xff; 32]),
                },
            )),
            &eng,
        );
        assert!(matches!(
            &out[0],
            Out::Send(AnyMessageOwned::Mining(
                MiningOwned::OpenStandardMiningChannelSuccess(_)
            ))
        ));
    }

    #[test]
    fn sv2_admission_first_channel_exempt_and_single_ip_cannot_lock_out_others() {
        use std::net::IpAddr;
        let eng = StubEngine::default();

        // Part 1: listener extra-channel cap + first-channel exemption + out-of-order close.
        let cfg = StratumCfg {
            protocol: "sv2".into(),
            max_sessions: 3,
            max_sessions_per_ip: 0,
            max_workers_per_session: 10,
            start_difficulty: 1.0 / 65536.0,
            min_difficulty: 1.0 / 65536.0,
            ..StratumCfg::default()
        };
        let admission = Admission::new_sv2(&cfg);
        let mk_conn = |adm: &Arc<Admission>, cfg: &StratumCfg, ip: &str| {
            let (slot, _) = adm.admit(ip.parse::<IpAddr>().unwrap()).unwrap();
            let mut c = Conn::new(cfg.clone(), Some(slot));
            c.record_initial_job(Path::Federation, sample_job(1, 0x11));
            c.on_message(setup_msg(0), &eng);
            c
        };
        let open_std = |c: &mut Conn, req_id: u32| {
            c.on_message(
                msg::mining(MiningOwned::OpenStandardMiningChannel(
                    OpenStandardMiningChannelOwned {
                        request_id: req_id,
                        user_identity: s255("alice.rig"),
                        nominal_hash_rate: 0.0,
                        max_target: msg::u256(&[0xff; 32]),
                    },
                )),
                &eng,
            )
        };

        let mut c1 = mk_conn(&admission, &cfg, "10.0.0.1");
        // c1 opens 1st channel (exempt) + 3 extra channels (fills listener max_channels = 3).
        for req_id in 1..=4 {
            assert!(matches!(
                open_std(&mut c1, req_id)[0],
                Out::Send(AnyMessageOwned::Mining(
                    MiningOwned::OpenStandardMiningChannelSuccess(_)
                ))
            ));
        }
        // 5th channel on c1 (4th extra) is refused by listener extra-channel budget.
        assert!(matches!(
            &open_std(&mut c1, 5)[0],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e)))
                if msg::text(&e.error_code) == "channel-capacity-exhausted"
        ));
        assert!(!c1.is_closed());

        // Even while listener extra-channel budget is 100% full, a new connection from a
        // second IP can STILL open its exempt first channel!
        let mut c2 = mk_conn(&admission, &cfg, "10.0.0.2");
        assert!(matches!(
            open_std(&mut c2, 10)[0],
            Out::Send(AnyMessageOwned::Mining(
                MiningOwned::OpenStandardMiningChannelSuccess(_)
            ))
        ));
        // c2's 2nd channel (extra) is refused while extra budget is full.
        assert!(matches!(
            &open_std(&mut c2, 11)[0],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e)))
                if msg::text(&e.error_code) == "channel-capacity-exhausted"
        ));

        // Out-of-order close: closing c1's FIRST channel (channel_id 1) while others remain
        // open still frees 1 extra-channel slot (maintaining extra == len - 1).
        c1.on_message(
            msg::mining(MiningOwned::CloseChannel(CloseChannelOwned {
                channel_id: 1,
                reason_code: s255("done"),
            })),
            &eng,
        );
        assert!(matches!(
            open_std(&mut c2, 12)[0],
            Out::Send(AnyMessageOwned::Mining(
                MiningOwned::OpenStandardMiningChannelSuccess(_)
            ))
        ));

        // Closing c1 entirely frees all its remaining extra channels.
        c1.close_all(&eng);
        drop(c1);
        assert!(matches!(
            open_std(&mut c2, 13)[0],
            Out::Send(AnyMessageOwned::Mining(
                MiningOwned::OpenStandardMiningChannelSuccess(_)
            ))
        ));

        // Part 2: Default per-IP / IPv6 /64 extra-channel cap (1,024) when max_sessions_per_ip == 0.
        // One IP opening max extra channels cannot block a second IP's single-channel miners OR
        // multi-channel proxies.
        let large_cfg = StratumCfg {
            protocol: "sv2".into(),
            max_sessions: 4_096,
            max_sessions_per_ip: 0,
            max_workers_per_session: 256,
            start_difficulty: 1.0 / 65536.0,
            min_difficulty: 1.0 / 65536.0,
            ..StratumCfg::default()
        };
        let large_adm = Admission::new_sv2(&large_cfg);
        // 1,024 extra channels across 5 connections from the same IPv6 /64 subnet:
        // 4 connections * 255 extra = 1,020, then 5th connection gets 4 extra (total 1,024).
        let mut attacker_conns = Vec::new();
        let mut extra_opened = 0usize;
        for conn_idx in 0..5u16 {
            let ip = format!("2001:db8:abcd:1::{}", conn_idx + 1);
            let mut c = mk_conn(&large_adm, &large_cfg, &ip);
            let target_opens = if conn_idx < 4 { 256 } else { 5 };
            for i in 0..target_opens {
                // Refill open token bucket in test to open full 256 channels on one conn.
                c.open_bucket.tokens = OPEN_BURST;
                let out = open_std(&mut c, (i + 1) as u32);
                assert!(
                    matches!(
                        &out[0],
                        Out::Send(AnyMessageOwned::Mining(
                            MiningOwned::OpenStandardMiningChannelSuccess(_)
                        ))
                    ),
                    "conn {conn_idx} channel {i} expected success"
                );
                if i > 0 {
                    extra_opened += 1;
                }
            }
            attacker_conns.push(c);
        }
        assert_eq!(
            extra_opened,
            crate::stratum::SV2_DEFAULT_EXTRA_CHANNELS_PER_IP
        );

        // The 1,025th extra channel from the same IPv6 /64 is refused!
        let last_attacker = attacker_conns.last_mut().unwrap();
        last_attacker.open_bucket.tokens = OPEN_BURST;
        assert!(matches!(
            &open_std(last_attacker, 999)[0],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e)))
                if msg::text(&e.error_code) == "channel-capacity-exhausted"
        ));

        // Even a new connection from the SAME /64 can open its 1st (exempt) channel,
        // but its 2nd (extra) channel is blocked by the /64 extra-channel cap.
        let mut same_subnet = mk_conn(&large_adm, &large_cfg, "2001:db8:abcd:1::99");
        assert!(matches!(
            open_std(&mut same_subnet, 1)[0],
            Out::Send(AnyMessageOwned::Mining(
                MiningOwned::OpenStandardMiningChannelSuccess(_)
            ))
        ));
        assert!(matches!(
            &open_std(&mut same_subnet, 2)[0],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e)))
                if msg::text(&e.error_code) == "channel-capacity-exhausted"
        ));

        // A second IP (different IPv4 and different IPv6 /64) is completely unaffected:
        // both single-channel miners and multi-channel proxies succeed.
        for other_ip in ["10.99.0.1", "2001:db8:abcd:2::1"] {
            let mut honest = mk_conn(&large_adm, &large_cfg, other_ip);
            for req_id in 1..=10 {
                assert!(
                    matches!(
                        open_std(&mut honest, req_id)[0],
                        Out::Send(AnyMessageOwned::Mining(
                            MiningOwned::OpenStandardMiningChannelSuccess(_)
                        ))
                    ),
                    "honest {other_ip} channel {req_id} must succeed"
                );
            }
            honest.close_all(&eng);
        }
        for c in &mut attacker_conns {
            c.close_all(&eng);
        }
        same_subnet.close_all(&eng);
    }

    #[test]
    fn update_channel_raise_waits_for_new_space_and_credits_at_raised_diff() {
        let eng = StubEngine::default();
        let cfg = StratumCfg {
            protocol: "sv2".into(),
            start_difficulty: 16.0,
            min_difficulty: 1.0,
            max_difficulty: 0.0,
            vardiff_target_secs: 15,
            ..StratumCfg::default()
        };
        let mut c = Conn::new(cfg, None);
        c.record_initial_job(Path::Federation, sample_job(1, 0x11));
        c.on_message(setup_msg(0), &eng);

        let open_out = c.on_message(
            msg::mining(MiningOwned::OpenStandardMiningChannel(
                OpenStandardMiningChannelOwned {
                    request_id: 1,
                    user_identity: s255("alice.rig"),
                    nominal_hash_rate: 0.0,
                    max_target: msg::u256(&[0xff; 32]),
                },
            )),
            &eng,
        );
        let cid = match &open_out[0] {
            Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenStandardMiningChannelSuccess(
                ok,
            ))) => ok.channel_id,
            _ => panic!("expected open success"),
        };
        let job1_id = match &open_out[1] {
            Out::Send(AnyMessageOwned::Mining(MiningOwned::NewMiningJob(j))) => j.job_id,
            _ => panic!("expected initial job"),
        };
        assert_eq!(
            c.channels[&cid].session.credit_sv2(job1_id),
            Some((1, 16.0))
        );

        // Unchanged difficulty -> no-op (nothing sent).
        let same_hr = (16.0 * 4_294_967_296.0 / 15.0) as f32;
        let out = c.on_message(
            msg::mining(MiningOwned::UpdateChannel(UpdateChannelOwned {
                channel_id: cid,
                nominal_hash_rate: same_hr,
                maximum_target: msg::u256(&[0xff; 32]),
            })),
            &eng,
        );
        assert!(out.is_empty(), "unchanged UpdateChannel must be a no-op");

        // Advance past per-channel UpdateChannel cooldown before raising.
        c.channels.get_mut(&cid).unwrap().last_update =
            Some(Instant::now() - UPDATE_COOLDOWN - Duration::from_secs(1));

        // Raise difficulty to ~256: must NOT emit a bare SetTarget on space 1.
        let high_hr = (256.0 * 4_294_967_296.0 / 15.0) as f32;
        let out = c.on_message(
            msg::mining(MiningOwned::UpdateChannel(UpdateChannelOwned {
                channel_id: cid,
                nominal_hash_rate: high_hr,
                maximum_target: msg::u256(&[0xff; 32]),
            })),
            &eng,
        );
        assert!(
            out.is_empty(),
            "upward UpdateChannel must wait for next new-space job"
        );
        assert!(
            c.channels[&cid].client_raised,
            "upward UpdateChannel must mark channel client_raised"
        );
        assert_eq!(
            c.channels[&cid].session.credit_sv2(job1_id),
            Some((1, 16.0))
        );

        // Next job in a new header space (space 2) carries SetTarget(raised) + NewMiningJob
        // atomically and credits shares on job 2 at the raised difficulty (~256).
        let feed_out = c.on_feed(Path::Federation, Some(sample_job(2, 0x11)), &eng);
        assert!(matches!(
            &feed_out[0],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::SetTarget(t)))
                if t.channel_id == cid
        ));
        let job2_id = match &feed_out[1] {
            Out::Send(AnyMessageOwned::Mining(MiningOwned::NewMiningJob(j))) => j.job_id,
            other => panic!(
                "expected NewMiningJob after SetTarget, got {}",
                out_kind(other)
            ),
        };
        let (_, credited2) = c.channels[&cid].session.credit_sv2(job2_id).unwrap();
        assert!(
            (credited2 - 256.0).abs() < 1.0,
            "job 2 must credit at raised difficulty (~256), got {credited2}"
        );

        // Immediate UpdateChannel within 5s cooldown is silently ignored (no error, no unhandled).
        let low_hr = (4.0 * 4_294_967_296.0 / 15.0) as f32;
        let ignored = c.on_message(
            msg::mining(MiningOwned::UpdateChannel(UpdateChannelOwned {
                channel_id: cid,
                nominal_hash_rate: low_hr,
                maximum_target: msg::u256(&[0xff; 32]),
            })),
            &eng,
        );
        assert!(
            ignored.is_empty(),
            "UpdateChannel within cooldown must be ignored"
        );
        assert_eq!(c.unhandled, 0);

        // Once cooldown elapses, lowering difficulty below current space (256 -> 4) emits
        // SetTarget + fresh job immediately.
        c.channels.get_mut(&cid).unwrap().last_update =
            Some(Instant::now() - UPDATE_COOLDOWN - Duration::from_secs(1));
        let low_out = c.on_message(
            msg::mining(MiningOwned::UpdateChannel(UpdateChannelOwned {
                channel_id: cid,
                nominal_hash_rate: low_hr,
                maximum_target: msg::u256(&[0xff; 32]),
            })),
            &eng,
        );
        assert!(matches!(
            &low_out[0],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::SetTarget(_)))
        ));
        let job2_low_id = match &low_out[1] {
            Out::Send(AnyMessageOwned::Mining(MiningOwned::NewMiningJob(j))) => j.job_id,
            other => panic!("expected renotified job, got {}", out_kind(other)),
        };
        let (_, credited_low) = c.channels[&cid].session.credit_sv2(job2_low_id).unwrap();
        assert!(
            (credited_low - 4.0).abs() < 0.1,
            "lowered job must credit at ~4, got {credited_low}"
        );
    }

    fn out_kind(o: &Out) -> &'static str {
        match o {
            Out::Send(m) => msg::name(m),
            Out::SubmitShare(_) => "SubmitShare",
            Out::Close(_) => "Close",
        }
    }

    #[test]
    fn multi_channel_proxy_open_burst_close_unthrottled_and_per_channel_update_cooldown() {
        let eng = StubEngine::default();
        let cfg = StratumCfg {
            protocol: "sv2".into(),
            max_workers_per_session: 256,
            start_difficulty: 16.0,
            min_difficulty: 1.0,
            max_difficulty: 0.0,
            ..StratumCfg::default()
        };
        let mut c = Conn::new(cfg, None);
        c.record_initial_job(Path::Federation, sample_job(1, 0x11));
        c.on_message(setup_msg(0), &eng);

        // 1. Burst of 64 OpenExtendedMiningChannel requests succeeds immediately.
        let mut cids = Vec::with_capacity(64);
        for req_id in 1..=64u32 {
            let out = c.on_message(
                msg::mining(MiningOwned::OpenExtendedMiningChannel(
                    OpenExtendedMiningChannelOwned {
                        request_id: req_id,
                        user_identity: s255("alice.rig"),
                        nominal_hash_rate: 0.0,
                        max_target: msg::u256(&[0xff; 32]),
                        min_extranonce_size: 4,
                    },
                )),
                &eng,
            );
            let cid = match &out[0] {
                Out::Send(AnyMessageOwned::Mining(
                    MiningOwned::OpenExtendedMiningChannelSuccess(ok),
                )) => ok.channel_id,
                other => panic!(
                    "burst open {req_id} expected success, got {}",
                    out_kind(other)
                ),
            };
            cids.push(cid);
        }

        // 2. Excess opens past burst=64 return OpenMiningChannelError("rate-limit-exceeded")
        //    WITHOUT incrementing `unhandled` or closing the proxy connection.
        for req_id in 65..=100u32 {
            let out = c.on_message(
                msg::mining(MiningOwned::OpenStandardMiningChannel(
                    OpenStandardMiningChannelOwned {
                        request_id: req_id,
                        user_identity: s255("alice.rig"),
                        nominal_hash_rate: 0.0,
                        max_target: msg::u256(&[0xff; 32]),
                    },
                )),
                &eng,
            );
            assert!(matches!(
                &out[0],
                Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e)))
                    if e.request_id == req_id && msg::text(&e.error_code) == "rate-limit-exceeded"
            ));
            assert!(!c.is_closed());
            assert_eq!(c.unhandled, 0);
        }

        // 3. Repeated invalid-user-identity opens behind a healthy proxy never kill the connection.
        c.open_bucket.tokens = OPEN_BURST;
        for req_id in 200..=230u32 {
            let out = c.on_message(
                msg::mining(MiningOwned::OpenStandardMiningChannel(
                    OpenStandardMiningChannelOwned {
                        request_id: req_id,
                        user_identity: s255("baduser"),
                        nominal_hash_rate: 0.0,
                        max_target: msg::u256(&[0xff; 32]),
                    },
                )),
                &eng,
            );
            assert!(matches!(
                &out[0],
                Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e)))
                    if msg::text(&e.error_code) == "invalid-user-identity"
            ));
            assert!(!c.is_closed());
            assert_eq!(c.unhandled, 0);
        }

        // 4. UpdateChannel uses independent per-channel 5s cooldown (does not share open_bucket,
        //    does not increment unhandled).
        c.open_bucket.tokens = 0.0; // Completely empty open bucket!
        let low_hr = (4.0 * 4_294_967_296.0 / 15.0) as f32;
        for &cid in &cids[..20] {
            let out = c.on_message(
                msg::mining(MiningOwned::UpdateChannel(UpdateChannelOwned {
                    channel_id: cid,
                    nominal_hash_rate: low_hr,
                    maximum_target: msg::u256(&[0xff; 32]),
                })),
                &eng,
            );
            assert!(
                matches!(
                    &out[0],
                    Out::Send(AnyMessageOwned::Mining(MiningOwned::SetTarget(t)))
                        if t.channel_id == cid
                ),
                "first UpdateChannel on channel {cid} must succeed even with empty open_bucket"
            );
            // Rapid repeat on same channel is ignored cleanly without error or unhandled.
            let repeat = c.on_message(
                msg::mining(MiningOwned::UpdateChannel(UpdateChannelOwned {
                    channel_id: cid,
                    nominal_hash_rate: low_hr,
                    maximum_target: msg::u256(&[0xff; 32]),
                })),
                &eng,
            );
            assert!(repeat.is_empty());
            assert_eq!(c.unhandled, 0);
        }

        // 5. Valid CloseChannel is NEVER rate-limited even with open_bucket == 0.0:
        //    all 64 channels close immediately and free their slots.
        assert_eq!(c.open_bucket.tokens, 0.0);
        for &cid in &cids {
            let out = c.on_message(
                msg::mining(MiningOwned::CloseChannel(CloseChannelOwned {
                    channel_id: cid,
                    reason_code: s255("done"),
                })),
                &eng,
            );
            assert!(out.is_empty());
            assert!(!c.is_closed());
            assert_eq!(c.unhandled, 0);
        }
        assert!(c.channels.is_empty());

        // 6. Unknown-channel UpdateChannel IS a protocol violation and closes at MAX_UNHANDLED.
        for i in 1..=MAX_UNHANDLED {
            let out = c.on_message(
                msg::mining(MiningOwned::UpdateChannel(UpdateChannelOwned {
                    channel_id: 99_999,
                    nominal_hash_rate: 1.0,
                    maximum_target: msg::u256(&[0xff; 32]),
                })),
                &eng,
            );
            assert!(matches!(
                &out[0],
                Out::Send(AnyMessageOwned::Mining(MiningOwned::UpdateChannelError(e)))
                    if msg::text(&e.error_code) == "invalid-channel-id"
            ));
            if i < MAX_UNHANDLED {
                assert!(!c.is_closed(), "step {i}");
            } else {
                assert!(c.is_closed());
                assert!(matches!(out.last(), Some(Out::Close(_))));
            }
        }
    }

    #[test]
    fn sv2_open_idle_and_new_tip_reserve_the_channel_job() {
        let clock = hubledger::util::Clock::starting_at(20400 * 86_400_000);
        let eng = Arc::new(std::sync::Mutex::new(
            crate::engine::split_auto::test_engine(clock.clone(), Default::default()),
        ));
        let cfg = StratumCfg {
            protocol: "sv2".into(),
            path: "split".into(),
            ..Default::default()
        };
        let mut c = Conn::new(cfg, None);
        c.peer = Some("127.0.0.1".parse().unwrap());
        c.record_initial_job(Path::Federation, sample_job(1, 0x11));
        c.on_message(setup_msg(0), &eng);
        let identity = format!(
            "{}.rig?split=90",
            hubledger::SigningKey::from_seed("channel").pubkey().hex()
        );
        let out = c.on_message(
            msg::mining(MiningOwned::OpenStandardMiningChannel(
                OpenStandardMiningChannelOwned {
                    request_id: 1,
                    user_identity: s255(&identity),
                    nominal_hash_rate: 0.0,
                    max_target: msg::u256(&[0xff; 32]),
                },
            )),
            &eng,
        );
        assert!(!out.is_empty());
        let ch = c.channels.values().next().expect("open channel");
        let sid = ch.session.id();
        let reservation = || eng.lock().unwrap().reservation(sid);
        let first = reservation().unwrap();
        assert_eq!(first.1, Path::Federation);
        clock.advance_ms(100);
        assert!(c.on_idle_tick(&eng).is_empty());
        assert_eq!(reservation().unwrap(), first);
        assert!(!c
            .on_feed(Path::Upstream, Some(sample_job(2, 0x22)), &eng)
            .is_empty());
        let second = reservation().unwrap();
        assert_eq!(second.1, Path::Upstream);
        assert!(second.0 > first.0);
        c.close_all(&eng);
        assert!(reservation().is_none());
    }

    #[test]
    fn idle_vardiff_halving_refreshes_heard_unless_client_raised() {
        let eng = StubEngine::default();
        let cfg = StratumCfg {
            protocol: "sv2".into(),
            start_difficulty: 1024.0,
            min_difficulty: 1.0,
            max_difficulty: 0.0,
            vardiff_target_secs: 1,
            idle_timeout_secs: 10,
            ..StratumCfg::default()
        };
        let mut c = Conn::new(cfg, None);
        c.record_initial_job(Path::Federation, sample_job(1, 0x11));
        c.on_message(setup_msg(0), &eng);
        let open_out = c.on_message(
            msg::mining(MiningOwned::OpenStandardMiningChannel(
                OpenStandardMiningChannelOwned {
                    request_id: 1,
                    user_identity: s255("alice.rig"),
                    nominal_hash_rate: 0.0,
                    max_target: msg::u256(&[0xff; 32]),
                },
            )),
            &eng,
        );
        let cid = match &open_out[0] {
            Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenStandardMiningChannelSuccess(
                ok,
            ))) => ok.channel_id,
            _ => panic!("expected open success"),
        };

        // 1. Slow miner initial descent (client_raised == false): idle vardiff halving
        //    DOES refresh `c.heard`, matching SV1's documented guarantee.
        let heard_before = Instant::now() - Duration::from_secs(6);
        c.heard = heard_before;
        let ch = c.channels.get_mut(&cid).unwrap();
        ch.session.heard = heard_before;
        ch.session
            .set_last_share_for_test(Instant::now() - Duration::from_secs(10));
        let out = c.on_idle_tick(&eng);
        assert!(
            matches!(
                &out[0],
                Out::Send(AnyMessageOwned::Mining(MiningOwned::SetTarget(_)))
            ),
            "expected idle vardiff halving to emit SetTarget"
        );
        assert!(
            c.heard > heard_before,
            "initial slow-miner idle vardiff halving must refresh Conn::heard"
        );
        assert!(!c.is_closed());

        // 2. Client raises difficulty via UpdateChannel (client_raised == true) and a new
        //    header space adopts the raised difficulty: subsequent idle vardiff halving must
        //    NOT refresh `c.heard`.
        let raise_hr = (2048.0 * 4_294_967_296.0) as f32;
        c.on_message(
            msg::mining(MiningOwned::UpdateChannel(UpdateChannelOwned {
                channel_id: cid,
                nominal_hash_rate: raise_hr,
                maximum_target: msg::u256(&[0xff; 32]),
            })),
            &eng,
        );
        assert!(c.channels[&cid].client_raised);
        let _ = c.on_feed(Path::Federation, Some(sample_job(2, 0x11)), &eng);

        let heard_after_raise = Instant::now() - Duration::from_secs(6);
        c.heard = heard_after_raise;
        c.channels
            .get_mut(&cid)
            .unwrap()
            .session
            .set_last_share_for_test(Instant::now() - Duration::from_secs(10));
        let out = c.on_idle_tick(&eng);
        assert!(matches!(
            &out[0],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::SetTarget(_)))
        ));
        assert_eq!(
            c.heard, heard_after_raise,
            "idle vardiff halving after client UpdateChannel raise must NOT refresh Conn::heard"
        );

        // 3. Submitting an accepted share clears `client_raised` back to false.
        let accepted = Accepted {
            share_hash: Key32([0; 32]),
            credited_compact: 0x1d00_ffff,
            meets_federation: false,
            meets_bitcoin: false,
            block_result: None,
        };
        let _ = c.on_share_result(cid, 1, 16.0, Ok(accepted));
        assert!(
            !c.channels[&cid].client_raised,
            "accepted share must clear client_raised"
        );

        // 4. Once c.heard passes idle_timeout_secs without shares, the connection closes cleanly.
        c.heard = Instant::now() - Duration::from_secs(15);
        let out = c.on_idle_tick(&eng);
        assert!(c.is_closed());
        assert!(matches!(
            out.as_slice(),
            [Out::Close("no share accepted in time")]
        ));
    }

    #[test]
    fn version_rolling_negotiation_and_narrow_mask() {
        let eng = StubEngine::default();
        let cfg = StratumCfg {
            protocol: "sv2".into(),
            path: "upstream".into(),
            start_difficulty: 1.0 / 65536.0,
            min_difficulty: 1.0 / 65536.0,
            ..StratumCfg::default()
        };

        // Upstream SV1 pool with zero/narrow version_mask refuses REQUIRES_VERSION_ROLLING.
        let mut narrow_job = (*sample_job(1, 0x22)).clone();
        narrow_job.version_mask = Some(0x00ff_e000);
        let narrow_job = Arc::new(narrow_job);

        let mut c = Conn::new(cfg.clone(), None);
        c.record_initial_job(Path::Upstream, narrow_job.clone());
        let out = c.on_message(setup_msg(MINING_FLAG_REQUIRES_VERSION_ROLLING), &eng);
        assert!(c.is_closed());
        assert!(matches!(
            &out[0],
            Out::Send(AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionError(e)))
                if e.flags == MINING_FLAG_REQUIRES_VERSION_ROLLING
                    && msg::text(&e.error_code) == "unsupported-feature-flags"
        ));

        // Without REQUIRES_VERSION_ROLLING, SetupConnection succeeds with REQUIRES_FIXED_VERSION
        // and Extended jobs advertise version_rolling_allowed = false.
        let mut c = Conn::new(cfg.clone(), None);
        c.record_initial_job(Path::Upstream, narrow_job.clone());
        let out = c.on_message(setup_msg(0), &eng);
        assert!(!c.is_closed());
        assert!(matches!(
            &out[0],
            Out::Send(AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionSuccess(ok)))
                if ok.flags == MINING_SUCCESS_FLAG_REQUIRES_FIXED_VERSION
        ));
        let open_out = c.on_message(
            msg::mining(MiningOwned::OpenExtendedMiningChannel(
                OpenExtendedMiningChannelOwned {
                    request_id: 1,
                    user_identity: s255("alice.ext"),
                    nominal_hash_rate: 0.0,
                    max_target: msg::u256(&[0xff; 32]),
                    min_extranonce_size: 4,
                },
            )),
            &eng,
        );
        assert!(matches!(
            &open_out[1],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(j)))
                if !j.version_rolling_allowed
        ));

        // Mid-connection narrow-mask job on an Extended channel also sets
        // version_rolling_allowed = false and rejects rolled version bits.
        let mut c = Conn::new(cfg, None);
        c.record_initial_job(Path::Upstream, sample_job(1, 0x11));
        c.on_message(setup_msg(MINING_FLAG_REQUIRES_VERSION_ROLLING), &eng);
        let open_out = c.on_message(
            msg::mining(MiningOwned::OpenExtendedMiningChannel(
                OpenExtendedMiningChannelOwned {
                    request_id: 1,
                    user_identity: s255("alice.ext"),
                    nominal_hash_rate: 0.0,
                    max_target: msg::u256(&[0xff; 32]),
                    min_extranonce_size: 4,
                },
            )),
            &eng,
        );
        let cid = match &open_out[0] {
            Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenExtendedMiningChannelSuccess(
                ok,
            ))) => ok.channel_id,
            _ => panic!("expected extended open success"),
        };
        assert!(matches!(
            &open_out[1],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(j)))
                if j.version_rolling_allowed
        ));
        let mut mid_narrow = (*sample_job(2, 0x11)).clone();
        mid_narrow.version_mask = Some(0x00ff_e000);
        let feed_out = c.on_feed(Path::Upstream, Some(Arc::new(mid_narrow)), &eng);
        let narrow_job_id = match &feed_out[0] {
            Out::Send(AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(j))) => {
                assert!(
                    !j.version_rolling_allowed,
                    "narrower-than-BIP320 mask must advertise version_rolling_allowed = false"
                );
                j.job_id
            }
            other => panic!("expected NewExtendedMiningJob, got {}", out_kind(other)),
        };
        let sub_out = c.on_message(
            msg::mining(MiningOwned::SubmitSharesExtended(
                SubmitSharesExtendedOwned {
                    channel_id: cid,
                    sequence_number: 1,
                    job_id: narrow_job_id,
                    nonce: 0,
                    ntime: 1_760_000_002,
                    version: 0x2000_2000,
                    extranonce: msg::b032(vec![0, 0, 0, 1]).unwrap(),
                },
            )),
            &eng,
        );
        assert!(matches!(
            &sub_out[0],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::SubmitSharesError(e)))
                if msg::text(&e.error_code) == "version-rolling-not-allowed"
        ));
    }

    /// S1 regression: an SV2 account channel floors its difficulty at
    /// `pool_ceiling / 32` when receiving an Arrangement 2 account `Upstream`
    /// job and refuses `UpdateChannel` attempts to drop below that floor.
    #[test]
    fn account_channel_floors_target_at_pool_ceiling_div_32() {
        let cfg = StratumCfg {
            protocol: "sv2".into(),
            path: "split".into(),
            start_difficulty: 16.0,
            min_difficulty: 1.0,
            max_difficulty: 0.0,
            ..Default::default()
        };
        let eng = StubEngine::default();
        let mut c = Conn::new(cfg, None);
        c.on_message(setup_msg(MINING_FLAG_REQUIRES_VERSION_ROLLING), &eng);

        // Open a standard channel and attach an Arrangement 2 account_id.
        let open_out = c.on_message(
            msg::mining(MiningOwned::OpenStandardMiningChannel(
                OpenStandardMiningChannelOwned {
                    request_id: 1,
                    user_identity: s255("alice.rig?split=50"),
                    nominal_hash_rate: 0.0,
                    max_target: msg::u256(&[0xff; 32]),
                },
            )),
            &eng,
        );
        let cid = match &open_out[0] {
            Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenStandardMiningChannelSuccess(
                ok,
            ))) => ok.channel_id,
            _ => panic!("expected standard open success"),
        };
        c.channels.get_mut(&cid).unwrap().session.account_id = Some(Key32([0x77; 32]));

        // Deliver an account upstream job with pool ceiling 32_768 -> floored to 1_024!
        let mut acct_job = (*sample_job(10, 0x22)).clone();
        acct_job.max_difficulty = Some(32_768.0);
        let out = c.on_account_job(cid, Some(Arc::new(acct_job)), &eng);
        assert!(
            matches!(
                &out[0],
                Out::Send(AnyMessageOwned::Mining(MiningOwned::SetTarget(t)))
                    if (difficulty_from_target(U256::from_little_endian(&msg::hash(&t.maximum_target))) - 1024.0).abs() < 1.0
            ),
            "expected SetTarget(~1024.0), got {:?}",
            out.iter().map(out_kind).collect::<Vec<_>>()
        );
        assert_eq!(c.channels[&cid].session.diff, 1024.0);

        // Downstream UpdateChannel requesting tiny nominal_hash_rate cannot drop below floor.
        let upd_out = c.on_message(
            msg::mining(MiningOwned::UpdateChannel(UpdateChannelOwned {
                channel_id: cid,
                nominal_hash_rate: 1.0,
                maximum_target: msg::u256(&[0xff; 32]),
            })),
            &eng,
        );
        assert!(upd_out.is_empty());
        assert_eq!(c.channels[&cid].session.diff, 1024.0);
    }

    /// P-M6: A downstream SV2 fixed-version Standard channel stays valid when a
    /// later narrower upstream SV1 mask arrives; conversely, a Standard channel
    /// that negotiated full version rolling closes cleanly to force
    /// `SetupConnection` renegotiation when a narrower SV1 mask arrives.
    #[test]
    fn p_m6_narrow_upstream_mask_renegotiates_standard_and_keeps_fixed_version() {
        let eng = StubEngine::default();
        let cfg = StratumCfg {
            protocol: "sv2".into(),
            path: "upstream".into(),
            start_difficulty: 1.0 / 65536.0,
            min_difficulty: 1.0 / 65536.0,
            ..StratumCfg::default()
        };

        let mut narrow1 = (*sample_job(1, 0x11)).clone();
        narrow1.version_mask = Some(0x00ff_e000);
        let narrow1 = Arc::new(narrow1);

        let mut narrower2 = (*sample_job(2, 0x22)).clone();
        narrower2.version_mask = Some(0x0000_2000);
        let narrower2 = Arc::new(narrower2);

        // 1. Fixed-version Standard channel (negotiated REQUIRES_FIXED_VERSION)
        // must NOT be invalidated by an even narrower upstream SV1 mask later.
        let mut fixed = Conn::new(cfg.clone(), None);
        fixed.record_initial_job(Path::Upstream, narrow1.clone());
        let setup_out = fixed.on_message(setup_msg(0), &eng);
        assert!(matches!(
            &setup_out[0],
            Out::Send(AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionSuccess(ok)))
                if ok.flags == MINING_SUCCESS_FLAG_REQUIRES_FIXED_VERSION
        ));
        let open_out = fixed.on_message(
            msg::mining(MiningOwned::OpenStandardMiningChannel(
                OpenStandardMiningChannelOwned {
                    request_id: 1,
                    user_identity: s255("alice.std"),
                    nominal_hash_rate: 0.0,
                    max_target: msg::u256(&[0xff; 32]),
                },
            )),
            &eng,
        );
        let cid = match &open_out[0] {
            Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenStandardMiningChannelSuccess(
                ok,
            ))) => ok.channel_id,
            _ => panic!("expected standard open success"),
        };
        let feed_out = fixed.on_feed(Path::Upstream, Some(narrower2.clone()), &eng);
        assert!(
            !fixed.is_closed(),
            "fixed-version Standard channel must stay open"
        );
        let job2_id = match &feed_out[0] {
            Out::Send(AnyMessageOwned::Mining(MiningOwned::NewMiningJob(j))) => j.job_id,
            other => panic!("expected NewMiningJob, got {}", out_kind(other)),
        };
        // Unrolled share on the narrower job is accepted for submission; rolled share rejected.
        let ok_sub = fixed.on_message(
            msg::mining(MiningOwned::SubmitSharesStandard(
                SubmitSharesStandardOwned {
                    channel_id: cid,
                    sequence_number: 1,
                    job_id: job2_id,
                    nonce: 0,
                    ntime: 1_760_000_002,
                    version: 0x2000_0000,
                },
            )),
            &eng,
        );
        assert!(matches!(&ok_sub[0], Out::SubmitShare(_)));
        let rolled_sub = fixed.on_message(
            msg::mining(MiningOwned::SubmitSharesStandard(
                SubmitSharesStandardOwned {
                    channel_id: cid,
                    sequence_number: 2,
                    job_id: job2_id,
                    nonce: 0,
                    ntime: 1_760_000_002,
                    version: 0x2000_2000,
                },
            )),
            &eng,
        );
        assert!(matches!(
            &rolled_sub[0],
            Out::Send(AnyMessageOwned::Mining(MiningOwned::SubmitSharesError(e)))
                if msg::text(&e.error_code) == "version-rolling-not-allowed"
        ));

        // 2. Full-VR Standard channel (SetupConnectionSuccess flags=0 before
        // narrow mask arrived) closes cleanly on a later narrow-mask job so the
        // miner reconnects and negotiates REQUIRES_FIXED_VERSION.
        let mut full_vr = Conn::new(cfg, None);
        full_vr.record_initial_job(Path::Upstream, sample_job(1, 0x11));
        let setup_out = full_vr.on_message(setup_msg(0), &eng);
        assert!(matches!(
            &setup_out[0],
            Out::Send(AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionSuccess(ok)))
                if ok.flags == 0
        ));
        let open_out = full_vr.on_message(
            msg::mining(MiningOwned::OpenStandardMiningChannel(
                OpenStandardMiningChannelOwned {
                    request_id: 1,
                    user_identity: s255("bob.std"),
                    nominal_hash_rate: 0.0,
                    max_target: msg::u256(&[0xff; 32]),
                },
            )),
            &eng,
        );
        let bob_cid = match &open_out[0] {
            Out::Send(AnyMessageOwned::Mining(MiningOwned::OpenStandardMiningChannelSuccess(
                ok,
            ))) => ok.channel_id,
            _ => panic!("expected standard open success"),
        };
        let mut mid_narrow = (*sample_job(3, 0x33)).clone();
        mid_narrow.version_mask = Some(0x00ff_e000);
        let feed_out = full_vr.on_feed(Path::Upstream, Some(Arc::new(mid_narrow)), &eng);
        assert!(
            full_vr.is_closed(),
            "full-VR Standard connection must close to renegotiate REQUIRES_FIXED_VERSION"
        );
        assert!(feed_out.iter().any(|o| matches!(
            o,
            Out::Send(AnyMessageOwned::Mining(MiningOwned::CloseChannel(c)))
                if c.channel_id == bob_cid && msg::text(&c.reason_code) == "version-rolling-not-allowed"
        )));
        assert!(feed_out.iter().any(|o| matches!(o, Out::Close(_))));
    }
}
