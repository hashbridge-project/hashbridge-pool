//! Hub HTTP API (spec §9, Reference schemas "API schemas"). Every successful
//! response except /health and /metrics is a signed envelope; errors are not signed.
//!
//! The stratum server shares the engine's lock, so no request may hold it for long
//! or wait on bitcoind under it. The lists that read many rows (`/snapshots`,
//! `/hubshares`, the hub-share proofs) read the database on the API's own
//! connection and sign outside the lock; `/health` and a binding go by the tip the
//! engine last read; and the rate limit keeps its own state.
//!
//! The rate limit counts per client: the TCP peer, or behind a proxy named in
//! `[api] trusted_proxies`, the address the proxy says it heard from
//! (`X-Forwarded-For`), an IPv6 client by its /64.

mod ehash;

use crate::engine::bindings::MAX_BINDING_BYTES;
use crate::nip98;
use crate::store::Store;
use crate::{Engine, SharedEngine};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as AxPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hubledger::canon::Envelope;
use hubledger::keys::{address_miner_id, parse_miner_id};
use hubledger::nostr::Event;
use hubledger::types::Path;
use hubledger::util::now_ms;
use hubledger::Key32;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Unauthorized(String),
    NotFound(String),
    Gone(String),
    RateLimited,
    ModeDisabled(String),
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, msg) = match self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m),
            ApiError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, "unauthorized", m),
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, "not_found", m),
            ApiError::Gone(m) => (StatusCode::GONE, "gone", m),
            ApiError::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "slow down".into(),
            ),
            ApiError::ModeDisabled(m) => (StatusCode::NOT_IMPLEMENTED, "mode_disabled", m),
            ApiError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, "internal", m),
        };
        let mut r = (
            status,
            Json(json!({ "error": { "code": code, "message": msg } })),
        )
            .into_response();
        if status == StatusCode::TOO_MANY_REQUESTS {
            r.headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
        }
        r
    }
}

#[derive(Clone)]
struct NodeApiCfg {
    url: String,
    user: Option<String>,
    password: Option<String>,
    chain: String,
    share_interval_secs: u64,
}

type CachedHubStats = Arc<Mutex<Option<(std::time::Instant, Value)>>>;
type CachedFedStats = Arc<Mutex<Option<(std::time::Instant, Option<Value>)>>>;

/// Maximum distinct client IP buckets tracked in a single 1-second window.
const MAX_RATE_LIMIT_ENTRIES: usize = 10_000;

/// Fixed 1-second window per-IP rate limiter with O(1) rollover and a hard
/// cardinality cap so unauthenticated IP floods cannot trigger O(N) scans or
/// unbounded map growth.
#[derive(Default)]
struct RateLimiter {
    window_sec: u64,
    counts: HashMap<IpAddr, u32>,
}

impl RateLimiter {
    fn allow(&mut self, who: IpAddr, sec: u64, rps: u32) -> bool {
        if self.window_sec != sec {
            self.counts.clear();
            self.window_sec = sec;
        }
        if let Some(count) = self.counts.get_mut(&who) {
            *count = count.saturating_add(1);
            return *count <= rps;
        }
        if self.counts.len() >= MAX_RATE_LIMIT_ENTRIES {
            return false;
        }
        self.counts.insert(who, 1);
        true
    }
}

/// Clears a single-flight refresh flag on drop (including async cancellation).
struct FlagGuard(Arc<std::sync::atomic::AtomicBool>);

impl Drop for FlagGuard {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

#[derive(Clone)]
pub struct ApiState {
    pub engine: SharedEngine,
    /// The API's own connection to the hub's database. `None` for one in memory,
    /// which has no second connection: those reads take the engine lock.
    reader: Option<Arc<Mutex<Store>>>,
    limiter: Arc<Mutex<RateLimiter>>,
    /// `[api] rate_limit_rps`, read once: the limit never waits on the engine.
    rps: u32,
    proxies: Arc<Proxies>,
    node_api: Option<NodeApiCfg>,
    hub_stats: CachedHubStats,
    hub_refreshing: Arc<std::sync::atomic::AtomicBool>,
    fed_stats: CachedFedStats,
    fed_refreshing: Arc<std::sync::atomic::AtomicBool>,
}

type ApiResult = Result<Response, ApiError>;

/// Run `f` on the hub's database, off the engine lock: on the API's own connection,
/// or for a database in memory, under the lock on a blocking thread all the same.
async fn read_store<T, F>(s: &ApiState, f: F) -> Result<T, ApiError>
where
    F: FnOnce(&Store) -> T + Send + 'static,
    T: Send + 'static,
{
    let (engine, reader) = (s.engine.clone(), s.reader.clone());
    tokio::task::spawn_blocking(move || match reader {
        Some(r) => f(&r.lock().unwrap_or_else(|p| p.into_inner())),
        None => f(engine.lock().unwrap().store()),
    })
    .await
    .map_err(|e| ApiError::Internal(format!("reading the database: {e}")))
}

/// An `[api] trusted_proxies` entry: an address or CIDR block, or a host name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedProxy {
    Net(IpAddr, u8),
    Host(String),
}

impl TrustedProxy {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (addr, len) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        if let Ok(ip) = addr.parse::<IpAddr>() {
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len = match len {
                None => max,
                Some(l) => l
                    .parse::<u8>()
                    .ok()
                    .filter(|l| *l <= max)
                    .ok_or_else(|| format!("a CIDR block with a prefix of 0 to {max} bits"))?,
            };
            let canon = ip.to_canonical();
            if ip.is_ipv6() && canon.is_ipv4() {
                let v4_len = len.checked_sub(96).ok_or_else(|| {
                    "an IPv4-mapped block needs a prefix of 96 to 128 bits".to_string()
                })?;
                return Ok(Self::Net(canon, v4_len));
            }
            return Ok(Self::Net(canon, len));
        }
        let host_ok = !s.is_empty()
            && s.len() <= 253
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
        if len.is_none() && host_ok {
            return Ok(Self::Host(s.to_string()));
        }
        Err("an address, a CIDR block or a host name".into())
    }
}

fn net_contains(net: IpAddr, len: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let Some(shift) = 32u32.checked_sub(u32::from(len)) else {
                return false;
            };
            let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let Some(shift) = 128u32.checked_sub(u32::from(len)) else {
                return false;
            };
            let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

/// The trusted proxies: the blocks as configured, and the addresses the host names
/// last resolved to.
#[derive(Debug, Default)]
struct Proxies {
    nets: Vec<(IpAddr, u8)>,
    hosts: Vec<String>,
    resolved: RwLock<HashMap<String, Vec<IpAddr>>>,
}

impl Proxies {
    fn new(entries: &[String]) -> Self {
        let mut p = Proxies::default();
        for e in entries {
            match TrustedProxy::parse(e) {
                Ok(TrustedProxy::Net(ip, len)) => p.nets.push((ip.to_canonical(), len)),
                Ok(TrustedProxy::Host(h)) => p.hosts.push(h),
                // The config was validated: nothing else gets here.
                Err(e) => tracing::warn!("api.trusted_proxies: {e}"),
            }
        }
        p
    }

    fn trusts(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.nets.iter().any(|(n, len)| net_contains(*n, *len, ip))
            || self
                .resolved
                .read()
                .unwrap()
                .values()
                .any(|a| a.contains(&ip))
    }
}

const PROXY_REFRESH_OK: Duration = Duration::from_secs(30);
const PROXY_REFRESH_RETRY: Duration = Duration::from_secs(1);

/// Refresh all configured proxy hostnames using `lookup`. A name that does not
/// resolve keeps the addresses it last had (its container may be restarting),
/// and causes the next check to retry after [`PROXY_REFRESH_RETRY`] (1 s)
/// instead of waiting [`PROXY_REFRESH_OK`] (30 s).
async fn resolve_proxies_once<F, Fut>(p: &Proxies, mut lookup: F) -> Duration
where
    F: FnMut(&str) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<Vec<IpAddr>>>,
{
    let mut any_unresolved = false;
    for h in &p.hosts {
        match lookup(h).await {
            Ok(ips) if !ips.is_empty() => {
                let canonical: Vec<IpAddr> = ips.into_iter().map(|ip| ip.to_canonical()).collect();
                p.resolved.write().unwrap().insert(h.clone(), canonical);
            }
            _ => {
                any_unresolved = true;
            }
        }
    }
    if any_unresolved {
        PROXY_REFRESH_RETRY
    } else {
        PROXY_REFRESH_OK
    }
}

/// Look the proxies' host names up now and periodically (every 1 s while any
/// hostname is unresolved, every 30 s once all resolve). A name that does not
/// resolve keeps the addresses it last had: its container may be restarting.
async fn resolve_proxies(p: Arc<Proxies>) {
    loop {
        let wait = resolve_proxies_once(&p, |h| {
            let host = h.to_string();
            async move {
                let addrs = tokio::net::lookup_host((host.as_str(), 0)).await?;
                Ok(addrs.map(|a| a.ip()).collect())
            }
        })
        .await;
        tokio::time::sleep(wait).await;
    }
}

/// The client a request counts against: its TCP peer, unless that is a trusted proxy;
/// then the last address in `X-Forwarded-For` that is not one, since each proxy
/// appends the address it heard from. What a client wrote there itself is to the
/// left of what the proxies added, and is never reached.
fn client_ip(peer: IpAddr, headers: &HeaderMap, proxies: &Proxies) -> IpAddr {
    let mut ip = peer.to_canonical();
    if !proxies.trusts(ip) {
        return ip;
    }
    let hops: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .collect();
    for hop in hops.iter().rev() {
        let hop = hop.trim();
        let parsed = hop
            .parse::<IpAddr>()
            .ok()
            .or_else(|| hop.parse::<SocketAddr>().ok().map(|a| a.ip()));
        match parsed {
            Some(a) => {
                ip = a.to_canonical();
                if !proxies.trusts(ip) {
                    return ip;
                }
            }
            None => break,
        }
    }
    ip
}

/// What the rate limit counts by: an IPv4 address, or the /48 of an IPv6 one,
/// so a single /48 allocation cannot exhaust the rate-limiter table slots.
fn bucket(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !(u128::MAX >> 48))),
        v4 => v4,
    }
}

/// Signed at the engine's clock, the one its receipts and snapshots carry.
fn signed(engine: &SharedEngine, body: Value) -> ApiResult {
    let (key, at) = {
        let e = engine.lock().unwrap();
        (e.key().clone(), e.now())
    };
    Ok(Json(Envelope::sign(&key, body, at)).into_response())
}

/// A miner in a path: `npub1...` or 64 hex characters (its ledger id, which
/// need not be a curve point), or a payout address on the hub's chain, which
/// names the miner that mines as that address (ADR-006 §6).
fn miner_arg(engine: &SharedEngine, s: &str) -> Result<Key32, ApiError> {
    if let Ok(k) = parse_miner_id(s) {
        return Ok(k);
    }
    let chain = engine.lock().unwrap().cfg.network.chain.clone();
    hubledger::btc::address_to_script(s, Some(&chain))
        .map(|script| address_miner_id(&script))
        .map_err(|e| {
            ApiError::BadRequest(format!("bad miner (an npub, 64 hex or an address): {e}"))
        })
}

/// The `?path=` of a request: `federation` (the default) or `upstream`, which
/// a hub without an upstream path answers with 404.
fn check_path(engine: &SharedEngine, p: &Option<String>) -> Result<Path, ApiError> {
    match p.as_deref() {
        None | Some("federation") => Ok(Path::Federation),
        Some("upstream") if engine.lock().unwrap().upstream_served() => Ok(Path::Upstream),
        Some("upstream") => Err(ApiError::NotFound("this hub has no upstream path".into())),
        Some(o) => Err(ApiError::BadRequest(format!("unknown path {o}"))),
    }
}

#[derive(Deserialize)]
struct PathQ {
    path: Option<String>,
}

#[derive(Deserialize)]
struct SnapshotsQ {
    path: Option<String>,
    after: Option<u32>,
    limit: Option<usize>,
}

/// A window in milliseconds since the epoch: `from` (default 0) to `to`
/// (default now, exclusive).
#[derive(Deserialize)]
struct WindowQ {
    from: Option<u64>,
    to: Option<u64>,
}

/// How far past the hub's clock a window may reach: nothing is recorded
/// later, and day arithmetic on a time near `u64::MAX` would overflow and
/// panic under the engine's lock.
const WINDOW_AHEAD_MS: u64 = 86_400_000;

impl WindowQ {
    /// `now` is the hub's clock: the window ends after it by default, and a
    /// day after it at the latest; one that starts later is empty.
    fn range(&self, now: u64) -> Result<(u64, u64), ApiError> {
        let (from, to) = (self.from.unwrap_or(0), self.to.unwrap_or(now + 1));
        if from >= to {
            return Err(ApiError::BadRequest("from must be before to".into()));
        }
        let end = now.saturating_add(WINDOW_AHEAD_MS);
        Ok((from.min(end), to.min(end)))
    }
}

#[derive(Deserialize)]
struct HubSharesQ {
    from_seq: u32,
    to_seq: u32,
    /// The page after this hub-share: the last page's `next`.
    after: Option<String>,
    /// Rows to skip, without `after`: the list only grows at its end, so offsets
    /// stay put, but each costs a walk past the rows it skips.
    offset: Option<usize>,
}

#[derive(Deserialize)]
struct ReceiptsQ {
    path: Option<String>,
    since: Option<u64>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct AccountReceiptsQ {
    after: Option<u64>,
    since: Option<u64>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct AccountPoolSharesQ {
    after: Option<u64>,
    from: Option<u64>,
    to: Option<u64>,
    limit: Option<usize>,
}

/// Public read-only endpoints allow cross-origin browser reads from `/ui/federation.html`.
fn public_cors(r: impl IntoResponse) -> Response {
    let mut resp = r.into_response();
    resp.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    resp
}

async fn hub(State(s): State<ApiState>) -> Response {
    let body = s.engine.lock().unwrap().hub_body();
    public_cors(signed(&s.engine, body))
}

async fn ledger(
    State(s): State<ApiState>,
    AxPath(seq): AxPath<u32>,
    Query(q): Query<PathQ>,
) -> ApiResult {
    let path = check_path(&s.engine, &q.path)?;
    let body = s.engine.lock().unwrap().ledger_body(path, seq)?;
    signed(&s.engine, body)
}

/// The snapshots the hub keeps on a path, with their kind-38381 events: read on the
/// API's connection, and signed, outside the engine lock.
async fn snapshots(State(s): State<ApiState>, Query(q): Query<SnapshotsQ>) -> ApiResult {
    let path = check_path(&s.engine, &q.path)?;
    let (after, limit) = (q.after.unwrap_or(0), q.limit.unwrap_or(1000));
    let (rows, more) =
        read_store(&s, move |st| Engine::snapshot_rows(st, path, after, limit)).await?;
    let (key, chain, at) = {
        let e = s.engine.lock().unwrap();
        (e.key().clone(), e.cfg.network.chain.clone(), e.now())
    };
    tokio::task::spawn_blocking(move || {
        let body = Engine::snapshots_body(&key, &chain, path, &rows, more);
        Json(Envelope::sign(&key, body, at)).into_response()
    })
    .await
    .map_err(|e| ApiError::Internal(format!("signing snapshots: {e}")))
}

async fn proof(
    State(s): State<ApiState>,
    AxPath((seq, npub)): AxPath<(u32, String)>,
    Query(q): Query<PathQ>,
) -> ApiResult {
    let path = check_path(&s.engine, &q.path)?;
    let npub = miner_arg(&s.engine, &npub)?;
    let body = s.engine.lock().unwrap().proof_body(path, seq, &npub)?;
    signed(&s.engine, body)
}

async fn receipts(
    State(s): State<ApiState>,
    AxPath(npub): AxPath<String>,
    Query(q): Query<ReceiptsQ>,
) -> ApiResult {
    let path = check_path(&s.engine, &q.path)?;
    let npub = miner_arg(&s.engine, &npub)?;
    // Read and timed under one lock: every receipt issued before the signed
    // time is in the page or an earlier one (rule 10 cuts both paths there).
    let (body, key, at) = {
        let e = s.engine.lock().unwrap();
        let body = e.receipts_body(path, &npub, q.since.unwrap_or(0), q.limit.unwrap_or(1000));
        (body, e.key().clone(), e.now())
    };
    Ok(Json(Envelope::sign(&key, body, at)).into_response())
}

async fn rescales(State(s): State<ApiState>, Query(q): Query<PathQ>) -> ApiResult {
    let path = check_path(&s.engine, &q.path)?;
    let body = s.engine.lock().unwrap().rescales_body(path);
    signed(&s.engine, body)
}

async fn window(State(s): State<ApiState>, AxPath(block): AxPath<String>) -> ApiResult {
    let block = Key32::from_hex(&block).map_err(|_| {
        ApiError::BadRequest("block hash must be 64 hex chars (internal byte order)".into())
    })?;
    let body = s.engine.lock().unwrap().window_body(&block)?;
    signed(&s.engine, body)
}

/// The hub's hub-shares by the snapshot they committed (audit rule 7).
async fn hubshares(State(s): State<ApiState>, Query(q): Query<HubSharesQ>) -> ApiResult {
    let after = q
        .after
        .as_deref()
        .map(Key32::from_hex)
        .transpose()
        .map_err(|_| ApiError::BadRequest("after must be a hub-share's hash, 64 hex".into()))?;
    // SQLite takes a signed offset.
    let offset = q.offset.unwrap_or(0).min(i64::MAX as usize);
    let (from, to) = (q.from_seq, q.to_seq);
    let body = read_store(&s, move |st| {
        Engine::hub_shares_body(st, from, to, after.as_ref(), offset, HUB_SHARES_PAGE)
    })
    .await??;
    signed(&s.engine, body)
}

#[derive(Deserialize)]
struct HubShareProofsReq {
    shares: Vec<Key32>,
}

/// What `/hubshare` answers, for many hub-shares at once.
async fn hubshare_proofs(State(s): State<ApiState>, Json(q): Json<HubShareProofsReq>) -> ApiResult {
    if q.shares.len() > HUB_SHARE_PROOFS_PAGE {
        return Err(ApiError::BadRequest(format!(
            "at most {HUB_SHARE_PROOFS_PAGE} hub-shares per request"
        )));
    }
    let in_flight = s.engine.lock().unwrap().hub_shares_in_flight(&q.shares);
    let body = read_store(&s, move |st| {
        Engine::hub_share_proofs_body(st, &in_flight, &q.shares)
    })
    .await??;
    signed(&s.engine, body)
}

/// Most hub-shares one `/hubshares` answer lists.
const HUB_SHARES_PAGE: usize = 20_000;
/// A proof is up to some 8 KB, so this answer is a few MB at most.
pub const HUB_SHARE_PROOFS_PAGE: usize = 500;
/// The largest request body: 500 hub-share hashes in JSON are about 34 KB.
const MAX_BODY: usize = 64 * 1024;

/// The stretches a federated hub mined standalone, with the snapshots it paid then
/// (audit rule 7 leaves that work out).
async fn federation_fallbacks(State(s): State<ApiState>) -> ApiResult {
    let body = s.engine.lock().unwrap().fallbacks_body()?;
    signed(&s.engine, body)
}

/// The upstream link's outages (TDR 06 §5.2).
async fn upstream_outages(State(s): State<ApiState>, Query(q): Query<WindowQ>) -> ApiResult {
    let body = {
        let e = s.engine.lock().unwrap();
        let (from, to) = q.range(e.now())?;
        e.upstream_outages_body(from, to)?
    };
    signed(&s.engine, body)
}

/// The upstream pools, their labels and where the hub mined (TDR 06b §4.8).
async fn upstream_pools(State(s): State<ApiState>, Query(q): Query<WindowQ>) -> ApiResult {
    let body = {
        let e = s.engine.lock().unwrap();
        let (from, to) = q.range(e.now())?;
        e.upstream_pools_body(from, to)?
    };
    signed(&s.engine, body)
}

/// The upstream path's daily statements (TDR 06 §5.11).
async fn upstream_statements(State(s): State<ApiState>, Query(q): Query<WindowQ>) -> ApiResult {
    let body = {
        let e = s.engine.lock().unwrap();
        let (from, to) = q.range(e.now())?;
        e.upstream_statements_body(from, to)?
    };
    signed(&s.engine, body)
}

/// The hub's upstream terms chain (TDR 06 §5.6, U1).
async fn network(State(s): State<ApiState>) -> Response {
    let r = (|| -> ApiResult {
        let body = s.engine.lock().unwrap().network_body()?;
        signed(&s.engine, body)
    })();
    public_cors(r)
}

async fn upstream_terms(State(s): State<ApiState>) -> ApiResult {
    let body = s.engine.lock().unwrap().upstream_terms_body()?;
    signed(&s.engine, body)
}

/// What the hub owes a miner for its upstream work, by UTC day (TDR 06
/// §5.7, U2). Private, as the miner's page is.
async fn upstream_days(
    State(s): State<ApiState>,
    AxPath(npub): AxPath<String>,
    Query(q): Query<WindowQ>,
    headers: HeaderMap,
    uri: Uri,
) -> ApiResult {
    let npub = miner_arg(&s.engine, &npub)?;
    check_private(&s, &npub, &headers, &uri)?;
    let body = {
        let e = s.engine.lock().unwrap();
        let (from, to) = q.range(e.now())?;
        e.upstream_days_body(&npub, from, to)?
    };
    signed(&s.engine, body)
}

/// Signed `AccountReceipt`s for a miner's arrangement-2 work (B#6, amendment 53).
/// Private (NIP-98). Reads SQLite off the engine lock via the API store reader
/// (L3); `at` is captured under the engine lock before the reader snapshot and
/// backed off by `group_commit_ms` (N1) so no staged-but-uncommitted receipt
/// can fall before `at` while missing from the page.
async fn upstream_account_receipts(
    State(s): State<ApiState>,
    AxPath(npub): AxPath<String>,
    Query(q): Query<AccountReceiptsQ>,
    headers: HeaderMap,
    uri: Uri,
) -> ApiResult {
    let npub = miner_arg(&s.engine, &npub)?;
    check_private(&s, &npub, &headers, &uri)?;
    let after = q.after.or(q.since).unwrap_or(0);
    let limit = q.limit.unwrap_or(1000);
    let (has_upstream, key, at) = {
        let e = s.engine.lock().unwrap();
        (
            e.cfg.upstream.is_some(),
            e.key().clone(),
            e.account_receipts_read_cut_ms(),
        )
    };
    let body = read_store(&s, move |st| {
        Engine::upstream_account_receipts_body(st, has_upstream, &npub, after, limit)
    })
    .await??;
    Ok(Json(Envelope::sign(&key, body, at)).into_response())
}

/// Paged `account_pool_shares` rows for a miner's arrangement-2 work (B#6, M1).
/// Private (NIP-98). Reads SQLite off the engine lock via the API store reader.
async fn upstream_account_pool_shares(
    State(s): State<ApiState>,
    AxPath(npub): AxPath<String>,
    Query(q): Query<AccountPoolSharesQ>,
    headers: HeaderMap,
    uri: Uri,
) -> ApiResult {
    let npub = miner_arg(&s.engine, &npub)?;
    check_private(&s, &npub, &headers, &uri)?;
    let after = q.after.unwrap_or(0);
    let limit = q.limit.unwrap_or(1000);
    let wq = WindowQ {
        from: q.from,
        to: q.to,
    };
    let (from, to, has_upstream, key, at) = {
        let e = s.engine.lock().unwrap();
        let now = e.now();
        let (from, to) = wq.range(now)?;
        (from, to, e.cfg.upstream.is_some(), e.key().clone(), now)
    };
    let body = read_store(&s, move |st| {
        Engine::upstream_account_pool_shares_body(st, has_upstream, &npub, after, from, to, limit)
    })
    .await??;
    Ok(Json(Envelope::sign(&key, body, at)).into_response())
}

/// Lightweight per-day summary of a miner's arrangement-2 pool account work,
/// accepted pool work aggregates, and account outages (B#6, M1). Private
/// (NIP-98). Individual pool shares are served via `/pool_shares`. Reads SQLite
/// off the engine lock via the API store reader.
async fn upstream_account_summary(
    State(s): State<ApiState>,
    AxPath(npub): AxPath<String>,
    Query(q): Query<WindowQ>,
    headers: HeaderMap,
    uri: Uri,
) -> ApiResult {
    let npub = miner_arg(&s.engine, &npub)?;
    check_private(&s, &npub, &headers, &uri)?;
    let (from, to, has_upstream, live_statuses) = {
        let e = s.engine.lock().unwrap();
        let (from, to) = q.range(e.now())?;
        (
            from,
            to,
            e.cfg.upstream.is_some(),
            e.account_live_statuses(),
        )
    };
    let body = read_store(&s, move |st| {
        Engine::upstream_account_summary_body(st, has_upstream, &live_statuses, &npub, from, to)
    })
    .await??;
    signed(&s.engine, body)
}

/// `split=auto`'s daily federation fraction with its inputs (TDR 06 §5.4,
/// §5.11).
async fn split_auto(State(s): State<ApiState>, Query(q): Query<WindowQ>) -> Response {
    let r = (|| -> ApiResult {
        let body = {
            let e = s.engine.lock().unwrap();
            let (from, to) = q.range(e.now())?;
            e.split_auto_body(from, to)?
        };
        signed(&s.engine, body)
    })();
    public_cors(r)
}

async fn hubshare(State(s): State<ApiState>, AxPath(share): AxPath<String>) -> ApiResult {
    let share = Key32::from_hex(&share).map_err(|_| {
        ApiError::BadRequest("share hash must be 64 hex chars (internal byte order)".into())
    })?;
    let in_flight = s.engine.lock().unwrap().hub_shares_in_flight(&[share]);
    let body = read_store(&s, move |st| Engine::hubshare_body(st, &in_flight, &share)).await??;
    signed(&s.engine, body)
}

/// Per-miner pages are private (spec §9): a NIP-98 token from the miner, for this
/// hub (its query naming the hub's key, or its origin the hub's), unless the hub
/// does not ask or the miner made its page public.
fn check_private(
    s: &ApiState,
    npub: &Key32,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<(), ApiError> {
    let (need_auth, public, origin, named) = {
        let e = s.engine.lock().unwrap();
        let named = nip98::named_hub(uri.query(), |k| e.store().keys().contains(k));
        (
            e.cfg.api.nip98_for_miner_pages,
            e.is_public_miner(npub),
            e.cfg.api.public_base_url.clone(),
            named,
        )
    };
    if !need_auth || public {
        return Ok(());
    }
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("NIP-98 Authorization header required".into()))?;
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    nip98::verify(auth, npub, "GET", &origin, named, pq, now_ms() / 1000)
        .map_err(ApiError::Unauthorized)
}

/// A start-up warning when the API listens beyond this machine while its
/// `public_base_url` is a loopback one: a client that signs for the address it
/// reached the hub at (all but the auditor and the web UI, which name the hub's
/// key) is refused, and two hubs left at the default take each other's tokens.
pub fn origin_warning(api: &crate::config::ApiCfg) -> Option<String> {
    let host = |a: &str| -> Option<IpAddr> {
        let a = a.trim();
        a.parse::<SocketAddr>()
            .map(|s| s.ip())
            .or_else(|_| a.parse::<IpAddr>())
            .ok()
    };
    let listens_beyond = host(&api.listen).is_none_or(|ip| !ip.is_loopback());
    let origin = nip98::origin(&api.public_base_url)?;
    let public_is_local = nip98::is_loopback(&origin);
    (listens_beyond && public_is_local).then(|| {
        format!(
            "api.public_base_url is {}, this machine's own, while the API listens on {}: set it \
             to the URL miners reach the hub at. NIP-98 clients that sign for that URL are \
             refused otherwise; the auditor and the web UI name the hub's key and are not",
            api.public_base_url, api.listen
        )
    })
}

async fn miner(
    State(s): State<ApiState>,
    AxPath(npub_s): AxPath<String>,
    Query(q): Query<PathQ>,
    headers: HeaderMap,
    uri: Uri,
) -> ApiResult {
    let path = check_path(&s.engine, &q.path)?;
    let npub = miner_arg(&s.engine, &npub_s)?;
    check_private(&s, &npub, &headers, &uri)?;
    let body = s.engine.lock().unwrap().miner_body(path, &npub);
    signed(&s.engine, body)
}

async fn binding(State(s): State<ApiState>, Json(ev): Json<Event>) -> ApiResult {
    let res = s.engine.lock().unwrap().apply_binding(&ev);
    match res {
        Ok(()) => signed(&s.engine, json!({ "accepted": true, "event_id": ev.id })),
        Err(e) => Err(ApiError::BadRequest(e)),
    }
}

async fn key_rotations(State(s): State<ApiState>) -> ApiResult {
    let body = s.engine.lock().unwrap().key_rotations_body()?;
    signed(&s.engine, body)
}

async fn health(State(s): State<ApiState>) -> Response {
    public_cors(Json(s.engine.lock().unwrap().health_body()))
}

const HUB_STATS_TTL: std::time::Duration = std::time::Duration::from_secs(10);
const FED_STATS_TTL: std::time::Duration = std::time::Duration::from_secs(30);

async fn stats(State(s): State<ApiState>) -> Response {
    use std::sync::atomic::Ordering;

    // Single-flight cached hub stats so concurrent requests cannot stampede the
    // engine lock and SQLite reader when the TTL expires.
    let (cached_hub, stale_hub) = {
        let g = s.hub_stats.lock().unwrap_or_else(|p| p.into_inner());
        match g.as_ref() {
            Some((at, v)) if at.elapsed() < HUB_STATS_TTL => (Some(v.clone()), None),
            Some((_, v)) => (None, Some(v.clone())),
            None => (None, None),
        }
    };
    let hub = match cached_hub {
        Some(v) => v,
        None => {
            if s.hub_refreshing
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let _guard = FlagGuard(s.hub_refreshing.clone());
                let mut h = s.engine.lock().unwrap().hub_stats();
                if let Ok(Ok((blocks_paid, last_block_height, total_paid_sats))) =
                    read_store(&s, |st| st.block_stats()).await
                {
                    if let Some(obj) = h.as_object_mut() {
                        obj.insert("blocks_paid".into(), json!(blocks_paid));
                        obj.insert("last_block_height".into(), json!(last_block_height));
                        obj.insert("total_paid_sats".into(), json!(total_paid_sats));
                    }
                }
                *s.hub_stats.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some((std::time::Instant::now(), h.clone()));
                h
            } else if let Some(stale) = stale_hub {
                stale
            } else {
                s.engine.lock().unwrap().hub_stats()
            }
        }
    };

    // Single-flight cached federation stats (also caches errors for FED_STATS_TTL)
    // so concurrent requests can never stampede the blocking thread pool.
    let (cached_fed, stale_fed) = {
        let g = s.fed_stats.lock().unwrap_or_else(|p| p.into_inner());
        match g.as_ref() {
            Some((at, v)) if at.elapsed() < FED_STATS_TTL => (Some(v.clone()), None),
            Some((_, v)) => (None, v.clone()),
            None => (None, None),
        }
    };
    let federation = match (cached_fed, s.node_api.clone()) {
        (Some(v), _) => v,
        (None, Some(cfg)) => {
            if s.fed_refreshing
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let _guard = FlagGuard(s.fed_refreshing.clone());
                let fresh = tokio::task::spawn_blocking(move || {
                    let api = crate::p2pool_api::NodeApi::new(
                        &cfg.url,
                        cfg.user.as_deref(),
                        cfg.password.as_deref(),
                        &cfg.chain,
                    );
                    api.federation_stats(cfg.share_interval_secs)
                })
                .await
                .ok()
                .and_then(|r| r.ok());
                *s.fed_stats.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some((std::time::Instant::now(), fresh.clone()));
                fresh
            } else {
                stale_fed
            }
        }
        (None, None) => None,
    };
    public_cors(Json(json!({
        "hub": hub,
        "federation": federation,
    })))
}

async fn metrics(State(s): State<ApiState>) -> Response {
    s.engine.lock().unwrap().metrics_text().into_response()
}

async fn rate_limit(
    State(s): State<ApiState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    if s.rps > 0 {
        let who = bucket(client_ip(addr.ip(), req.headers(), &s.proxies));
        let sec = now_ms() / 1000;
        let allowed = s
            .limiter
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .allow(who, sec, s.rps);
        if !allowed {
            return ApiError::RateLimited.into_response();
        }
    }
    next.run(req).await
}

/// The miner web UI (`web/`, Phase plan 1.13), compiled into the binary so the hub
/// serves it with no runtime path. It reads this same API and verifies every envelope.
const UI_FILES: &[(&str, &str, &str)] = &[
    (
        "index.html",
        "text/html; charset=utf-8",
        include_str!("../../../web/index.html"),
    ),
    (
        "app.js",
        "text/javascript; charset=utf-8",
        include_str!("../../../web/app.js"),
    ),
    (
        "hb.js",
        "text/javascript; charset=utf-8",
        include_str!("../../../web/hb.js"),
    ),
    (
        "style.css",
        "text/css; charset=utf-8",
        include_str!("../../../web/style.css"),
    ),
    (
        "federation.html",
        "text/html; charset=utf-8",
        include_str!("../../../web/federation.html"),
    ),
    (
        "federation.js",
        "text/javascript; charset=utf-8",
        include_str!("../../../web/federation.js"),
    ),
];

/// The UI loads its own scripts and styles and talks to this origin only. The login
/// page takes an nsec, so it is never framed, and nothing else may run in it.
const UI_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
    img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; \
    form-action 'self'; frame-ancestors 'none'";

/// Isolated, login-free federation comparator (`federation.html`, Amendment 49):
/// has no nsec input and may fetch read-only public endpoints across peer hubs.
const FEDERATION_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
    img-src 'self' data:; connect-src 'self' https: http:; object-src 'none'; base-uri 'none'; \
    form-action 'none'; frame-ancestors 'none'";

async fn ui_file(file: Option<AxPath<String>>) -> Response {
    let name = file.map(|f| f.0).unwrap_or_else(|| "index.html".into());
    let csp = if name == "federation.html" {
        FEDERATION_CSP
    } else {
        UI_CSP
    };
    match UI_FILES.iter().find(|(n, _, _)| *n == name) {
        Some((_, ctype, body)) => (
            [
                (header::CONTENT_TYPE, *ctype),
                (header::CONTENT_SECURITY_POLICY, csp),
                (header::X_FRAME_OPTIONS, "DENY"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
            *body,
        )
            .into_response(),
        None => ApiError::NotFound(format!("no UI file {name}")).into_response(),
    }
}

pub fn router(engine: SharedEngine) -> Router {
    let (rps, proxies, db, node_api) = {
        let e = engine.lock().unwrap();
        let db = e
            .cfg
            .storage
            .db_path
            .clone()
            .map(|p| (p, e.store().keys().current()));
        let node_api = e.cfg.sidecar.api_url.clone().map(|url| NodeApiCfg {
            url,
            user: e.cfg.sidecar.api_user.clone(),
            password: e.cfg.sidecar.api_password.clone(),
            chain: e.cfg.network.chain.clone(),
            share_interval_secs: e.cfg.split.auto_share_interval_secs.max(1) as u64,
        });
        (
            e.cfg.api.rate_limit_rps,
            Proxies::new(&e.cfg.api.trusted_proxies),
            db,
            node_api,
        )
    };
    let reader = db.and_then(|(path, hub)| match Store::open_reader(&path, hub) {
        Ok(r) => Some(Arc::new(Mutex::new(r))),
        Err(e) => {
            tracing::warn!("the API reads the database under the engine lock: {e:#}");
            None
        }
    });
    let proxies = Arc::new(proxies);
    if !proxies.hosts.is_empty() {
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(resolve_proxies(proxies.clone()));
            }
            Err(_) => tracing::warn!("api.trusted_proxies: no runtime to look host names up"),
        }
    }
    let state = ApiState {
        engine,
        reader,
        limiter: Arc::new(Mutex::new(RateLimiter::default())),
        rps,
        proxies,
        node_api,
        hub_stats: Arc::new(Mutex::new(None)),
        hub_refreshing: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        fed_stats: Arc::new(Mutex::new(None)),
        fed_refreshing: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    Router::new()
        .route("/hub", get(hub))
        .route("/key/rotations", get(key_rotations))
        .route("/network", get(network))
        .route("/miner/:npub", get(miner))
        .route("/ledger/:seq", get(ledger))
        .route("/snapshots", get(snapshots))
        .route("/proof/:seq/:npub", get(proof))
        .route("/receipts/:npub", get(receipts))
        .route("/rescales", get(rescales))
        .route("/window/:block", get(window))
        .route("/hubshare/:share", get(hubshare))
        .route("/hubshares", get(hubshares))
        .route("/hubshares/proofs", post(hubshare_proofs))
        .route("/federation/fallbacks", get(federation_fallbacks))
        .route("/upstream/outages", get(upstream_outages))
        .route("/upstream/pools", get(upstream_pools))
        .route("/upstream/statements", get(upstream_statements))
        .route("/upstream/terms", get(upstream_terms))
        .route("/upstream/days/:npub", get(upstream_days))
        .route(
            "/upstream/accounts/:npub/receipts",
            get(upstream_account_receipts),
        )
        .route(
            "/upstream/accounts/:npub/pool_shares",
            get(upstream_account_pool_shares),
        )
        .route("/upstream/accounts/:npub", get(upstream_account_summary))
        .route("/split/auto", get(split_auto))
        .route(
            "/binding",
            post(binding).layer(DefaultBodyLimit::max(4 * MAX_BINDING_BYTES)),
        )
        .merge(ehash::routes())
        .route("/stats", get(stats))
        .route("/metrics", get(metrics))
        .route("/ui", get(|| async { Redirect::permanent("/ui/") }))
        .route("/ui/", get(ui_file))
        .route("/ui/*file", get(ui_file))
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit))
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

/// Serve the API until the listener closes.
pub async fn serve(engine: SharedEngine, listener: tokio::net::TcpListener) -> std::io::Result<()> {
    axum::serve(
        listener,
        router(engine).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn xff(v: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in v {
            h.append("x-forwarded-for", v.parse().unwrap());
        }
        h
    }

    /// Behind a trusted proxy the client is the last address it did not add itself;
    /// a client cannot pick its own bucket by writing the header, and an untrusted
    /// peer's header is ignored.
    #[test]
    fn the_client_behind_a_trusted_proxy() {
        let p = Proxies::new(&["172.18.0.0/16".into(), "10.0.0.7".into()]);
        let caddy = ip("172.18.0.5");
        assert_eq!(
            client_ip(caddy, &xff(&["203.0.113.9"]), &p),
            ip("203.0.113.9")
        );
        // What the client sent comes first; the proxy appends what it heard from.
        let spoofed = xff(&["1.2.3.4, 203.0.113.9"]);
        assert_eq!(client_ip(caddy, &spoofed, &p), ip("203.0.113.9"));
        // Two proxies, and the header split over two lines.
        let chain = xff(&["198.51.100.1", "10.0.0.7"]);
        assert_eq!(client_ip(caddy, &chain, &p), ip("198.51.100.1"));
        // No header: the proxy itself. Junk: the last good hop.
        assert_eq!(client_ip(caddy, &HeaderMap::new(), &p), caddy);
        assert_eq!(client_ip(caddy, &xff(&["junk"]), &p), caddy);
        // A peer that is no proxy of ours is the client, whatever it says.
        let direct = ip("203.0.113.50");
        assert_eq!(client_ip(direct, &xff(&["9.9.9.9"]), &p), direct);
        // An IPv4 peer seen as IPv6 is the same peer.
        assert_eq!(
            client_ip(ip("::ffff:172.18.0.5"), &xff(&["203.0.113.9"]), &p),
            ip("203.0.113.9")
        );
        // With no proxies, nothing is trusted.
        let none = Proxies::new(&[]);
        assert_eq!(client_ip(caddy, &xff(&["203.0.113.9"]), &none), caddy);
    }

    /// The default `public_base_url` on an API that listens beyond this machine is
    /// warned of at start; a public one, or an API on loopback only, is not.
    #[test]
    fn a_loopback_public_url_is_warned_of() {
        let cfg = |listen: &str, url: &str| crate::config::ApiCfg {
            listen: listen.into(),
            public_base_url: url.into(),
            ..Default::default()
        };
        assert!(origin_warning(&cfg("0.0.0.0:8080", "http://127.0.0.1:8080")).is_some());
        assert!(origin_warning(&cfg("[::]:8080", "http://localhost:8080")).is_some());
        assert!(origin_warning(&cfg("192.168.1.5:8080", "http://[::1]:8080")).is_some());
        assert!(origin_warning(&cfg("127.0.0.1:8080", "http://127.0.0.1:8080")).is_none());
        assert!(origin_warning(&cfg("0.0.0.0:8080", "https://hub.example")).is_none());
    }

    /// A window is held to a day past the hub's clock, so day arithmetic on it cannot
    /// overflow; one that starts later is empty.
    #[test]
    fn a_window_ends_a_day_after_now_at_the_latest() {
        let now = 20_400 * 86_400_000;
        let w = |from: Option<u64>, to: Option<u64>| WindowQ { from, to }.range(now);
        let end = now + WINDOW_AHEAD_MS;
        assert_eq!(w(None, None).unwrap(), (0, now + 1));
        assert_eq!(w(Some(5), Some(u64::MAX)).unwrap(), (5, end));
        assert_eq!(w(Some(u64::MAX - 1), Some(u64::MAX)).unwrap(), (end, end));
        assert!(w(Some(9), Some(9)).is_err());
    }

    #[test]
    fn ipv6_clients_count_by_their_48() {
        assert_eq!(bucket(ip("2001:db8:1:2:aaaa::1")), ip("2001:db8:1::"));
        assert_eq!(
            bucket(ip("2001:db8:1:ffff:ffff:ffff:ffff:ffff")),
            ip("2001:db8:1::")
        );
        assert_ne!(bucket(ip("2001:db8:2::1")), ip("2001:db8:1::"));
        assert_eq!(bucket(ip("203.0.113.9")), ip("203.0.113.9"));
    }

    #[test]
    fn trusted_proxy_entries() {
        assert_eq!(
            TrustedProxy::parse("172.16.0.0/12").unwrap(),
            TrustedProxy::Net(ip("172.16.0.0"), 12)
        );
        assert_eq!(
            TrustedProxy::parse("::1").unwrap(),
            TrustedProxy::Net(ip("::1"), 128)
        );
        assert_eq!(
            TrustedProxy::parse("caddy").unwrap(),
            TrustedProxy::Host("caddy".into())
        );
        for bad in ["10.0.0.0/33", "caddy/8", "", "a b", "fd00::/129"] {
            assert!(TrustedProxy::parse(bad).is_err(), "{bad}");
        }
        assert!(net_contains(ip("0.0.0.0"), 0, ip("8.8.8.8")));
        assert!(net_contains(ip("172.16.0.0"), 12, ip("172.31.255.1")));
        assert!(!net_contains(ip("172.16.0.0"), 12, ip("172.32.0.1")));
        assert!(!net_contains(ip("172.16.0.0"), 12, ip("::1")));
        assert!(!net_contains(ip("172.18.0.0"), 128, ip("172.18.0.5")));
        assert!(!net_contains(ip("::1"), 200, ip("::1")));
    }

    #[tokio::test]
    async fn ipv4_mapped_ipv6_trusted_proxies_do_not_panic_and_match() {
        assert_eq!(
            TrustedProxy::parse("::ffff:172.18.0.5").unwrap(),
            TrustedProxy::Net(ip("172.18.0.5"), 32)
        );
        assert_eq!(
            TrustedProxy::parse("::ffff:172.18.0.5/128").unwrap(),
            TrustedProxy::Net(ip("172.18.0.5"), 32)
        );
        assert_eq!(
            TrustedProxy::parse("::ffff:172.18.0.0/112").unwrap(),
            TrustedProxy::Net(ip("172.18.0.0"), 16)
        );
        assert_eq!(
            TrustedProxy::parse("::ffff:0.0.0.0/96").unwrap(),
            TrustedProxy::Net(ip("0.0.0.0"), 0)
        );
        for bad in [
            "::ffff:172.18.0.0/16",
            "::ffff:0.0.0.0/64",
            "::ffff:172.18.0.0/95",
        ] {
            assert!(TrustedProxy::parse(bad).is_err(), "{bad}");
        }

        let single = Proxies::new(&["::ffff:172.18.0.5".into()]);
        assert!(single.trusts(ip("172.18.0.5")));
        assert!(single.trusts(ip("::ffff:172.18.0.5")));
        assert!(!single.trusts(ip("172.18.0.6")));
        assert!(!single.trusts(ip("::ffff:172.18.0.6")));

        let cidr_112 = Proxies::new(&["::ffff:172.18.0.0/112".into()]);
        assert!(cidr_112.trusts(ip("172.18.0.5")));
        assert!(cidr_112.trusts(ip("::ffff:172.18.255.254")));
        assert!(!cidr_112.trusts(ip("172.19.0.1")));
        assert!(!cidr_112.trusts(ip("::ffff:172.19.0.1")));

        let all_v6 = Proxies::new(&["::/0".into()]);
        assert!(!all_v6.trusts(ip("172.18.0.5")));
        assert!(!all_v6.trusts(ip("::ffff:172.18.0.5")));
        assert!(all_v6.trusts(ip("2001:db8::1")));

        let v4_net = Proxies::new(&["172.18.0.0/16".into()]);
        assert!(v4_net.trusts(ip("::ffff:172.18.0.5")));
        assert!(v4_net.trusts(ip("172.18.0.5")));
        assert!(!v4_net.trusts(ip("::ffff:172.19.0.5")));

        let dns_proxies = Proxies::new(&["caddy".into()]);
        let wait = resolve_proxies_once(&dns_proxies, |_| async {
            Ok(vec![ip("::ffff:172.18.0.5")])
        })
        .await;
        assert_eq!(wait, PROXY_REFRESH_OK);
        assert!(dns_proxies.trusts(ip("172.18.0.5")));
        assert!(dns_proxies.trusts(ip("::ffff:172.18.0.5")));
    }

    #[tokio::test]
    async fn public_cors_and_federation_csp_are_scoped() {
        let engine = Arc::new(Mutex::new(crate::engine::split_auto::test_engine(
            hubledger::util::Clock::starting_at(1_700_000_000_000),
            Default::default(),
        )));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = serve(engine, listener).await;
        });

        let miner_npub = hubledger::keys::npub_encode(&Key32([7u8; 32]));
        let base = format!("http://{addr}");
        let results = tokio::task::spawn_blocking(move || {
            let get = |path: &str| {
                let url = format!("{base}{path}");
                match ureq::get(&url).call() {
                    Ok(resp) => (
                        resp.status(),
                        resp.header("content-security-policy").map(str::to_owned),
                        resp.header("access-control-allow-origin")
                            .map(str::to_owned),
                    ),
                    Err(ureq::Error::Status(code, resp)) => (
                        code,
                        resp.header("content-security-policy").map(str::to_owned),
                        resp.header("access-control-allow-origin")
                            .map(str::to_owned),
                    ),
                    Err(e) => panic!("{path}: {e}"),
                }
            };
            (
                get("/ui/"),
                get("/ui/federation.html"),
                get("/hub"),
                get("/health"),
                get("/network"),
                get("/split/auto"),
                get(&format!("/miner/{miner_npub}")),
            )
        })
        .await
        .unwrap();

        server.abort();
        let (ui_root, fed_html, hub_r, health_r, net_r, split_r, miner_r) = results;

        let ui_csp = ui_root.1.expect("/ui/ must set CSP");
        assert!(ui_csp.contains("connect-src 'self';"), "{ui_csp}");
        assert!(!ui_csp.contains("https: http:"), "{ui_csp}");

        let fed_csp = fed_html.1.expect("/ui/federation.html must set CSP");
        assert!(
            fed_csp.contains("connect-src 'self' https: http:;"),
            "{fed_csp}"
        );

        assert_eq!(hub_r.2.as_deref(), Some("*"));
        assert_eq!(health_r.2.as_deref(), Some("*"));
        assert_eq!(net_r.2.as_deref(), Some("*"));
        assert_eq!(split_r.2.as_deref(), Some("*"));
        assert_eq!(
            miner_r.2, None,
            "private /miner must not emit wildcard CORS"
        );
    }

    #[tokio::test]
    async fn account_receipts_read_cut_backs_off_by_group_commit_ms_n1() {
        let now = 1_700_000_050_000u64;
        // In-memory store (no coalescing): watermark equals `engine.now()`.
        let mem_engine = crate::engine::split_auto::test_engine(
            hubledger::util::Clock::starting_at(now),
            Default::default(),
        );
        let t0 = mem_engine.now();
        let mem_cut = mem_engine.account_receipts_read_cut_ms();
        let t1 = mem_engine.now();
        assert!(
            (t0..=t1).contains(&mem_cut),
            "in-memory cut {mem_cut} outside [{t0}, {t1}]"
        );

        // File-backed store with `group_commit_ms = 50`: watermark backs off by 50 ms.
        let mut engine = crate::engine::split_auto::test_engine(
            hubledger::util::Clock::starting_at(now),
            Default::default(),
        );
        let dir = std::env::temp_dir().join(format!(
            "hb-api-n1-{}-{}",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let miner = Key32([9u8; 32]);
        let hub_npub = engine.key().pubkey();
        let aid = hubledger::account::pool_account_id("pool1", "alice.s19");
        let db_path = dir.join("hub.sqlite");
        let db_path_str = db_path.to_string_lossy().into_owned();
        let mut file_store =
            crate::store::Store::open(Some(&db_path_str), "normal", hub_npub).unwrap();
        file_store
            .touch_miner_account(&miner, &aid, "pool1", now - 1_000)
            .unwrap();
        drop(file_store);
        engine.cfg.api.nip98_for_miner_pages = false;
        engine.cfg.storage.db_path = Some(db_path_str);
        engine.cfg.storage.group_commit_ms = 50;
        let f0 = engine.now();
        let file_cut = engine.account_receipts_read_cut_ms();
        let f1 = engine.now();
        assert!(
            (f0 - 50..=f1 - 50).contains(&file_cut),
            "file-backed cut {file_cut} outside [{}, {}]",
            f0 - 50,
            f1 - 50
        );

        // Verify the HTTP endpoint itself signs `signed_at_ms == e.now() - 50` via `read_store`.
        let shared = Arc::new(Mutex::new(engine));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_engine = shared.clone();
        let server = tokio::spawn(async move {
            let _ = serve(server_engine, listener).await;
        });

        let before_http = shared.lock().unwrap().now();
        let url = format!("http://{addr}/upstream/accounts/{}/receipts", miner.hex());
        let env: Envelope = tokio::task::spawn_blocking(move || {
            ureq::get(&url)
                .call()
                .expect("upstream_account_receipts call")
                .into_json()
                .unwrap()
        })
        .await
        .unwrap();
        let after_http = shared.lock().unwrap().now();
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(env.verify() && env.hub_npub == hub_npub);
        assert!(
            (before_http - 50..=after_http - 50).contains(&env.signed_at_ms),
            "envelope signed_at_ms {} outside [{}, {}]",
            env.signed_at_ms,
            before_http - 50,
            after_http - 50
        );
    }

    #[test]
    fn rate_limiter_bounds_map_cardinality_and_clears_on_window_rollover() {
        let mut rl = RateLimiter::default();
        let sec = 1_700_000_000u64;
        // Fill to the hard cap in one second with distinct IPv4 addresses.
        for i in 0..MAX_RATE_LIMIT_ENTRIES {
            let a = std::net::Ipv4Addr::from(0x0a00_0000u32 + i as u32);
            assert!(rl.allow(IpAddr::V4(a), sec, 2));
        }
        assert_eq!(rl.counts.len(), MAX_RATE_LIMIT_ENTRIES);
        // Existing client within rps is still allowed; new distinct client past cap is refused.
        let existing = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000u32));
        assert!(rl.allow(existing, sec, 2));
        assert!(!rl.allow(existing, sec, 2)); // 3rd hit exceeds rps=2
        let overflow_ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0001u32));
        assert!(!rl.allow(overflow_ip, sec, 2));
        assert_eq!(rl.counts.len(), MAX_RATE_LIMIT_ENTRIES);

        // Next second rolls over in O(1) and admits new clients cleanly.
        assert!(rl.allow(overflow_ip, sec + 1, 2));
        assert_eq!(rl.counts.len(), 1);
    }

    #[tokio::test]
    async fn health_is_exempt_from_rate_limit_and_ipv6_48_does_not_fill_table() {
        // Different /64s inside one /48 share a single bucket and cannot fill MAX_RATE_LIMIT_ENTRIES.
        let mut rl = RateLimiter::default();
        let sec = 1_700_000_000u64;
        for subnet in 0..5u16 {
            let v6 = IpAddr::V6(format!("2001:db8:1:{subnet:x}::1").parse().unwrap());
            let b = bucket(v6);
            if subnet < 2 {
                assert!(rl.allow(b, sec, 2));
            } else {
                assert!(!rl.allow(b, sec, 2));
            }
        }
        assert_eq!(rl.counts.len(), 1);

        // /health stays 200 OK even when the caller is rate-limited (429 on /hub).
        let mut engine = crate::engine::split_auto::test_engine(
            hubledger::util::Clock::starting_at(1_700_000_000_000),
            Default::default(),
        );
        engine.cfg.api.rate_limit_rps = 1;
        let shared = Arc::new(Mutex::new(engine));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = serve(shared, listener).await;
        });

        let base = format!("http://{addr}");
        let (hub1, hub2, health1, health2) = tokio::task::spawn_blocking(move || {
            let status = |path: &str| match ureq::get(&format!("{base}{path}")).call() {
                Ok(r) => r.status(),
                Err(ureq::Error::Status(code, _)) => code,
                Err(e) => panic!("{path}: {e}"),
            };
            (
                status("/hub"),
                status("/hub"),
                status("/health"),
                status("/health"),
            )
        })
        .await
        .unwrap();

        server.abort();
        assert_eq!(hub1, 200);
        assert_eq!(hub2, 429);
        assert_eq!(health1, 200);
        assert_eq!(health2, 200);
    }

    #[tokio::test]
    async fn proxy_dns_retries_quickly_when_unresolved_and_preserves_last_ips() {
        let proxies = Proxies::new(&["caddy".into()]);
        // Startup race: `caddy` is not registered in Docker DNS yet -> 1 s retry.
        let wait = resolve_proxies_once(&proxies, |_| async {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "not yet registered",
            ))
        })
        .await;
        assert_eq!(wait, PROXY_REFRESH_RETRY);
        assert!(!proxies.trusts(ip("172.18.0.5")));

        // Once resolved, refresh settles to 30 s and trusts the resolved IP.
        let wait = resolve_proxies_once(&proxies, |_| async { Ok(vec![ip("172.18.0.5")]) }).await;
        assert_eq!(wait, PROXY_REFRESH_OK);
        assert!(proxies.trusts(ip("172.18.0.5")));

        // Subsequent transient DNS failure keeps previously resolved IP and retries in 1 s.
        let wait = resolve_proxies_once(&proxies, |_| async { Ok(vec![]) }).await;
        assert_eq!(wait, PROXY_REFRESH_RETRY);
        assert!(proxies.trusts(ip("172.18.0.5")));
    }
}
