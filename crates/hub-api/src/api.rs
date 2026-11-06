//! Hub HTTP API (spec §9, Reference schemas "API schemas"). Every successful
//! response except /health and /metrics is a signed envelope; errors are not signed.

use crate::nip98;
use crate::SharedEngine;
use axum::extract::{ConnectInfo, Path as AxPath, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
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
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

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
        (
            status,
            Json(json!({ "error": { "code": code, "message": msg } })),
        )
            .into_response()
    }
}

#[derive(Clone)]
pub struct ApiState {
    pub engine: SharedEngine,
    limiter: Arc<Mutex<HashMap<IpAddr, (u64, u32)>>>,
}

type ApiResult = Result<Response, ApiError>;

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

impl WindowQ {
    /// `now` is the hub's clock: the window ends after it by default.
    fn range(&self, now: u64) -> Result<(u64, u64), ApiError> {
        let (from, to) = (self.from.unwrap_or(0), self.to.unwrap_or(now + 1));
        if from >= to {
            return Err(ApiError::BadRequest("from must be before to".into()));
        }
        Ok((from, to))
    }
}

#[derive(Deserialize)]
struct HubSharesQ {
    from_seq: u32,
    to_seq: u32,
    /// Rows to skip: the list only grows at its end, so offsets stay put.
    offset: Option<usize>,
}

#[derive(Deserialize)]
struct ReceiptsQ {
    path: Option<String>,
    since: Option<u64>,
    limit: Option<usize>,
}

async fn hub(State(s): State<ApiState>) -> ApiResult {
    let body = s.engine.lock().unwrap().hub_body();
    signed(&s.engine, body)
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

/// The snapshots the hub keeps on a path, with their kind-38381 events.
async fn snapshots(State(s): State<ApiState>, Query(q): Query<SnapshotsQ>) -> ApiResult {
    let path = check_path(&s.engine, &q.path)?;
    let body = s.engine.lock().unwrap().snapshots_body(
        path,
        q.after.unwrap_or(0),
        q.limit.unwrap_or(1000),
    );
    signed(&s.engine, body)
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
    let body = s.engine.lock().unwrap().hub_shares_body(
        q.from_seq,
        q.to_seq,
        q.offset.unwrap_or(0),
        HUB_SHARES_PAGE,
    )?;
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
    let body = s.engine.lock().unwrap().hub_share_proofs_body(&q.shares)?;
    signed(&s.engine, body)
}

/// Most hub-shares one `/hubshares` answer lists.
const HUB_SHARES_PAGE: usize = 20_000;
/// A proof is up to some 8 KB, so this answer is a few MB at most.
pub const HUB_SHARE_PROOFS_PAGE: usize = 500;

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
async fn network(State(s): State<ApiState>) -> ApiResult {
    let body = s.engine.lock().unwrap().network_body()?;
    signed(&s.engine, body)
}

async fn upstream_terms(State(s): State<ApiState>) -> ApiResult {
    let body = s.engine.lock().unwrap().upstream_terms_body()?;
    signed(&s.engine, body)
}

/// What the hub owes a miner for its upstream work, by UTC day (TDR 06
/// §5.7, U2).
async fn upstream_days(
    State(s): State<ApiState>,
    AxPath(npub): AxPath<String>,
    Query(q): Query<WindowQ>,
) -> ApiResult {
    let npub = miner_arg(&s.engine, &npub)?;
    let body = {
        let e = s.engine.lock().unwrap();
        let (from, to) = q.range(e.now())?;
        e.upstream_days_body(&npub, from, to)?
    };
    signed(&s.engine, body)
}

/// `split=auto`'s daily federation fraction with its inputs (TDR 06 §5.4,
/// §5.11).
async fn split_auto(State(s): State<ApiState>, Query(q): Query<WindowQ>) -> ApiResult {
    let body = {
        let e = s.engine.lock().unwrap();
        let (from, to) = q.range(e.now())?;
        e.split_auto_body(from, to)?
    };
    signed(&s.engine, body)
}

async fn hubshare(State(s): State<ApiState>, AxPath(share): AxPath<String>) -> ApiResult {
    let share = Key32::from_hex(&share).map_err(|_| {
        ApiError::BadRequest("share hash must be 64 hex chars (internal byte order)".into())
    })?;
    let body = s.engine.lock().unwrap().hubshare_body(&share)?;
    signed(&s.engine, body)
}

async fn miner(
    State(s): State<ApiState>,
    AxPath(npub_s): AxPath<String>,
    Query(q): Query<PathQ>,
    headers: HeaderMap,
    req_uri: axum::http::Uri,
) -> ApiResult {
    let path = check_path(&s.engine, &q.path)?;
    let npub = miner_arg(&s.engine, &npub_s)?;
    let (need_auth, public) = {
        let e = s.engine.lock().unwrap();
        (e.cfg.api.nip98_for_miner_pages, e.is_public_miner(&npub))
    };
    if need_auth && !public {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::Unauthorized("NIP-98 Authorization header required".into()))?;
        let pq = req_uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        nip98::verify(auth, &npub, "GET", pq, now_ms() / 1000).map_err(ApiError::Unauthorized)?;
    }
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

async fn ehash() -> ApiResult {
    Err(ApiError::ModeDisabled(
        "this hub pays in mode A; eHash (mode B) is not enabled".into(),
    ))
}

async fn health(State(s): State<ApiState>) -> Response {
    Json(s.engine.lock().unwrap().health_body()).into_response()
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
    let rps = s.engine.lock().unwrap().cfg.api.rate_limit_rps;
    if rps > 0 {
        let sec = now_ms() / 1000;
        let mut l = s.limiter.lock().unwrap();
        let e = l.entry(addr.ip()).or_insert((sec, 0));
        if e.0 != sec {
            *e = (sec, 0);
        }
        e.1 += 1;
        if e.1 > rps {
            return ApiError::RateLimited.into_response();
        }
        if l.len() > 10_000 {
            l.retain(|_, v| v.0 == sec);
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
];

async fn ui_file(file: Option<AxPath<String>>) -> Response {
    let name = file.map(|f| f.0).unwrap_or_else(|| "index.html".into());
    match UI_FILES.iter().find(|(n, _, _)| *n == name) {
        Some((_, ctype, body)) => ([(header::CONTENT_TYPE, *ctype)], *body).into_response(),
        None => ApiError::NotFound(format!("no UI file {name}")).into_response(),
    }
}

pub fn router(engine: SharedEngine) -> Router {
    let state = ApiState {
        engine,
        limiter: Arc::new(Mutex::new(HashMap::new())),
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
        .route("/upstream/statements", get(upstream_statements))
        .route("/upstream/terms", get(upstream_terms))
        .route("/upstream/days/:npub", get(upstream_days))
        .route("/split/auto", get(split_auto))
        .route("/binding", post(binding))
        .route("/ehash/blind", post(ehash))
        .route("/ehash/:npub", get(ehash))
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/ui", get(|| async { Redirect::permanent("/ui/") }))
        .route("/ui/", get(ui_file))
        .route("/ui/*file", get(ui_file))
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit))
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
