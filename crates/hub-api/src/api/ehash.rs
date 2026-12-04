//! The mode B mint's API (B#8, amendment 54): NUT-01/02/03/06/07/09 under `/ehash/v1`,
//! answered in NUT-00's forms (errors `{detail, code}`), and the hub's own signed
//! envelopes: `POST /ehash/blind` (NIP-98 with a `payload` tag), `GET /ehash/:npub`
//! (NIP-98), `POST /ehash/redeem-onchain`, `GET /ehash/redeem/:id`,
//! `GET /ehash/liabilities` and each keyset's `issued` and `spent` lists. A hub without
//! `[ehash]` answers every one 501.

use super::{miner_arg, read_store, ApiError, ApiState};
use crate::engine::ehash::{self as eh, MintCtx, MintReq, NutError, RedeemReq, SwapReq};
use crate::nip98;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hubledger::canon::Envelope;
use hubledger::ehash::{self as cashu, BlindedMessage};
use hubledger::util::now_ms;
use hubledger::Key32;
use serde::Deserialize;
use serde_json::{json, Value};

/// A page of a keyset's lists.
const PAGE: usize = 500;

impl IntoResponse for NutError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::BAD_REQUEST);
        (
            status,
            Json(json!({ "detail": self.detail, "code": self.code })),
        )
            .into_response()
    }
}

/// A refusal: the API's own form, or NUT-00's.
enum Refusal {
    Api(ApiError),
    Nut(NutError),
}

impl From<ApiError> for Refusal {
    fn from(e: ApiError) -> Self {
        Refusal::Api(e)
    }
}

impl From<NutError> for Refusal {
    fn from(e: NutError) -> Self {
        if e.status == 501 {
            return Refusal::Api(ApiError::ModeDisabled(e.detail));
        }
        Refusal::Nut(e)
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Refusal::Api(e) => e.into_response(),
            Refusal::Nut(e) => e.into_response(),
        }
    }
}

type Answer = Result<Response, Refusal>;

fn disabled() -> ApiError {
    ApiError::ModeDisabled("this hub pays in mode A; eHash (mode B) is not enabled".into())
}

/// The mint's context, or 501.
fn ctx(s: &ApiState) -> Result<MintCtx, Refusal> {
    Ok(s.engine.lock().unwrap().ehash_ctx()?)
}

fn signed_at(s: &ApiState, body: Value, at: u64) -> Response {
    let key = s.engine.lock().unwrap().key().clone();
    Json(Envelope::sign(&key, body, at)).into_response()
}

fn signed_now(s: &ApiState, body: Value) -> Response {
    let at = s.engine.lock().unwrap().now();
    signed_at(s, body, at)
}

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Refusal> {
    serde_json::from_slice(body)
        .map_err(|e| Refusal::Nut(NutError::bad(0, format!("bad request body: {e}"))))
}

/// A compressed curve point, as 66 hex characters.
fn point(s: &str) -> Result<[u8; 33], Refusal> {
    cashu::parse_point_hex(s)
        .map(|p| p.serialize())
        .map_err(|_| Refusal::Nut(NutError::bad(0, "a Y must be a compressed point (66 hex)")))
}

fn pairs(outs: &[BlindedMessage]) -> Vec<(u64, [u8; 33])> {
    outs.iter().map(|o| (o.amount, o.b.0.serialize())).collect()
}

/// Proof checks and signing, two at a time, off the async runtime.
async fn crypto<T: Send + 'static>(
    ctx: &MintCtx,
    f: impl FnOnce() -> Result<T, NutError> + Send + 'static,
) -> Result<T, Refusal> {
    let _permit = ctx
        .mint
        .permits
        .acquire()
        .await
        .map_err(|_| NutError::bad(0, "the mint is stopping"))?;
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Refusal::Api(ApiError::Internal(format!("signing: {e}"))))?
        .map_err(Refusal::from)
}

async fn info(State(s): State<ApiState>) -> Answer {
    let (name, url) = {
        let e = s.engine.lock().unwrap();
        if e.ehash_mint_keys().is_none() {
            return Err(disabled().into());
        }
        (
            format!(
                "HashBridge hub {}",
                hubledger::keys::npub_encode(&e.hub_npub())
            ),
            e.cfg.api.public_base_url.clone(),
        )
    };
    Ok(Json(json!({
        "name": name,
        "version": concat!("hashbridge-hub/", env!("CARGO_PKG_VERSION")),
        "description": "HashBridge hub mode B eHash mint (experimental): sat tokens backed by \
                        this hub's mode B miners' settled balances, redeemable on chain",
        "urls": [format!("{}/ehash", url.trim_end_matches('/'))],
        "nuts": {
            "4": { "methods": [], "disabled": true },
            "5": { "methods": [], "disabled": true },
            "7": { "supported": true },
            "8": { "supported": false },
            "9": { "supported": true },
            "10": { "supported": false },
            "11": { "supported": false },
            "12": { "supported": true },
            "14": { "supported": false },
        },
    }))
    .into_response())
}

async fn keys(State(s): State<ApiState>) -> Answer {
    let c = ctx(&s)?;
    Ok(Json(json!({ "keysets": [eh::keys_json(&c.active)] })).into_response())
}

async fn keys_of(State(s): State<ApiState>, AxPath(id): AxPath<String>) -> Answer {
    let c = ctx(&s)?;
    let day = c
        .day_of(&id)
        .ok_or_else(|| NutError::bad(cashu_nut::KEYSET, format!("unknown keyset {id}")))?;
    let mut k = eh::keys_json(&c.mint.keyset(day));
    k["active"] = json!(day == c.active.day);
    Ok(Json(json!({ "keysets": [k] })).into_response())
}

use crate::ehash::nut as cashu_nut;

async fn keysets(State(s): State<ApiState>) -> Answer {
    let c = ctx(&s)?;
    let sets: Vec<Value> = c
        .days
        .iter()
        .map(|(d, id)| {
            json!({ "id": id, "unit": cashu::UNIT, "active": *d == c.active.day, "input_fee_ppk": 0 })
        })
        .collect();
    Ok(Json(json!({ "keysets": sets })).into_response())
}

async fn blind(State(s): State<ApiState>, headers: HeaderMap, uri: Uri, body: Bytes) -> Answer {
    let c = ctx(&s)?;
    let (origin, named, bad_sig) = {
        let e = s.engine.lock().unwrap();
        let named = nip98::named_hub(uri.query(), |k| e.store().keys().contains(k));
        (
            e.cfg.api.public_base_url.clone(),
            named,
            e.cfg.cheats.ehash_bad_sig,
        )
    };
    // The token must name this hub (`hub=`): an issuance's NIP-98 event is what an
    // auditor holds the hub to (rule 12(a)), and an origin is no proof of whose hub
    // it was for.
    if named != nip98::Named::This {
        return Err(ApiError::Unauthorized(
            "POST /ehash/blind must name this hub: ?hub=<the hub's pubkey>".into(),
        )
        .into());
    }
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("NIP-98 Authorization header required".into()))?;
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let (ev, npub) =
        nip98::verify_with_payload(auth, "POST", &origin, named, pq, now_ms() / 1000, &body)
            .map_err(ApiError::Unauthorized)?;
    let req: MintReq = parse(&body)?;
    let id = cashu::issuance_id(&npub, &req.keyset, &pairs(&req.outputs));
    // A mint made before is answered as it was, whatever has changed since.
    if let Some(a) = s
        .engine
        .lock()
        .unwrap()
        .ehash_issued_answer(&id, &req.outputs)?
    {
        return Ok(signed_now(&s, a));
    }
    if req.keyset != c.active.id {
        return Err(NutError::bad(
            cashu_nut::KEYSET,
            format!("not the active keyset {}", c.active.id),
        )
        .into());
    }
    let sum = eh::check_outputs(&c, &req.outputs)?;
    if let Some(a) = s
        .engine
        .lock()
        .unwrap()
        .ehash_mint_begin(&c, &npub, &id, sum, &req.outputs)?
    {
        return Ok(signed_now(&s, a));
    }
    let (active, outs) = (c.active.clone(), req.outputs.clone());
    let wrong = bad_sig.then(|| c.mint.keyset(c.active.day.wrapping_add(1)));
    let sigs = crypto(&c, move || {
        eh::sign_outputs(&active, wrong.as_deref(), &outs)
    })
    .await?;
    let auth_rec = json!({ "event": ev, "body": String::from_utf8_lossy(&body) });
    let a = s.engine.lock().unwrap().ehash_mint_commit(
        &c,
        &npub,
        &id,
        sum,
        &req.outputs,
        &sigs,
        auth_rec,
    )?;
    Ok(signed_now(&s, a))
}

async fn swap(State(s): State<ApiState>, body: Bytes) -> Answer {
    let c = ctx(&s)?;
    let req: SwapReq = parse(&body)?;
    // The cheap checks first; the curve work runs off the runtime, two at a time.
    let (days, sum_in) = eh::check_inputs(&c, &req.inputs)?;
    let sum_out = eh::check_outputs(&c, &req.outputs)?;
    if sum_in != sum_out {
        return Err(NutError::bad(
            cashu_nut::UNBALANCED,
            format!("inputs are {sum_in} sats and outputs {sum_out}"),
        )
        .into());
    }
    let (mint, ins) = (c.mint.clone(), req.inputs.clone());
    let burns = crypto(&c, move || eh::verify_inputs(&mint, &ins, &days)).await?;
    let ys: Vec<[u8; 33]> = burns.iter().map(|b| b.y).collect();
    let origin = crate::ehash::swap_origin(&ys, &pairs(&req.outputs));
    // A swap made before is answered as it was, on whichever keyset it was made.
    if let Some(a) = s
        .engine
        .lock()
        .unwrap()
        .ehash_swap_begin(&c, &origin, &burns, &req.outputs)?
    {
        return Ok(Json(a).into_response());
    }
    let (active, outs) = (c.active.clone(), req.outputs.clone());
    let sigs = crypto(&c, move || eh::sign_outputs(&active, None, &outs)).await?;
    let a = s
        .engine
        .lock()
        .unwrap()
        .ehash_swap_commit(&c, &origin, &burns, &req.outputs, &sigs)?;
    Ok(Json(a).into_response())
}

#[derive(Deserialize)]
struct CheckReq {
    #[serde(rename = "Ys")]
    ys: Vec<String>,
}

async fn checkstate(State(s): State<ApiState>, body: Bytes) -> Answer {
    let c = ctx(&s)?;
    let req: CheckReq = parse(&body)?;
    if req.ys.len() > c.max_inputs {
        return Err(NutError::bad(cashu_nut::LIMIT, format!("at most {} Ys", c.max_inputs)).into());
    }
    let ys = req
        .ys
        .iter()
        .map(|y| point(y))
        .collect::<Result<Vec<_>, _>>()?;
    let q = ys.clone();
    let spent = read_store(&s, move |st| st.ehash_spent(&q))
        .await?
        .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
    let states: Vec<Value> = ys
        .iter()
        .zip(spent)
        .map(|(y, sp)| {
            json!({
                "Y": hex::encode(y),
                "state": if sp.is_some() { "SPENT" } else { "UNSPENT" },
                "witness": null,
            })
        })
        .collect();
    Ok(Json(json!({ "states": states })).into_response())
}

#[derive(Deserialize)]
struct RestoreReq {
    outputs: Vec<BlindedMessage>,
}

async fn restore(State(s): State<ApiState>, body: Bytes) -> Answer {
    let c = ctx(&s)?;
    let req: RestoreReq = parse(&body)?;
    if req.outputs.len() > c.max_outputs {
        return Err(NutError::bad(
            cashu_nut::LIMIT,
            format!("at most {} outputs", c.max_outputs),
        )
        .into());
    }
    let bs: Vec<[u8; 33]> = req.outputs.iter().map(|o| o.b.0.serialize()).collect();
    let known = read_store(&s, move |st| st.ehash_blinded(&bs))
        .await?
        .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
    let (mut outs, mut sigs) = (Vec::new(), Vec::new());
    for (o, k) in req.outputs.iter().zip(known) {
        let Some(row) = k else { continue };
        let Some(sig) = c.days.get(&row.keyset_day).and_then(|id| row.signature(id)) else {
            continue;
        };
        let mut o = *o;
        o.id = sig.id;
        o.amount = row.amount;
        outs.push(o);
        sigs.push(sig);
    }
    Ok(Json(json!({ "outputs": outs, "signatures": sigs, "promises": sigs })).into_response())
}

async fn redeem(State(s): State<ApiState>, body: Bytes) -> Answer {
    let c = ctx(&s)?;
    let req: RedeemReq = parse(&body)?;
    let script = hubledger::btc::address_to_script(&req.address, Some(&c.chain))
        .map_err(|e| NutError::bad(0, format!("bad address: {e}")))?;
    if !hubledger::btc::is_standard_payout_script(&script) {
        return Err(
            NutError::bad(0, "the address must be P2PKH, P2SH, P2WPKH, P2WSH or P2TR").into(),
        );
    }
    let (days, sum) = eh::check_inputs(&c, &req.inputs)?;
    let (mint, ins) = (c.mint.clone(), req.inputs.clone());
    let burns = crypto(&c, move || eh::verify_inputs(&mint, &ins, &days)).await?;
    let ys: Vec<[u8; 33]> = burns.iter().map(|b| b.y).collect();
    let id = cashu::redeem_id(&ys, &script);
    let made = s
        .engine
        .lock()
        .unwrap()
        .ehash_redeem_begin(&c, &id, &burns, sum)?;
    if let Some(r) = made {
        return Ok(signed_at(&s, crate::Engine::redemption_body(&r), r.unix_ms));
    }
    let r = s
        .engine
        .lock()
        .unwrap()
        .ehash_redeem_commit(&id, &script, &burns, sum)?;
    Ok(signed_at(&s, crate::Engine::redemption_body(&r), r.unix_ms))
}

async fn redemption(State(s): State<ApiState>, AxPath(id): AxPath<String>) -> Answer {
    ctx(&s)?;
    let id = Key32::from_hex(&id)
        .map_err(|_| ApiError::BadRequest("a redemption id is 64 hex characters".into()))?;
    let b = read_store(&s, move |st| crate::Engine::redemption_status(st, &id))
        .await?
        .map_err(|e| ApiError::Internal(format!("{e:#}")))?
        .ok_or_else(|| ApiError::NotFound("no such redemption".into()))?;
    Ok(signed_now(&s, b))
}

async fn miner(
    State(s): State<ApiState>,
    AxPath(npub_s): AxPath<String>,
    Query(q): Query<PageQ>,
    headers: HeaderMap,
    uri: Uri,
) -> Answer {
    ctx(&s)?;
    let npub = miner_arg(&s.engine, &npub_s)?;
    let limit = q.limit.unwrap_or(eh::ISSUANCES_LISTED);
    if !(1..=eh::ISSUANCES_LISTED).contains(&limit) {
        return Err(
            ApiError::BadRequest(format!("limit must be 1 to {}", eh::ISSUANCES_LISTED)).into(),
        );
    }
    let after = q.after.unwrap_or(0).max(0);
    let (origin, named, mode, binding, mintable, since, days) = {
        let e = s.engine.lock().unwrap();
        (
            e.cfg.api.public_base_url.clone(),
            nip98::named_hub(uri.query(), |k| e.store().keys().contains(k)),
            e.payout_mode(&npub),
            // The miner's own signed binding: what says its mode is B.
            e.mode_binding(&npub)
                .and_then(|b| b.raw_event.as_ref())
                .and_then(|ev| serde_json::to_value(ev).ok()),
            e.ehash_mintable(&npub),
            e.state.positive_since.get(&npub).copied(),
            e.ehash_keyset_days(),
        )
    };
    // Always the miner's own: its issuances are what its tokens were made from.
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::Unauthorized("NIP-98 Authorization header required".into()))?;
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    nip98::verify(auth, &npub, "GET", &origin, named, pq, now_ms() / 1000)
        .map_err(ApiError::Unauthorized)?;
    let b = read_store(&s, move |st| {
        crate::Engine::ehash_miner_body(
            st, &npub, mode, binding, mintable, since, &days, after, limit,
        )
    })
    .await?
    .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
    Ok(signed_now(&s, b))
}

async fn liabilities(State(s): State<ApiState>) -> Answer {
    let c = ctx(&s)?;
    let (mint, today) = (c.mint.clone(), c.active.day);
    let b = read_store(&s, move |st| {
        crate::Engine::ehash_liabilities_body(st, &mint, today)
    })
    .await?
    .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
    Ok(signed_now(&s, b))
}

#[derive(Deserialize)]
struct PageQ {
    after: Option<i64>,
    limit: Option<usize>,
    /// `hub=`, which the auditor adds to every request.
    #[allow(dead_code)]
    hub: Option<String>,
}

fn page_of(c: &MintCtx, id: &str, q: &PageQ) -> Result<(u32, i64, usize), Refusal> {
    let day = c
        .day_of(id)
        .ok_or_else(|| ApiError::NotFound(format!("unknown keyset {id}")))?;
    let limit = q.limit.unwrap_or(PAGE);
    if !(1..=PAGE).contains(&limit) {
        return Err(ApiError::BadRequest(format!("limit must be 1 to {PAGE}")).into());
    }
    Ok((day, q.after.unwrap_or(0).max(0), limit))
}

async fn issued(
    State(s): State<ApiState>,
    AxPath(id): AxPath<String>,
    Query(q): Query<PageQ>,
) -> Answer {
    let c = ctx(&s)?;
    let (day, after, limit) = page_of(&c, &id, &q)?;
    let rows = read_store(&s, move |st| st.ehash_issued_page(day, after, limit))
        .await?
        .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "seq": r.seq,
                "amount": r.amount,
                "B_": hex::encode(r.b),
                "C_": hex::encode(r.c),
                "dleq": { "e": hex::encode(r.dleq_e), "s": hex::encode(r.dleq_s) },
                "unix_ms": r.unix_ms,
            })
        })
        .collect();
    let next = rows.last().map(|r| r.seq);
    Ok(signed_now(
        &s,
        json!({ "keyset": c.days.get(&day), "day": day, "items": items, "next_after": next }),
    ))
}

async fn spent(
    State(s): State<ApiState>,
    AxPath(id): AxPath<String>,
    Query(q): Query<PageQ>,
) -> Answer {
    let c = ctx(&s)?;
    let (day, after, limit) = page_of(&c, &id, &q)?;
    let rows = read_store(&s, move |st| st.ehash_spent_page(day, after, limit))
        .await?
        .map_err(|e| ApiError::Internal(format!("{e:#}")))?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "seq": r.seq,
                "amount": r.amount,
                "Y": hex::encode(r.y),
                "unix_ms": r.unix_ms,
            })
        })
        .collect();
    let next = rows.last().map(|r| r.seq);
    Ok(signed_now(
        &s,
        json!({ "keyset": c.days.get(&day), "day": day, "items": items, "next_after": next }),
    ))
}

/// The mint's routes, on the API's state.
pub(super) fn routes() -> Router<ApiState> {
    let big = || DefaultBodyLimit::max(crate::ehash::MAX_MINT_BODY);
    Router::new()
        .route("/ehash/v1/info", get(info))
        .route("/ehash/v1/keys", get(keys))
        .route("/ehash/v1/keys/:id", get(keys_of))
        .route("/ehash/v1/keysets", get(keysets))
        .route("/ehash/v1/swap", post(swap).layer(big()))
        .route("/ehash/v1/checkstate", post(checkstate).layer(big()))
        .route("/ehash/v1/restore", post(restore).layer(big()))
        .route("/ehash/blind", post(blind).layer(big()))
        .route("/ehash/redeem-onchain", post(redeem).layer(big()))
        .route("/ehash/redeem/:id", get(redemption))
        .route("/ehash/liabilities", get(liabilities))
        .route("/ehash/keysets/:id/issued", get(issued))
        .route("/ehash/keysets/:id/spent", get(spent))
        .route("/ehash/:npub", get(miner))
}
