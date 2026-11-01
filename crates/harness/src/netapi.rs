//! The devnet's public read API: the sharechain (what a sidecar would serve),
//! the chain (what Esplora and a node's `getblockstats` would serve), and a
//! toy relay for evidence events.

use crate::chain::SimChain;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use fed_sidecar::federation::Federation;
use hubledger::nostr::Event;
use hubledger::Key32;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct NetState {
    pub chain: Arc<SimChain>,
    pub fed: Arc<Mutex<Federation>>,
    pub relay: Arc<Mutex<Vec<Event>>>,
}

#[derive(Deserialize)]
struct HubQ {
    hub: Option<String>,
}

#[derive(Deserialize)]
struct RelayQ {
    kind: Option<u32>,
    p: Option<String>,
}

async fn shares(State(s): State<NetState>, Query(q): Query<HubQ>) -> Json<Value> {
    let hub = q.hub.and_then(|h| Key32::from_hex(&h).ok());
    let f = s.fed.lock().unwrap();
    let v: Vec<_> = f
        .shares()
        .iter()
        .filter(|x| hub.is_none_or(|h| x.hub_npub == h))
        .cloned()
        .collect();
    Json(serde_json::to_value(v).unwrap())
}

async fn blocks(State(s): State<NetState>) -> Json<Value> {
    Json(serde_json::to_value(s.fed.lock().unwrap().blocks()).unwrap())
}

async fn tip(State(s): State<NetState>) -> Json<Value> {
    use hub_api::chain::ChainBackend;
    let (h, hash) = s.chain.tip().unwrap();
    Json(json!({ "height": h, "hash": hex::encode(hash) }))
}

async fn payments(State(s): State<NetState>, Path(script): Path<String>) -> Json<Value> {
    let script = hex::decode(script).unwrap_or_default();
    Json(serde_json::to_value(s.chain.payments_to(&script)).unwrap())
}

/// The block at a height as Esplora and `getblockstats` would give it: header
/// time, median time past, bits, subsidy and fees (TDR 06 §5.7).
async fn chain_header(
    State(s): State<NetState>,
    Path(height): Path<u32>,
) -> Result<Json<Value>, axum::http::StatusCode> {
    use hub_api::chain::ChainBackend;
    let h = s
        .chain
        .header_at(height)
        .ok()
        .flatten()
        .ok_or(axum::http::StatusCode::NOT_FOUND)?;
    let (subsidy, totalfee) = s
        .chain
        .reward_at(height)
        .map_err(|_| axum::http::StatusCode::NOT_FOUND)?;
    Ok(Json(json!({
        "height": h.facts.height,
        "hash": hex::encode(h.hash),
        "time": h.facts.time,
        "mediantime": h.facts.mediantime,
        "bits": h.facts.bits,
        "subsidy": subsidy,
        "totalfee": totalfee,
    })))
}

async fn chain_blocks(State(s): State<NetState>) -> Json<Value> {
    let b: Vec<_> = s
        .chain
        .blocks()
        .into_iter()
        .filter(|b| !b.external)
        .collect();
    Json(serde_json::to_value(b).unwrap())
}

async fn post_event(State(s): State<NetState>, Json(ev): Json<Event>) -> Json<Value> {
    if !ev.verify() {
        return Json(json!({ "ok": false, "reason": "invalid event" }));
    }
    s.relay.lock().unwrap().push(ev);
    Json(json!({ "ok": true }))
}

async fn get_events(State(s): State<NetState>, Query(q): Query<RelayQ>) -> Json<Value> {
    let r = s.relay.lock().unwrap();
    let v: Vec<_> = r
        .iter()
        .filter(|e| q.kind.is_none_or(|k| e.kind == k))
        .filter(|e| q.p.as_ref().is_none_or(|p| e.tag("p") == Some(p.as_str())))
        .cloned()
        .collect();
    Json(serde_json::to_value(v).unwrap())
}

pub fn router(state: NetState) -> Router {
    Router::new()
        .route("/fed/shares", get(shares))
        .route("/fed/blocks", get(blocks))
        .route("/chain/tip", get(tip))
        .route("/chain/blocks", get(chain_blocks))
        .route("/chain/header/:height", get(chain_header))
        .route("/chain/payments/:script", get(payments))
        .route("/relay/events", get(get_events).post(post_event))
        .with_state(state)
}
