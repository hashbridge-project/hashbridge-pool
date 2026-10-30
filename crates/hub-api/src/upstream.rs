//! The hub as a Stratum V1 client of its P2Poolv2 node (ADR-005). The node's jobs
//! become the hub's jobs, with the node's 8-byte extranonce2 split into the hub's
//! extranonce1 and its miners' extranonce2. Hub-shares (miner shares that meet
//! the session target) are forwarded as `mining.submit`, and the node's answers
//! come back to the engine. Each fresh snapshot root is sent as the session's
//! pool signature (`mining.set_pool_signature`, the HashBridge P2Poolv2 patch),
//! so the node's next jobs commit it. While the session is down the engine serves
//! standalone jobs.

use crate::engine::{JobNotify, UpstreamNotify, UpstreamSubmit, VERSION_ROLLING_MASK};
use crate::SharedEngine;
use anyhow::{anyhow, bail, Context, Result};
use hubledger::btc::{EXTRANONCE1_SIZE, EXTRANONCE2_SIZE};
use hubledger::target::target_from_difficulty;
use hubledger::Key32;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;

/// How the hub logs in to its node.
#[derive(Debug, Clone)]
pub struct UpstreamCfg {
    pub url: String,
    pub user: String,
    pub password: String,
}

const SUBSCRIBE_ID: u64 = 1;
const AUTHORIZE_ID: u64 = 2;
const CONFIGURE_ID: u64 = 3;
const SIGNATURE_ID: u64 = 4;
const FIRST_SUBMIT_ID: u64 = 100;

/// Keep a session to the node up for as long as the hub runs.
pub async fn run(
    engine: SharedEngine,
    jobs: watch::Sender<Option<Arc<JobNotify>>>,
    cfg: UpstreamCfg,
) {
    let mut backoff = 1u64;
    loop {
        let started = std::time::Instant::now();
        let why = match session(&engine, &jobs, &cfg).await {
            Ok(()) => "connection closed".to_string(),
            Err(e) => format!("{e:#}"),
        };
        tracing::warn!(url = %cfg.url, "upstream session ended: {why}");
        let e = engine.clone();
        let _ = tokio::task::spawn_blocking(move || e.lock().unwrap().upstream_down(&why)).await;
        if started.elapsed() > Duration::from_secs(60) {
            backoff = 1;
        }
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(60);
    }
}

fn line(v: Value) -> String {
    let mut s = v.to_string();
    s.push('\n');
    s
}

async fn session(
    engine: &SharedEngine,
    jobs: &watch::Sender<Option<Arc<JobNotify>>>,
    cfg: &UpstreamCfg,
) -> Result<()> {
    let sock = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&cfg.url))
        .await
        .context("connect timed out")??;
    let _ = sock.set_nodelay(true);
    let (r, mut w) = sock.into_split();
    let mut lines = BufReader::new(r).lines();
    let mask = format!("{VERSION_ROLLING_MASK:08x}");
    for req in [
        json!({"id": CONFIGURE_ID, "method": "mining.configure",
               "params": [["version-rolling"], {"version-rolling.mask": mask, "version-rolling.min-bit-count": 2}]}),
        json!({"id": SUBSCRIBE_ID, "method": "mining.subscribe", "params": ["hashbridge-hub/0.1"]}),
        json!({"id": AUTHORIZE_ID, "method": "mining.authorize", "params": [cfg.user, cfg.password]}),
    ] {
        w.write_all(line(req).as_bytes()).await?;
    }

    let mut extranonce1: Option<Vec<u8>> = None;
    let mut authorized = false;
    let mut early: Option<UpstreamNotify> = None;
    let mut next_id = FIRST_SUBMIT_ID;
    let mut in_flight: HashMap<u64, Key32> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    loop {
        tokio::select! {
            l = lines.next_line() => {
                let Some(l) = l? else { return Ok(()) };
                let v: Value = serde_json::from_str(&l).with_context(|| format!("bad line from node: {l}"))?;
                match v.get("method").and_then(|m| m.as_str()) {
                    Some("mining.set_difficulty") => {
                        let d = v["params"][0].as_f64().ok_or_else(|| anyhow!("set_difficulty without a number"))?;
                        let e = engine.clone();
                        tokio::task::spawn_blocking(move || e.lock().unwrap().upstream_set_target(target_from_difficulty(d))).await?;
                    }
                    Some("mining.notify") => {
                        let n = parse_notify(&v["params"])?;
                        match (&extranonce1, authorized) {
                            (Some(en1), true) => publish(engine, jobs, n, en1.clone()).await?,
                            _ => early = Some(n),
                        }
                    }
                    Some("mining.set_version_mask") | Some("client.reconnect") | Some("client.show_message") => {
                        tracing::debug!("upstream: {l}");
                    }
                    Some(other) => tracing::debug!(method = other, "upstream: ignored notification"),
                    None => {
                        let id = v["id"].as_u64().unwrap_or(0);
                        let error = (!v["error"].is_null()).then(|| v["error"].to_string());
                        match id {
                            SUBSCRIBE_ID => {
                                if let Some(e) = error {
                                    bail!("subscribe refused: {e}");
                                }
                                let en1 = hex::decode(v["result"][1].as_str().unwrap_or(""))?;
                                let en2 = v["result"][2].as_u64().unwrap_or(0) as usize;
                                if en2 != EXTRANONCE1_SIZE + EXTRANONCE2_SIZE {
                                    bail!("node offers a {en2}-byte extranonce2; the hub needs {}", EXTRANONCE1_SIZE + EXTRANONCE2_SIZE);
                                }
                                tracing::info!(extranonce1 = %hex::encode(&en1), "upstream subscribed");
                                extranonce1 = Some(en1);
                            }
                            AUTHORIZE_ID => {
                                if error.is_some() || v["result"] == Value::Bool(false) {
                                    bail!("node refused user {}: {}", cfg.user, error.unwrap_or_default());
                                }
                                authorized = true;
                                tracing::info!(user = %cfg.user, "upstream authorized");
                            }
                            CONFIGURE_ID => {
                                if let Some(e) = error {
                                    tracing::warn!("node refused version rolling: {e}");
                                }
                            }
                            SIGNATURE_ID => {
                                let accepted = error.is_none() && v["result"] == Value::Bool(true);
                                let e = engine.clone();
                                tokio::task::spawn_blocking(move || e.lock().unwrap().upstream_root_answer(accepted, error)).await?;
                            }
                            id => {
                                if let Some(share) = in_flight.remove(&id) {
                                    let accepted = error.is_none() && v["result"] == Value::Bool(true);
                                    let e = engine.clone();
                                    tokio::task::spawn_blocking(move || e.lock().unwrap().upstream_ack(&share, accepted, error)).await?;
                                }
                            }
                        }
                        if let (Some(en1), true, Some(n)) = (&extranonce1, authorized, early.take()) {
                            publish(engine, jobs, n, en1.clone()).await?;
                        }
                    }
                }
            }
            _ = tick.tick() => {
                let e = engine.clone();
                let root = tokio::task::spawn_blocking(move || e.lock().unwrap().upstream_root_due()).await?;
                match root {
                    Ok(Some((_, sig))) => {
                        tracing::debug!(root = %hex::encode(&sig[4..8]), "sending the node a root");
                        let req = json!({"id": SIGNATURE_ID, "method": "mining.set_pool_signature", "params": [hex::encode(sig)]});
                        w.write_all(line(req).as_bytes()).await?;
                    }
                    Ok(None) => {}
                    Err(e) => tracing::warn!("snapshot for the node failed: {e:#}"),
                }
                let e = engine.clone();
                let out: Vec<UpstreamSubmit> = tokio::task::spawn_blocking(move || e.lock().unwrap().take_upstream_submits()).await?;
                for s in out {
                    in_flight.insert(next_id, s.share_hash);
                    let req = json!({"id": next_id, "method": "mining.submit", "params": [
                        cfg.user, s.job_id, hex::encode(&s.extranonce2),
                        format!("{:08x}", s.ntime), format!("{:08x}", s.nonce),
                        format!("{:08x}", s.version & VERSION_ROLLING_MASK),
                    ]});
                    next_id += 1;
                    w.write_all(line(req).as_bytes()).await?;
                }
            }
        }
    }
}

fn parse_notify(p: &Value) -> Result<UpstreamNotify> {
    let s = |i: usize| -> Result<String> {
        p[i].as_str()
            .map(str::to_string)
            .ok_or_else(|| anyhow!("mining.notify field {i} is not a string"))
    };
    Ok(UpstreamNotify {
        job_id: s(0)?,
        prevhash: s(1)?,
        coinb1: s(2)?,
        coinb2: s(3)?,
        branch: p[4]
            .as_array()
            .ok_or_else(|| anyhow!("mining.notify branch is not a list"))?
            .iter()
            .map(|h| h.as_str().unwrap_or("").to_string())
            .collect(),
        version: s(5)?,
        nbits: s(6)?,
        ntime: s(7)?,
        clean: p[8].as_bool().unwrap_or(false),
    })
}

/// Hand the node's work to the engine and broadcast the resulting job.
pub(crate) async fn publish(
    engine: &SharedEngine,
    jobs: &watch::Sender<Option<Arc<JobNotify>>>,
    n: UpstreamNotify,
    en1: Vec<u8>,
) -> Result<()> {
    let e = engine.clone();
    match tokio::task::spawn_blocking(move || e.lock().unwrap().upstream_job(&n, &en1)).await? {
        Ok(Some(job)) => {
            let _ = jobs.send(Some(Arc::new(job)));
        }
        Ok(None) => tracing::debug!("upstream job held until it carries a hub root"),
        Err(e) => tracing::warn!("upstream job not served: {e:#}"),
    }
    Ok(())
}
