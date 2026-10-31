//! The hub's link to its HashBridge node (ADR-006 steps 3 and 4), over the
//! version 3 IPC in [`fed_sidecar::node_ipc`]. The node's work becomes the
//! hub's jobs, with the node's 8-byte extranonce2 split into the hub's
//! extranonce1 and its miners' extranonce2, and hub-shares go back as `Submit`.
//! Each root goes with its snapshot's payee list (TDR 05), which the node's
//! shares commit.
//!
//! The node sends no work until the hub has named a root, and each `Work`
//! names the snapshot it commits; the share chain target arrives as compact
//! bits with the work; and each `SubmitResult` says whether the share went onto
//! the share chain. While the link is down the engine serves standalone jobs.

use crate::engine::{JobNotify, UpstreamNotify, UpstreamSubmit};
use crate::SharedEngine;
use anyhow::{anyhow, bail, Context, Result};
use fed_sidecar::node_ipc::{self, Msg};
use hubledger::btc::{EXTRANONCE1_SIZE, EXTRANONCE2_SIZE};
use hubledger::target::from_compact;
use hubledger::Key32;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

/// How the hub reaches its node.
#[derive(Debug, Clone)]
pub struct NodeLinkCfg {
    /// `host:port` of the node's `[hub_ipc]` listener.
    pub url: String,
    pub token: String,
    /// The hub's payout address, which the node's shares pay.
    pub payout_address: String,
}

const HELLO_ID: u64 = 1;
const FIRST_REQUEST_ID: u64 = 100;
const AGENT: &str = concat!("hashbridge-hub/", env!("CARGO_PKG_VERSION"));

/// Keep the link up for as long as the hub runs.
pub async fn run(
    engine: SharedEngine,
    jobs: watch::Sender<Option<Arc<JobNotify>>>,
    cfg: NodeLinkCfg,
) {
    let mut backoff = 1u64;
    loop {
        let started = std::time::Instant::now();
        let why = match session(&engine, &jobs, &cfg).await {
            Ok(()) => "connection closed".to_string(),
            Err(e) => format!("{e:#}"),
        };
        tracing::warn!(url = %cfg.url, "node link ended: {why}");
        let e = engine.clone();
        let _ = tokio::task::spawn_blocking(move || e.lock().unwrap().upstream_down(&why)).await;
        if started.elapsed() > Duration::from_secs(60) {
            backoff = 1;
        }
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(60);
    }
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, id: u64, msg: Msg) -> Result<()> {
    w.write_all(&node_ipc::encode(id, msg)).await?;
    Ok(())
}

/// The next frame, or `None` when the node closed between frames.
async fn recv<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<node_ipc::Envelope>> {
    let mut header = [0u8; 4];
    match r.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let mut body = vec![0u8; node_ipc::frame_len(header)?];
    r.read_exact(&mut body).await?;
    Ok(Some(node_ipc::decode_body(&body)?))
}

async fn session(
    engine: &SharedEngine,
    jobs: &watch::Sender<Option<Arc<JobNotify>>>,
    cfg: &NodeLinkCfg,
) -> Result<()> {
    let sock = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&cfg.url))
        .await
        .context("connect timed out")??;
    let _ = sock.set_nodelay(true);
    let (mut r, mut w) = sock.into_split();
    send(
        &mut w,
        HELLO_ID,
        Msg::Hello {
            token: cfg.token.clone(),
            payout_address: cfg.payout_address.clone(),
            agent: AGENT.into(),
        },
    )
    .await?;
    let welcome = tokio::time::timeout(Duration::from_secs(10), recv(&mut r))
        .await
        .context("no Welcome from the node")??
        .ok_or_else(|| anyhow!("the node closed before Welcome"))?;
    let (extranonce1, version_mask) = match welcome.msg {
        Msg::Welcome {
            extranonce1,
            extranonce2_size,
            version_mask,
            network,
            genesis,
        } => {
            if extranonce2_size as usize != EXTRANONCE1_SIZE + EXTRANONCE2_SIZE {
                bail!(
                    "node offers a {extranonce2_size}-byte extranonce2; the hub needs {}",
                    EXTRANONCE1_SIZE + EXTRANONCE2_SIZE
                );
            }
            tracing::info!(%extranonce1, %network, %genesis, "node link accepted");
            (hex::decode(&extranonce1)?, version_mask)
        }
        Msg::Error { message } => bail!("node refused the link: {message}"),
        other => bail!("expected Welcome, got {other:?}"),
    };
    let e = engine.clone();
    tokio::task::spawn_blocking(move || e.lock().unwrap().upstream_link_up()).await?;

    let mut next_id = FIRST_REQUEST_ID;
    let mut in_flight: HashMap<u64, Key32> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    loop {
        tokio::select! {
            frame = recv(&mut r) => {
                let Some(env) = frame? else { return Ok(()) };
                match env.msg {
                    Msg::Work { job_id, prevhash, coinb1, coinb2, merkle_branch, version, nbits, ntime, clean, share_bits, snapshot_seq } => {
                        tracing::debug!(%job_id, snapshot_seq, "work from the node");
                        let n = UpstreamNotify { job_id, prevhash, coinb1, coinb2, branch: merkle_branch, version, nbits, ntime, clean, snapshot_seq };
                        let e = engine.clone();
                        tokio::task::spawn_blocking(move || e.lock().unwrap().upstream_set_target(from_compact(share_bits))).await?;
                        publish(engine, jobs, n, extranonce1.clone()).await?;
                    }
                    Msg::SubmitResult { job_id, hash, share, block, reason } => {
                        if block {
                            tracing::info!(%hash, %job_id, "node: hub-share met the bitcoin target");
                        }
                        if let Some(share_hash) = in_flight.remove(&env.id) {
                            let e = engine.clone();
                            tokio::task::spawn_blocking(move || e.lock().unwrap().upstream_ack(&share_hash, share, reason)).await?;
                        }
                    }
                    Msg::Error { message } => bail!("node: {message}"),
                    other => bail!("unexpected message from the node: {other:?}"),
                }
            }
            _ = tick.tick() => {
                let e = engine.clone();
                let root = tokio::task::spawn_blocking(move || {
                    let mut e = e.lock().unwrap();
                    let due = e.upstream_root_due()?;
                    Ok::<_, anyhow::Error>(due.map(|(seq, root)| {
                        // TDR 05 §4. Without a list the fallback takes the whole
                        // share and the hub owes every leaf from its ledger.
                        let list = e.payee_list(seq).unwrap_or_else(|err| {
                            tracing::warn!(seq, "no payee list for the node: {err:#}");
                            Vec::new()
                        });
                        (seq, root, list)
                    }))
                })
                .await?;
                match root {
                    Ok(Some((snapshot_seq, root, list))) => {
                        tracing::debug!(snapshot_seq, root = %root.short(), payees = list.len(), "sending the node a root");
                        let payees = list.iter().map(node_ipc::IpcPayee::from).collect();
                        let msg = Msg::SetRoot { snapshot_seq, root: root.hex(), payees };
                        send(&mut w, next_id, msg).await?;
                        next_id += 1;
                    }
                    Ok(None) => {}
                    Err(e) => tracing::warn!("snapshot for the node failed: {e:#}"),
                }
                let e = engine.clone();
                let out: Vec<UpstreamSubmit> = tokio::task::spawn_blocking(move || e.lock().unwrap().take_upstream_submits()).await?;
                for s in out {
                    in_flight.insert(next_id, s.share_hash);
                    let msg = Msg::Submit {
                        job_id: s.job_id,
                        extranonce2: hex::encode(&s.extranonce2),
                        ntime: format!("{:08x}", s.ntime),
                        nonce: format!("{:08x}", s.nonce),
                        version: format!("{:08x}", s.version & version_mask),
                    };
                    send(&mut w, next_id, msg).await?;
                    next_id += 1;
                }
            }
        }
    }
}

/// Hand the node's work to the engine and broadcast the resulting job.
async fn publish(
    engine: &SharedEngine,
    jobs: &watch::Sender<Option<Arc<JobNotify>>>,
    n: UpstreamNotify,
    en1: Vec<u8>,
) -> Result<()> {
    let e = engine.clone();
    match tokio::task::spawn_blocking(move || e.lock().unwrap().upstream_job(&n, &en1)).await? {
        Ok(job) => {
            let _ = jobs.send(Some(Arc::new(job)));
        }
        Err(e) => tracing::warn!("node work not served: {e:#}"),
    }
    Ok(())
}
