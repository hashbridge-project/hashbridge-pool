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
//! the share chain. While the link is down the engine serves standalone jobs, and so it
//! does after an `Error` that names a heavier fork the node cannot follow (B6), until the
//! node is well again.
//!
//! A TCP connection can die with no word to either end, and the kernel takes up to half
//! an hour to say so. A node has always something to say: `Work` for each root, sent
//! every template refresh, and a verdict for each share. So a node with nothing to say
//! is treated as gone, rather than leaving miners earning receipts for shares that
//! reach nobody (lab, 2026-11-03).

use crate::engine::{JobNotify, NodeNotify, NodeSubmit};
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
/// Bound every outbound IPC write so a wedged peer cannot freeze the link.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Outbound frames buffered while the dedicated writer task drains TCP.
const WRITE_QUEUE_CAP: usize = 256;

/// Keep the link up for as long as the hub runs, giving up on a silent node after
/// three template refreshes, and no sooner than its 30 s for a share's verdict allows.
pub async fn run(
    engine: SharedEngine,
    jobs: watch::Sender<Option<Arc<JobNotify>>>,
    cfg: NodeLinkCfg,
) {
    let refresh = engine.lock().unwrap().cfg.bitcoind.template_refresh_secs;
    run_with_limit(
        engine,
        jobs,
        cfg,
        Duration::from_secs((3 * refresh).max(90)),
    )
    .await
}

/// [`run`], with the silence it allows a node.
pub async fn run_with_limit(
    engine: SharedEngine,
    jobs: watch::Sender<Option<Arc<JobNotify>>>,
    cfg: NodeLinkCfg,
    silence_limit: Duration,
) {
    let mut backoff = 1u64;
    loop {
        let started = std::time::Instant::now();
        let why = match session(&engine, &jobs, &cfg, silence_limit).await {
            Ok(()) => "connection closed".to_string(),
            Err(e) => format!("{e:#}"),
        };
        tracing::warn!(url = %cfg.url, "node link ended: {why}");
        let e = engine.clone();
        let _ = tokio::task::spawn_blocking(move || e.lock().unwrap().node_down(&why)).await;
        if started.elapsed() > Duration::from_secs(60) {
            backoff = 1;
        }
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(60);
    }
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, id: u64, msg: Msg) -> Result<()> {
    send_with_timeout(w, id, msg, WRITE_TIMEOUT).await
}

async fn send_with_timeout<W: AsyncWrite + Unpin>(
    w: &mut W,
    id: u64,
    msg: Msg,
    limit: Duration,
) -> Result<()> {
    tokio::time::timeout(limit, w.write_all(&node_ipc::encode(id, msg)))
        .await
        .context("node write timed out")??;
    Ok(())
}

fn enqueue(out_tx: &tokio::sync::mpsc::Sender<(u64, Msg)>, id: u64, msg: Msg) -> Result<()> {
    match out_tx.try_send((id, msg)) {
        Ok(()) => Ok(()),
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            bail!("node send queue full ({WRITE_QUEUE_CAP} frames pending)")
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            bail!("node writer stopped")
        }
    }
}

/// The next frame, or `None` when the node closed between frames.
/// Ends the task when its session ends.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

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
    silence_limit: Duration,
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
            engine
                .lock()
                .unwrap()
                .check_node_chain(&network, &genesis)?;
            tracing::info!(%extranonce1, %network, %genesis, "node link accepted");
            (hex::decode(&extranonce1)?, version_mask)
        }
        Msg::Error { message } => {
            node_error(engine, &message).await?;
            bail!("node refused the link: {message}")
        }
        other => bail!("expected Welcome, got {other:?}"),
    };
    let e = engine.clone();
    tokio::task::spawn_blocking(move || e.lock().unwrap().node_link_up()).await?;

    // Reading a frame takes several reads, and a `select!` drops whichever branch did
    // not finish: with the tick below, a frame split across packets would lose the bytes
    // read so far and the stream its place. So frames are read on their own task.
    let (frame_tx, mut frames) = tokio::sync::mpsc::channel(64);
    let reader = tokio::spawn(async move {
        loop {
            let frame = recv(&mut r).await;
            let more = matches!(frame, Ok(Some(_)));
            if frame_tx.send(frame).await.is_err() || !more {
                return;
            }
        }
    });
    let _reader = AbortOnDrop(reader);

    // Outbound frames write on their own task with a per-frame timeout so TCP
    // backpressure can never stall `frames.recv()` or the silence watchdog and
    // trigger a bidirectional send/recv buffer deadlock.
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<(u64, Msg)>(WRITE_QUEUE_CAP);
    let (writer_err_tx, mut writer_err_rx) = tokio::sync::oneshot::channel::<anyhow::Error>();
    let writer = tokio::spawn(async move {
        while let Some((id, msg)) = out_rx.recv().await {
            if let Err(e) = send(&mut w, id, msg).await {
                let _ = writer_err_tx.send(e);
                return;
            }
        }
    });
    let _writer = AbortOnDrop(writer);

    let mut next_id = FIRST_REQUEST_ID;
    let mut in_flight: HashMap<u64, Key32> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    let mut last_heard = std::time::Instant::now();
    let mut has_work = false;
    loop {
        tokio::select! {
            err = &mut writer_err_rx => {
                match err {
                    Ok(e) => return Err(e),
                    Err(_) => bail!("node writer task ended"),
                }
            }
            frame = frames.recv() => {
                let Some(frame) = frame else { return Ok(()) };
                let Some(env) = frame? else { return Ok(()) };
                last_heard = std::time::Instant::now();
                has_work |= matches!(env.msg, Msg::Work { .. });
                match env.msg {
                    Msg::Work { job_id, prevhash, coinb1, coinb2, merkle_branch, version, nbits, ntime, clean, share_bits, snapshot_seq } => {
                        tracing::debug!(%job_id, snapshot_seq, "work from the node");
                        let n = NodeNotify { job_id, prevhash, coinb1, coinb2, branch: merkle_branch, version, nbits, ntime, clean, snapshot_seq };
                        let e = engine.clone();
                        tokio::task::spawn_blocking(move || e.lock().unwrap().node_set_target(from_compact(share_bits))).await?;
                        publish(engine, jobs, n, extranonce1.clone()).await?;
                    }
                    Msg::SubmitResult { job_id, hash, share, block, reason } => {
                        if block {
                            tracing::info!(%hash, %job_id, "node: hub-share met the bitcoin target");
                        }
                        if let Some(share_hash) = in_flight.remove(&env.id) {
                            let e = engine.clone();
                            tokio::task::spawn_blocking(move || e.lock().unwrap().node_ack(&share_hash, share, reason)).await?;
                        }
                    }
                    Msg::Error { message } => {
                        node_error(engine, &message).await?;
                        bail!("node: {message}")
                    }
                    other => bail!("unexpected message from the node: {other:?}"),
                }
            }
            _ = tick.tick() => {
                // A node holding work back while it syncs says nothing, and has
                // none of our shares to answer.
                if (has_work || !in_flight.is_empty()) && last_heard.elapsed() > silence_limit {
                    bail!("the node has said nothing for {} s", silence_limit.as_secs());
                }
                let e = engine.clone();
                let root = tokio::task::spawn_blocking(move || {
                    let mut e = e.lock().unwrap();
                    let due = e.node_root_due()?;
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
                        enqueue(&out_tx, next_id, msg)?;
                        next_id += 1;
                    }
                    Ok(None) => {}
                    Err(e) => tracing::warn!("snapshot for the node failed: {e:#}"),
                }
                let e = engine.clone();
                let out: Vec<NodeSubmit> = tokio::task::spawn_blocking(move || e.lock().unwrap().take_node_submits()).await?;
                for s in out {
                    in_flight.insert(next_id, s.share_hash);
                    let msg = Msg::Submit {
                        job_id: s.job_id,
                        extranonce2: hex::encode(&s.extranonce2),
                        ntime: format!("{:08x}", s.ntime),
                        nonce: format!("{:08x}", s.nonce),
                        version: format!("{:08x}", s.version & version_mask),
                    };
                    enqueue(&out_tx, next_id, msg)?;
                    next_id += 1;
                }
            }
        }
    }
}

/// An error that says the node cannot follow the federation's share chain is more than a
/// lost link: the hub takes no work from it until it is well (B6).
async fn node_error(engine: &SharedEngine, message: &str) -> Result<()> {
    if message.starts_with(node_ipc::UNRESOLVABLE_FORK) {
        let (e, message) = (engine.clone(), message.to_string());
        tokio::task::spawn_blocking(move || e.lock().unwrap().node_fork_seen(&message)).await?;
    }
    Ok(())
}

/// Hand the node's work to the engine and broadcast the resulting job.
async fn publish(
    engine: &SharedEngine,
    jobs: &watch::Sender<Option<Arc<JobNotify>>>,
    n: NodeNotify,
    en1: Vec<u8>,
) -> Result<()> {
    let e = engine.clone();
    match tokio::task::spawn_blocking(move || e.lock().unwrap().node_job(&n, &en1)).await? {
        Ok(Some(job)) => {
            let _ = jobs.send(Some(Arc::new(job)));
        }
        // Said once, when the hub learned of the fork.
        Ok(None) => tracing::debug!("node work not taken: its share chain is on a lost fork"),
        Err(e) => tracing::warn!("node work not served: {e:#}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn send_times_out_when_peer_stops_reading() {
        // Tiny duplex buffer that fills immediately when the peer does not drain it.
        let (mut writer, _stuck_reader) = tokio::io::duplex(8);
        let msg = Msg::SetRoot {
            snapshot_seq: 1,
            root: "00".repeat(32),
            payees: Vec::new(),
        };
        let err = send_with_timeout(&mut writer, 1, msg, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "expected write timeout, got: {err:#}"
        );
    }

    #[test]
    fn enqueue_fails_fast_when_writer_queue_is_full() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<(u64, Msg)>(2);
        let mk = |seq| Msg::SetRoot {
            snapshot_seq: seq,
            root: "00".repeat(32),
            payees: Vec::new(),
        };
        enqueue(&tx, 1, mk(1)).unwrap();
        enqueue(&tx, 2, mk(2)).unwrap();
        let err = enqueue(&tx, 3, mk(3)).unwrap_err();
        assert!(
            err.to_string().contains("send queue full"),
            "expected queue-full error, got: {err:#}"
        );
    }
}
