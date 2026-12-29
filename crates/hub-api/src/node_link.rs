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
//! node is well again. An `Error` that refuses one root (`root_refused:`) ends nothing: the
//! node stays on the root before, and the engine decides what to name it next.
//!
//! A hub-share is the node's from its answer on, not from its sending: the engine keeps each
//! in `node_submits` until then, and gives those a lost link or a restart left unanswered to
//! the next session, whose node still knows the jobs. It counts as sent once its frame was
//! written whole: one a lost link cut short goes with the next session whatever its age. One
//! that is a Bitcoin block wakes the link rather than waiting for its tick. So many are in
//! flight at a time, and a node that leaves one unanswered for longer than it says it takes is
//! treated as gone, whatever work it goes on sending: the next session asks again.
//!
//! A TCP connection can die with no word to either end, and the kernel takes up to half
//! an hour to say so. A node has always something to say: `Work` for each root, sent
//! every template refresh, and a verdict for each share. So a node with nothing to say
//! is treated as gone, rather than leaving miners earning receipts for shares that
//! reach nobody (lab, 2026-11-03).

use crate::engine::{JobNotify, NodeNotify, NodeSubmit, NODE_SUBMITS_PER_PASS};
use crate::SharedEngine;
use anyhow::{anyhow, bail, Context, Result};
use fed_sidecar::network::BuiltRules;
use fed_sidecar::node_ipc::{self, Msg};
use hubledger::btc::{EXTRANONCE1_SIZE, EXTRANONCE2_SIZE};
use hubledger::target::from_compact;
use hubledger::Key32;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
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
/// Of those, room hub-shares leave for the roots.
const WRITE_QUEUE_SPARE: usize = 16;
/// Roots whose refusal can still be told by its envelope id.
const ROOTS_SENT: usize = 32;
/// Hub-shares sent on a link and not answered, at most; and of those, how many only blocks take.
const IN_FLIGHT_MAX: usize = 256;
const IN_FLIGHT_FOR_BLOCKS: usize = 16;
/// How long a hub-share goes unanswered before the link is given up. The node gives its share
/// chain 30 s.
const ANSWER_LIMIT: Duration = Duration::from_secs(90);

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
    run_with_limits(engine, jobs, cfg, silence_limit, ANSWER_LIMIT).await
}

/// [`run_with_limit`], with the time it allows a hub-share's answer.
pub async fn run_with_limits(
    engine: SharedEngine,
    jobs: watch::Sender<Option<Arc<JobNotify>>>,
    cfg: NodeLinkCfg,
    silence_limit: Duration,
    answer_limit: Duration,
) {
    let mut backoff = 1u64;
    loop {
        let started = Instant::now();
        let written = Written::default();
        let ended = session(&engine, &jobs, &cfg, silence_limit, answer_limit, &written).await;
        let why = match ended {
            Ok(()) => "connection closed".to_string(),
            Err(e) => format!("{e:#}"),
        };
        tracing::warn!(url = %cfg.url, "node link ended: {why}");
        let e = engine.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let mut e = e.lock().unwrap();
            e.node_submits_written(written.take());
            e.node_down(&why)
        })
        .await;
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

/// A frame for the writer.
struct Frame {
    id: u64,
    msg: Msg,
    /// The hub-share it is the `Submit` of.
    share: Option<Key32>,
}

/// The hub-shares a session's writer wrote out, until the engine counts them.
#[derive(Clone, Default)]
struct Written(Arc<Mutex<Vec<Key32>>>);

impl Written {
    fn take(&self) -> Vec<Key32> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

/// Write out what is queued, until a write fails or the session drops the queue. A hub-share is
/// noted only once its whole frame is written.
async fn write_frames<W: AsyncWrite + Unpin>(
    mut w: W,
    mut frames: tokio::sync::mpsc::Receiver<Frame>,
    written: Written,
) -> Result<()> {
    while let Some(Frame { id, msg, share }) = frames.recv().await {
        send(&mut w, id, msg).await?;
        written.0.lock().unwrap().extend(share);
    }
    Ok(())
}

fn enqueue(out_tx: &tokio::sync::mpsc::Sender<Frame>, frame: Frame) -> Result<()> {
    match out_tx.try_send(frame) {
        Ok(()) => Ok(()),
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            bail!("node send queue full ({WRITE_QUEUE_CAP} frames pending)")
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            bail!("node writer stopped")
        }
    }
}

/// Ends the task when its session ends.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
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
    silence_limit: Duration,
    answer_limit: Duration,
    written: &Written,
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
            ruleset_version,
            max_payees,
        } => {
            if extranonce2_size as usize != EXTRANONCE1_SIZE + EXTRANONCE2_SIZE {
                bail!(
                    "node offers a {extranonce2_size}-byte extranonce2; the hub needs {}",
                    EXTRANONCE1_SIZE + EXTRANONCE2_SIZE
                );
            }
            let rules = BuiltRules {
                ruleset_version: ruleset_version.map(u64::from),
                max_payees: max_payees.map(|n| n as u64),
                max_uncles: None,
            };
            engine
                .lock()
                .unwrap()
                .check_node_chain(&network, &genesis, &rules)?;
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
    let wake = tokio::task::spawn_blocking(move || {
        let mut e = e.lock().unwrap();
        e.node_link_up();
        e.node_wake.clone()
    })
    .await?;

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
    let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Frame>(WRITE_QUEUE_CAP);
    let (writer_err_tx, mut writer_err_rx) = tokio::sync::oneshot::channel::<anyhow::Error>();
    let writing = write_frames(w, out_rx, written.clone());
    let writer = tokio::spawn(async move {
        if let Err(e) = writing.await {
            let _ = writer_err_tx.send(e);
        }
    });
    let _writer = AbortOnDrop(writer);

    let mut submits = Submits {
        next_id: FIRST_REQUEST_ID,
        version_mask,
        in_flight: BTreeMap::new(),
    };
    let mut roots = RootsSent::default();
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    let mut last_heard = Instant::now();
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
                last_heard = Instant::now();
                has_work |= matches!(env.msg, Msg::Work { .. });
                match env.msg {
                    Msg::Work { job_id, prevhash, coinb1, coinb2, merkle_branch, version, nbits, ntime, clean, share_bits, snapshot_seq } => {
                        tracing::debug!(%job_id, snapshot_seq, "work from the node");
                        roots.taken(snapshot_seq);
                        let n = NodeNotify { job_id, prevhash, coinb1, coinb2, branch: merkle_branch, version, nbits, ntime, clean, snapshot_seq };
                        let e = engine.clone();
                        tokio::task::spawn_blocking(move || e.lock().unwrap().node_set_target(from_compact(share_bits))).await?;
                        publish(engine, jobs, n, extranonce1.clone()).await?;
                    }
                    Msg::SubmitResult { job_id, hash, share, block, reason } => {
                        if block {
                            tracing::info!(%hash, %job_id, "node: hub-share met the bitcoin target");
                        }
                        if let Some((share_hash, _)) = submits.in_flight.remove(&env.id) {
                            let e = engine.clone();
                            tokio::task::spawn_blocking(move || e.lock().unwrap().node_ack(&share_hash, share, reason)).await?;
                        }
                    }
                    Msg::Error { message } => {
                        if let Some(reason) = message.strip_prefix(node_ipc::ROOT_REFUSED) {
                            let Some(seq) = roots.refused(env.id) else {
                                tracing::warn!(id = env.id, "the node refused a root that is not waiting for its word: {reason}");
                                continue;
                            };
                            let (e, reason) = (engine.clone(), reason.to_string());
                            tokio::task::spawn_blocking(move || e.lock().unwrap().node_root_refused(seq, &reason)).await?;
                            continue;
                        }
                        node_error(engine, &message).await?;
                        bail!("node: {message}")
                    }
                    other => bail!("unexpected message from the node: {other:?}"),
                }
            }
            _ = wake.notified() => submits.send_due(engine, &out_tx, written).await?,
            _ = tick.tick() => {
                // A node holding work back while it syncs says nothing, and has
                // none of our shares to answer.
                if (has_work || !submits.in_flight.is_empty()) && last_heard.elapsed() > silence_limit {
                    bail!("the node has said nothing for {} s", silence_limit.as_secs());
                }
                if submits.oldest().is_some_and(|waited| waited > answer_limit) {
                    bail!("the node has left a hub-share unanswered for {} s", answer_limit.as_secs());
                }
                submits.send_due(engine, &out_tx, written).await?;
                let e = engine.clone();
                let root = tokio::task::spawn_blocking(move || {
                    e.lock().unwrap().node_root_to_send()
                })
                .await?;
                match root {
                    Ok(Some((snapshot_seq, root, list))) => {
                        tracing::debug!(snapshot_seq, root = %root.short(), payees = list.len(), "sending the node a root");
                        let payees = list.iter().map(node_ipc::IpcPayee::from).collect();
                        let msg = Msg::SetRoot { snapshot_seq, root: root.hex(), payees };
                        let id = submits.request_id();
                        enqueue(&out_tx, Frame { id, msg, share: None })?;
                        roots.sent(id, snapshot_seq);
                    }
                    Ok(None) => {}
                    Err(e) => tracing::warn!("no root for the node: {e:#}"),
                }
            }
        }
    }
}

/// The roots of one session, by envelope id, that the node may still refuse. It takes them in
/// order, so its word on one is its word on those before.
#[derive(Default)]
struct RootsSent(VecDeque<(u64, u32)>);

impl RootsSent {
    fn sent(&mut self, id: u64, seq: u32) {
        self.0.push_back((id, seq));
        if self.0.len() > ROOTS_SENT {
            self.0.pop_front();
        }
    }

    /// The node refused root `id`: its snapshot, once. `None` for one it was not sent, or gave
    /// its word on already.
    fn refused(&mut self, id: u64) -> Option<u32> {
        let at = self.0.iter().position(|r| r.0 == id)?;
        self.0.drain(..=at).next_back().map(|r| r.1)
    }

    /// The node's work commits snapshot `seq`.
    fn taken(&mut self, seq: u32) {
        self.0.retain(|r| r.1 > seq);
    }
}

/// The hub-shares of one session, sent and not answered.
struct Submits {
    next_id: u64,
    version_mask: u32,
    in_flight: BTreeMap<u64, (Key32, Instant)>,
}

/// How many hub-shares may go now, and how many more that are blocks, with `in_flight`
/// unanswered and `room` in the writer's queue.
fn submits_allowed(in_flight: usize, room: usize) -> (usize, usize) {
    let free = IN_FLIGHT_MAX.saturating_sub(in_flight).min(room);
    let blocks = free.min(IN_FLIGHT_FOR_BLOCKS);
    ((free - blocks).min(NODE_SUBMITS_PER_PASS), blocks)
}

impl Submits {
    fn request_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// How long the oldest has waited for its answer.
    fn oldest(&self) -> Option<Duration> {
        let (_, (_, at)) = self.in_flight.first_key_value()?;
        Some(at.elapsed())
    }

    /// Send what the engine has queued, no more than the writer has room for and the node may
    /// leave unanswered: the rest goes with a later tick.
    async fn send_due(
        &mut self,
        engine: &SharedEngine,
        out_tx: &tokio::sync::mpsc::Sender<Frame>,
        written: &Written,
    ) -> Result<()> {
        let room = out_tx.capacity().saturating_sub(WRITE_QUEUE_SPARE);
        let (max, blocks) = submits_allowed(self.in_flight.len(), room);
        let (e, written) = (engine.clone(), written.take());
        let out: Vec<NodeSubmit> = tokio::task::spawn_blocking(move || {
            let mut e = e.lock().unwrap();
            e.node_submits_written(written);
            e.take_node_submits_and(max, blocks)
        })
        .await?;
        for s in out {
            let id = self.request_id();
            self.in_flight.insert(id, (s.share_hash, Instant::now()));
            let msg = Msg::Submit {
                job_id: s.job_id,
                extranonce2: hex::encode(&s.extranonce2),
                ntime: format!("{:08x}", s.ntime),
                nonce: format!("{:08x}", s.nonce),
                version: format!("{:08x}", s.version & self.version_mask),
            };
            let share = Some(s.share_hash);
            enqueue(out_tx, Frame { id, msg, share })?;
        }
        Ok(())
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
        Ok(None) => tracing::debug!("node work not taken: the hub mines standalone"),
        Err(e) => tracing::warn!("node work not served: {e:#}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal counts once, for the root it names: another of the same request, or of one the
    /// node was never sent, is nothing.
    #[test]
    fn a_refusal_is_taken_once_for_the_root_it_names() {
        let mut roots = RootsSent::default();
        for (id, seq) in [(100, 5), (101, 6), (102, 6), (103, 7)] {
            roots.sent(id, seq);
        }
        assert_eq!(roots.refused(99), None);
        assert_eq!(roots.refused(101), Some(6));
        assert_eq!(roots.refused(101), None, "said already");
        assert_eq!(
            roots.refused(100),
            None,
            "taken, or the node would have said"
        );
        assert_eq!(roots.refused(102), Some(6), "named again, refused again");
        roots.sent(104, 8);
        roots.taken(7);
        assert_eq!(roots.refused(103), None);
        assert_eq!(roots.refused(104), Some(8));
        for id in 200..300 {
            roots.sent(id, id as u32);
        }
        assert_eq!(roots.0.len(), ROOTS_SENT);
    }

    /// What is in flight is bounded, and a block goes where a hub-share has to wait.
    #[test]
    fn shares_in_flight_are_bounded_with_room_left_for_blocks() {
        assert_eq!(submits_allowed(0, 240), (NODE_SUBMITS_PER_PASS, 16));
        assert_eq!(submits_allowed(200, 240), (40, 16));
        assert_eq!(submits_allowed(240, 240), (0, 16));
        assert_eq!(submits_allowed(250, 240), (0, 6));
        assert_eq!(submits_allowed(256, 240), (0, 0));
        assert_eq!(submits_allowed(300, 240), (0, 0));
        assert_eq!(submits_allowed(0, 0), (0, 0));
    }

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

    /// The link goes with a batch half written: the hub-share whose frame was cut short, and the
    /// one behind it, were not sent.
    #[tokio::test]
    async fn only_a_hub_share_written_whole_is_noted_as_sent() {
        let submit = |n: u8| Frame {
            id: n.into(),
            msg: Msg::Submit {
                job_id: "job-a".into(),
                extranonce2: "00".repeat(8),
                ntime: "00000000".into(),
                nonce: format!("{n:08x}"),
                version: "20000000".into(),
            },
            share: Some(Key32([n; 32])),
        };
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let root = Msg::SetRoot {
            snapshot_seq: 1,
            root: "00".repeat(32),
            payees: Vec::new(),
        };
        let root = Frame {
            id: 9,
            msg: root,
            share: None,
        };
        let whole: usize = [&root, &submit(1)]
            .map(|f| node_ipc::encode(f.id, f.msg.clone()).len())
            .iter()
            .sum();
        for f in [root, submit(1), submit(2), submit(3)] {
            enqueue(&tx, f).unwrap();
        }
        let (hub, mut node) = tokio::io::duplex(16);
        let written = Written::default();
        let writer = tokio::spawn(write_frames(hub, rx, written.clone()));
        node.read_exact(&mut vec![0; whole + 1]).await.unwrap();
        drop(node);
        assert!(writer.await.unwrap().is_err());
        assert_eq!(written.take(), [Key32([1; 32])]);
    }

    #[test]
    fn enqueue_fails_fast_when_writer_queue_is_full() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<Frame>(2);
        let mk = |seq: u32| Frame {
            id: seq.into(),
            msg: Msg::SetRoot {
                snapshot_seq: seq,
                root: "00".repeat(32),
                payees: Vec::new(),
            },
            share: None,
        };
        enqueue(&tx, mk(1)).unwrap();
        enqueue(&tx, mk(2)).unwrap();
        let err = enqueue(&tx, mk(3)).unwrap_err();
        assert!(
            err.to_string().contains("send queue full"),
            "expected queue-full error, got: {err:#}"
        );
    }
}
