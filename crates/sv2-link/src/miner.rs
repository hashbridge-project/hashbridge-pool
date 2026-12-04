//! Downstream SV2 test miner (feature `sim`): low-level client helper and an
//! autonomous CPU miner supporting both Standard (`OpenStandardMiningChannel`)
//! and Extended (`OpenExtendedMiningChannel`) channels, for `sv2-link` and
//! `harness` integration tests.

use crate::coinbase::{self, Hash32};
use crate::error::{Conn, Error, Result};
use crate::msg;
use crate::noise::{self, NoiseReader, NoiseWriter};
use common_messages_sv2::{Protocol, SetupConnectionOwned};
use mining_sv2::{
    NewExtendedMiningJobOwned, NewMiningJobOwned, OpenExtendedMiningChannelOwned,
    OpenExtendedMiningChannelSuccessOwned, OpenStandardMiningChannelOwned,
    OpenStandardMiningChannelSuccessOwned, SetNewPrevHashOwned, SubmitSharesExtendedOwned,
    SubmitSharesStandardOwned,
};
use parsers_sv2::{AnyMessageOwned, CommonMessagesOwned, MiningOwned};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

/// Low-level downstream SV2 mining connection over Noise.
pub struct MinerConn {
    r: NoiseReader,
    w: NoiseWriter,
    pub used_version: u16,
    pub flags: u32,
}

impl MinerConn {
    /// Complete Noise handshake and `SetupConnection` for `MiningProtocol`.
    pub async fn connect(
        addr: &str,
        authority: [u8; 32],
        flags: u32,
        timeout: Duration,
    ) -> Result<Self> {
        let (mut r, mut w) = noise::connect(addr, authority, timeout).await?;
        let setup = SetupConnectionOwned {
            protocol: Protocol::MiningProtocol,
            min_version: msg::PROTOCOL_VERSION,
            max_version: msg::PROTOCOL_VERSION,
            flags,
            endpoint_host: msg::str0255("127.0.0.1")?,
            endpoint_port: 3336,
            vendor: msg::str0255("hashbridge-test")?,
            hardware_version: msg::str0255("sim")?,
            firmware: msg::str0255("0.1")?,
            device_id: msg::str0255("miner")?,
        };
        w.send(msg::common(setup)).await?;
        let reply = tokio::time::timeout(timeout, r.read_message())
            .await
            .map_err(|_| Error::Timeout("SetupConnection reply".into()))??;
        match reply {
            AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionSuccess(ok)) => {
                Ok(MinerConn {
                    r,
                    w,
                    used_version: ok.used_version,
                    flags: ok.flags,
                })
            }
            AnyMessageOwned::Common(CommonMessagesOwned::SetupConnectionError(e)) => {
                Err(Error::SetupRefused {
                    conn: Conn::Pool,
                    code: msg::text(&e.error_code),
                })
            }
            other => Err(Error::Protocol(format!(
                "unexpected SetupConnection reply: {}",
                msg::name(&other)
            ))),
        }
    }

    pub async fn open_standard(
        &mut self,
        request_id: u32,
        user_identity: &str,
        nominal_hash_rate: f32,
        max_target: Hash32,
        timeout: Duration,
    ) -> Result<OpenStandardMiningChannelSuccessOwned> {
        let open = OpenStandardMiningChannelOwned {
            request_id,
            user_identity: msg::str0255(user_identity)?,
            nominal_hash_rate,
            max_target: msg::u256(&max_target),
        };
        self.w
            .send(msg::mining(MiningOwned::OpenStandardMiningChannel(open)))
            .await?;
        loop {
            let reply = self.recv(timeout).await?;
            match reply {
                AnyMessageOwned::Mining(MiningOwned::OpenStandardMiningChannelSuccess(ok))
                    if ok.request_id == request_id =>
                {
                    return Ok(ok);
                }
                AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e))
                    if e.request_id == request_id =>
                {
                    return Err(Error::ChannelRefused(msg::text(&e.error_code)));
                }
                _ => continue,
            }
        }
    }

    pub async fn open_extended(
        &mut self,
        request_id: u32,
        user_identity: &str,
        nominal_hash_rate: f32,
        max_target: Hash32,
        min_extranonce_size: u16,
        timeout: Duration,
    ) -> Result<OpenExtendedMiningChannelSuccessOwned> {
        let open = OpenExtendedMiningChannelOwned {
            request_id,
            user_identity: msg::str0255(user_identity)?,
            nominal_hash_rate,
            max_target: msg::u256(&max_target),
            min_extranonce_size,
        };
        self.w
            .send(msg::mining(MiningOwned::OpenExtendedMiningChannel(open)))
            .await?;
        loop {
            let reply = self.recv(timeout).await?;
            match reply {
                AnyMessageOwned::Mining(MiningOwned::OpenExtendedMiningChannelSuccess(ok))
                    if ok.request_id == request_id =>
                {
                    return Ok(ok);
                }
                AnyMessageOwned::Mining(MiningOwned::OpenMiningChannelError(e))
                    if e.request_id == request_id =>
                {
                    return Err(Error::ChannelRefused(msg::text(&e.error_code)));
                }
                _ => continue,
            }
        }
    }

    pub async fn send(&mut self, m: AnyMessageOwned) -> Result<()> {
        self.w.send(m).await
    }

    pub async fn recv(&mut self, timeout: Duration) -> Result<AnyMessageOwned> {
        tokio::time::timeout(timeout, self.r.read_message())
            .await
            .map_err(|_| Error::Timeout("SV2 message".into()))?
    }

    pub fn into_halves(self) -> (NoiseReader, NoiseWriter) {
        (self.r, self.w)
    }
}

/// Grind a `(nonce, version)` meeting `target` (LE) for a standard job.
#[allow(clippy::too_many_arguments)]
pub fn grind_standard(
    merkle_root: &Hash32,
    prev_hash: &Hash32,
    base_version: u32,
    nbits: u32,
    ntime: u32,
    target: &Hash32,
    start_nonce: u32,
    version_bits: u32,
) -> Option<(u32, u32)> {
    let version = (base_version & !0x1fff_e000) | (version_bits & 0x1fff_e000);
    for i in 0..5_000_000u32 {
        let nonce = start_nonce.wrapping_add(i);
        let hdr = coinbase::header_bytes(version, prev_hash, merkle_root, ntime, nbits, nonce);
        let h = coinbase::sha256d(&hdr);
        if coinbase::meets_target(&h, target) {
            return Some((nonce, version));
        }
    }
    None
}

/// Compute merkle root for an extended job given `extranonce_prefix` and `extranonce2`,
/// then grind a `(nonce, version)` meeting `target` (LE).
#[allow(clippy::too_many_arguments)]
pub fn grind_extended(
    coinbase_tx_prefix: &[u8],
    extranonce_prefix: &[u8],
    extranonce2: &[u8],
    coinbase_tx_suffix: &[u8],
    merkle_path: &[Hash32],
    prev_hash: &Hash32,
    base_version: u32,
    nbits: u32,
    ntime: u32,
    target: &Hash32,
    start_nonce: u32,
    version_bits: u32,
) -> Option<(u32, u32)> {
    let mut cb = Vec::with_capacity(
        coinbase_tx_prefix.len()
            + extranonce_prefix.len()
            + extranonce2.len()
            + coinbase_tx_suffix.len(),
    );
    cb.extend_from_slice(coinbase_tx_prefix);
    cb.extend_from_slice(extranonce_prefix);
    cb.extend_from_slice(extranonce2);
    cb.extend_from_slice(coinbase_tx_suffix);
    let txid = coinbase::sha256d(&cb);
    let merkle_root = coinbase::merkle_root(&txid, merkle_path);
    grind_standard(
        &merkle_root,
        prev_hash,
        base_version,
        nbits,
        ntime,
        target,
        start_nonce,
        version_bits,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelKind {
    Standard,
    Extended,
}

#[derive(Debug, Clone)]
pub struct CpuMinerCfg {
    pub addr: String,
    pub authority: [u8; 32],
    pub user_identity: String,
    pub kind: ChannelKind,
    /// Optional non-zero BIP-320 version bits to roll into submitted shares.
    pub roll_version_bits: u32,
    /// Delay between submitted shares to pace load in tests.
    pub share_delay: Duration,
}

#[derive(Debug, Default)]
pub struct MinerStats {
    pub submitted: AtomicU64,
    pub accepted: AtomicU64,
    pub rejected: AtomicU64,
    pub jobs: AtomicU64,
    pub set_targets: AtomicU64,
}

#[derive(Clone)]
enum ActiveJob {
    Standard(NewMiningJobOwned),
    Extended(NewExtendedMiningJobOwned),
}

/// Spawn an autonomous downstream SV2 CPU miner until `stop` is set.
pub fn spawn_cpu_miner(
    cfg: CpuMinerCfg,
    stop: Arc<AtomicBool>,
) -> (Arc<MinerStats>, tokio::task::JoinHandle<Result<()>>) {
    let stats = Arc::new(MinerStats::default());
    let stats_out = stats.clone();
    let handle = tokio::spawn(async move { run_cpu_miner(cfg, stop, stats).await });
    (stats_out, handle)
}

async fn run_cpu_miner(
    cfg: CpuMinerCfg,
    stop: Arc<AtomicBool>,
    stats: Arc<MinerStats>,
) -> Result<()> {
    let timeout = Duration::from_secs(10);
    let flags = match cfg.kind {
        ChannelKind::Standard => {
            msg::MINING_FLAG_REQUIRES_STANDARD_JOBS | msg::MINING_FLAG_REQUIRES_VERSION_ROLLING
        }
        ChannelKind::Extended => msg::MINING_FLAG_REQUIRES_VERSION_ROLLING,
    };
    let mut conn = MinerConn::connect(&cfg.addr, cfg.authority, flags, timeout).await?;
    let (channel_id, mut target, extranonce_prefix, extranonce_size) = match cfg.kind {
        ChannelKind::Standard => {
            let ok = conn
                .open_standard(1, &cfg.user_identity, 0.0, [0xff; 32], timeout)
                .await?;
            (
                ok.channel_id,
                msg::hash(&ok.target),
                ok.extranonce_prefix.as_ref().to_vec(),
                0usize,
            )
        }
        ChannelKind::Extended => {
            let ok = conn
                .open_extended(1, &cfg.user_identity, 0.0, [0xff; 32], 4, timeout)
                .await?;
            (
                ok.channel_id,
                msg::hash(&ok.target),
                ok.extranonce_prefix.as_ref().to_vec(),
                ok.extranonce_size as usize,
            )
        }
    };

    let (mut r, mut w) = conn.into_halves();
    let (tx, mut rx) = mpsc::channel::<Result<AnyMessageOwned>>(64);
    let reader = tokio::spawn(async move {
        loop {
            let res = r.read_message().await;
            let done = res.is_err();
            if tx.send(res).await.is_err() || done {
                break;
            }
        }
    });

    let mut future_jobs: HashMap<u32, ActiveJob> = HashMap::new();
    let mut current_prev: Option<SetNewPrevHashOwned> = None;
    let mut current_job: Option<(ActiveJob, u32)> = None;
    let mut seq: u32 = 1;
    let mut en2_counter: u32 = 1;
    let mut nonce_cursor: u32 = 1;

    while !stop.load(Ordering::Relaxed) {
        // Drain any inbound messages before grinding the next share.
        let mut drained = false;
        while let Ok(msg_res) = rx.try_recv() {
            drained = true;
            let m = match msg_res {
                Ok(m) => m,
                Err(Error::Closed) => {
                    reader.abort();
                    return Ok(());
                }
                Err(e) => {
                    reader.abort();
                    return Err(e);
                }
            };
            apply_inbound(
                m,
                channel_id,
                &mut target,
                &mut future_jobs,
                &mut current_prev,
                &mut current_job,
                &stats,
            );
        }

        if current_job.is_none() || current_prev.is_none() {
            if !drained {
                match tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
                    Ok(Some(Ok(m))) => apply_inbound(
                        m,
                        channel_id,
                        &mut target,
                        &mut future_jobs,
                        &mut current_prev,
                        &mut current_job,
                        &stats,
                    ),
                    Ok(Some(Err(Error::Closed))) | Ok(None) => {
                        reader.abort();
                        return Ok(());
                    }
                    Ok(Some(Err(e))) => {
                        reader.abort();
                        return Err(e);
                    }
                    Err(_) => {}
                }
            }
            continue;
        }

        let prev = current_prev.as_ref().unwrap();
        let (job, min_ntime) = current_job.as_ref().unwrap();
        let prev_hash = msg::hash(&prev.prev_hash);
        let nbits = prev.nbits;
        let ntime = *min_ntime;
        let roll = if cfg.roll_version_bits != 0 {
            cfg.roll_version_bits
        } else {
            0
        };

        let out_msg = match job.clone() {
            ActiveJob::Standard(j) => {
                let mr = msg::hash(&j.merkle_root);
                let job_id = j.job_id;
                let base_ver = j.version;
                let start_n = nonce_cursor;
                let tgt = target;
                let found = tokio::task::spawn_blocking(move || {
                    grind_standard(&mr, &prev_hash, base_ver, nbits, ntime, &tgt, start_n, roll)
                })
                .await
                .ok()
                .flatten();
                nonce_cursor = nonce_cursor.wrapping_add(100_000);
                found.map(|(nonce, version)| {
                    nonce_cursor = nonce.wrapping_add(1);
                    let s = seq;
                    seq = seq.wrapping_add(1);
                    msg::mining(MiningOwned::SubmitSharesStandard(
                        SubmitSharesStandardOwned {
                            channel_id,
                            sequence_number: s,
                            job_id,
                            nonce,
                            ntime,
                            version,
                        },
                    ))
                })
            }
            ActiveJob::Extended(j) => {
                let mut en2 = vec![0u8; extranonce_size];
                let c = en2_counter.to_be_bytes();
                en2_counter = en2_counter.wrapping_add(1);
                let copy = en2.len().min(4);
                en2[..copy].copy_from_slice(&c[..copy]);
                let path: Vec<Hash32> = j.merkle_path.iter().map(msg::hash).collect();
                let use_roll = if j.version_rolling_allowed { roll } else { 0 };
                let prefix = j.coinbase_tx_prefix.as_ref().to_vec();
                let suffix = j.coinbase_tx_suffix.as_ref().to_vec();
                let en1 = extranonce_prefix.clone();
                let en2_clone = en2.clone();
                let job_id = j.job_id;
                let base_ver = j.version;
                let tgt = target;
                let found = tokio::task::spawn_blocking(move || {
                    grind_extended(
                        &prefix, &en1, &en2_clone, &suffix, &path, &prev_hash, base_ver, nbits,
                        ntime, &tgt, 1, use_roll,
                    )
                })
                .await
                .ok()
                .flatten();
                found.map(|(nonce, version)| {
                    let s = seq;
                    seq = seq.wrapping_add(1);
                    msg::mining(MiningOwned::SubmitSharesExtended(
                        SubmitSharesExtendedOwned {
                            channel_id,
                            sequence_number: s,
                            job_id,
                            nonce,
                            ntime,
                            version,
                            extranonce: msg::b032(en2).expect("en2 <= 32"),
                        },
                    ))
                })
            }
        };

        if let Some(m) = out_msg {
            if w.send(m).await.is_err() {
                break;
            }
            stats.submitted.fetch_add(1, Ordering::Relaxed);
            if !cfg.share_delay.is_zero() {
                tokio::time::sleep(cfg.share_delay).await;
            } else {
                tokio::task::yield_now().await;
            }
        } else {
            tokio::task::yield_now().await;
        }
    }

    // Drain any final batched SubmitSharesSuccess replies in flight before closing.
    let drain_end = tokio::time::Instant::now() + Duration::from_millis(150);
    while tokio::time::Instant::now() < drain_end {
        let left = drain_end.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(left, rx.recv()).await {
            Ok(Some(Ok(m))) => apply_inbound(
                m,
                channel_id,
                &mut target,
                &mut future_jobs,
                &mut current_prev,
                &mut current_job,
                &stats,
            ),
            _ => break,
        }
    }

    reader.abort();
    Ok(())
}

fn apply_inbound(
    m: AnyMessageOwned,
    channel_id: u32,
    target: &mut Hash32,
    future_jobs: &mut HashMap<u32, ActiveJob>,
    current_prev: &mut Option<SetNewPrevHashOwned>,
    current_job: &mut Option<(ActiveJob, u32)>,
    stats: &MinerStats,
) {
    match m {
        AnyMessageOwned::Mining(MiningOwned::SetTarget(t)) if t.channel_id == channel_id => {
            *target = msg::hash(&t.maximum_target);
            stats.set_targets.fetch_add(1, Ordering::Relaxed);
        }
        AnyMessageOwned::Mining(MiningOwned::NewMiningJob(j)) if j.channel_id == channel_id => {
            stats.jobs.fetch_add(1, Ordering::Relaxed);
            if let Some(ntime) = j.min_ntime.clone().into_inner() {
                *current_job = Some((ActiveJob::Standard(j), ntime));
            } else {
                future_jobs.insert(j.job_id, ActiveJob::Standard(j));
            }
        }
        AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(j))
            if j.channel_id == channel_id =>
        {
            stats.jobs.fetch_add(1, Ordering::Relaxed);
            if let Some(ntime) = j.min_ntime.clone().into_inner() {
                *current_job = Some((ActiveJob::Extended(j), ntime));
            } else {
                future_jobs.insert(j.job_id, ActiveJob::Extended(j));
            }
        }
        AnyMessageOwned::Mining(MiningOwned::SetNewPrevHash(p)) if p.channel_id == channel_id => {
            let activated = future_jobs.remove(&p.job_id);
            future_jobs.clear();
            let ntime = p.min_ntime;
            *current_prev = Some(p);
            if let Some(j) = activated {
                *current_job = Some((j, ntime));
            }
        }
        AnyMessageOwned::Mining(MiningOwned::SubmitSharesSuccess(s))
            if s.channel_id == channel_id =>
        {
            stats
                .accepted
                .fetch_add(u64::from(s.new_submits_accepted_count), Ordering::Relaxed);
        }
        AnyMessageOwned::Mining(MiningOwned::SubmitSharesError(e))
            if e.channel_id == channel_id =>
        {
            stats.rejected.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
}
