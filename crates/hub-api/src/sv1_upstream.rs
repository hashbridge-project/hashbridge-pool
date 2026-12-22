//! The hub's Stratum V1 link to an upstream pool (amendment 50), on
//! [`sv1_link`]: plain Stratum V1 or `btcpool`'s `btcagent` (`0x7F` binary
//! submissions, one pool connection carrying every downstream session by its
//! 16-bit session id). [`crate::sv2_upstream::run`] supervises every pool,
//! whatever its protocol, and runs [`session`] for an SV1 one; failover,
//! failback (make-before-break, to an SV1 or SV2 primary), outages and pool
//! periods are the same as an SV2 pool's.
//!
//! - **Jobs** are the pool's (`pool_template`): each `mining.notify` is
//!   issued once an upstream snapshot is frozen
//!   ([`crate::Engine::upstream_sv1_event`]), carrying the pool's
//!   difficulty (and `btcagent` per-session difficulties) as ceilings and
//!   the pool's version-rolling mask. Miners mine the pool's coinbase with
//!   their 4-byte extranonce1 and 4-byte extranonce2 in the pool's
//!   extranonce2 (8 bytes or more, the rest zeros).
//! - **Shares** meeting the pool's target go to the pool before local
//!   accounting, each recorded in `pool_shares`; a block-level share is the
//!   pool's to submit (it holds the transactions), so the hub never submits it.
//! - **Watchdog.** A session that issues no job within
//!   `declare_timeout_secs + custom_job_timeout_secs` of coming up, or whose
//!   pool stays that long on jobs behind the hub's own tip (a wedged pool),
//!   ends: an outage, and `failover_secs` later the next pool.
//! - **Privacy.** A `btcagent` worker is registered as `w-<session id>`,
//!   never a miner's address, npub or worker name; the password is never
//!   logged, served or published.

use crate::chain::ChainBackend;
use crate::config::{PoolCfg, UpstreamCfg};
use crate::engine::{Engine, JobNotify};
use crate::sv2_upstream::{Outgoing, SessionEnd, StandbyState, StandbyStep};
use crate::SharedEngine;
use anyhow::{anyhow, Result};
use std::sync::Arc;
use std::time::Duration;
use sv1_link::{AgentMode, ClientConfig, Event, PoolJob, SessionInfo, Sv1Handle};
use tokio::sync::{mpsc, watch};

/// The `sv1_link` session settings for `pool`, one of `[upstream]`'s pools.
pub fn client_config(cfg: &UpstreamCfg, pool: &PoolCfg) -> ClientConfig {
    let mut c = ClientConfig::new(pool.pool.clone(), pool.user_identity.clone());
    c.password = pool.password.clone();
    c.agent_mode = match pool.agent.as_str() {
        "btcagent" => AgentMode::BtcAgent,
        "off" => AgentMode::Off,
        _ => AgentMode::Auto,
    };
    c.version_rolling_mask = Some(crate::engine::VERSION_ROLLING_MASK);
    let secs = Duration::from_secs;
    c.connect_timeout = secs(cfg.connect_timeout_secs);
    c.reply_timeout = secs(cfg.reply_timeout_secs);
    c.share_ack_timeout = secs(cfg.share_ack_timeout_secs);
    c
}

/// How long an SV1 session may go without a job it can issue: from coming
/// up, or with the pool's jobs behind the hub's tip (`declare_timeout_secs +
/// custom_job_timeout_secs`, 20 s by default).
pub fn job_timeout(cfg: &UpstreamCfg) -> Duration {
    Duration::from_secs(
        cfg.declare_timeout_secs
            .saturating_add(cfg.custom_job_timeout_secs)
            .max(1),
    )
}

/// Bound on [`sv1_link::connect`]: `Auto` may connect twice (the `btcagent`
/// probe, then plain SV1), each with a few handshake replies.
fn connect_limit(cfg: &ClientConfig) -> Duration {
    2 * cfg.connect_timeout
        + 6 * cfg.reply_timeout
        + 2 * sv1_link::client::AUTO_CAPABILITIES_TIMEOUT
}

async fn on_engine<T: Send + 'static>(
    engine: &SharedEngine,
    f: impl FnOnce(&mut Engine) -> T + Send + 'static,
) -> Result<T> {
    let e = engine.clone();
    Ok(tokio::task::spawn_blocking(move || f(&mut e.lock().unwrap())).await?)
}

/// Connect to the pool and tell the engine the session is up.
pub(crate) async fn connect_session(
    engine: &SharedEngine,
    cfg: ClientConfig,
) -> Result<(Sv1Handle, mpsc::Receiver<Event>, u64)> {
    let limit = connect_limit(&cfg);
    let (h, events, info) = tokio::time::timeout(limit, sv1_link::connect(cfg))
        .await
        .map_err(|_| anyhow!("connect timed out"))?
        .map_err(|e| anyhow!("connect: {e}"))?;
    let session = on_engine(engine, move |e| e.upstream_sv1_link_up(&info)).await?;
    Ok((h, events, session))
}

/// Hand the engine's shares and worker registrations to the session, in
/// order. `Err` when the session has ended; else the tags of shares its full
/// command queue refused.
fn send_out(h: &Sv1Handle, out: Vec<Outgoing>) -> std::result::Result<Vec<u64>, ()> {
    let mut refused = Vec::new();
    for o in out {
        let r = match o {
            Outgoing::Sv1Share { tag, share } => match h.submit_share(tag, share) {
                Err(sv1_link::Error::QueueFull) => {
                    refused.push(tag);
                    Ok(())
                }
                r => r,
            },
            Outgoing::RegisterWorker {
                session_id,
                worker_name,
            } => h.register_worker(session_id, worker_name),
            Outgoing::UnregisterWorker { session_id } => h.unregister_worker(session_id),
            // An SV2 session's: never queued while an SV1 session is up.
            Outgoing::Solution { .. } | Outgoing::Share { .. } => Ok(()),
        };
        match r {
            Ok(()) | Err(sv1_link::Error::QueueFull) => {}
            Err(_) => return Err(()),
        }
    }
    Ok(refused)
}

/// Send what the engine queued; false when the session has ended.
async fn flush(engine: &SharedEngine, h: &Sv1Handle, out: Vec<Outgoing>) -> Result<bool> {
    match send_out(h, out) {
        Ok(refused) if refused.is_empty() => Ok(true),
        Ok(refused) => {
            on_engine(engine, move |e| {
                e.upstream_drop_shares(&refused, "queue-full")
            })
            .await?;
            Ok(true)
        }
        Err(()) => Ok(false),
    }
}

/// Drive one live SV1 session until it ends or cuts over to a standby
/// primary: feed its events to the engine, send the engine's shares and
/// registrations, run the watchdog, fail over when due, and start a
/// make-before-break failback when the primary is ready.
pub(crate) async fn session(
    engine: &SharedEngine,
    jobs: &watch::Sender<Option<Arc<JobNotify>>>,
    h: Sv1Handle,
    events: mpsc::Receiver<Event>,
    session: u64,
    poll_ms: u64,
) -> Result<SessionEnd> {
    let res = session_inner(engine, jobs, &h, events, session, poll_ms).await;
    if !matches!(res, Ok(SessionEnd::Handover { .. })) {
        h.close();
    }
    res
}

async fn session_inner(
    engine: &SharedEngine,
    jobs: &watch::Sender<Option<Arc<JobNotify>>>,
    h: &Sv1Handle,
    mut events: mpsc::Receiver<Event>,
    session: u64,
    poll_ms: u64,
) -> Result<SessionEnd> {
    let mut out_tick = tokio::time::interval(Duration::from_millis(50));
    out_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut tick = tokio::time::interval(Duration::from_millis(poll_ms.clamp(50, 1000)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let tip_wake = on_engine(engine, |e| e.tip_wake.clone()).await?;
    let mut standby = StandbyState::new();
    loop {
        tokio::select! {
            ev = events.recv() => {
                let Some(ev) = ev else { return Ok(SessionEnd::Down("the session's events ended".into())) };
                if let Event::Disconnected { reason } = ev {
                    return Ok(SessionEnd::Down(reason));
                }
                let is_failover = standby.is_failover();
                let (n, cancel_failover) = on_engine(engine, move |e| {
                    let n = e.upstream_sv1_event(session, ev);
                    let cancel = is_failover && e.sv2.trouble_ms.is_none();
                    if cancel {
                        e.upstream_standby_cancel();
                    }
                    (n, cancel)
                })
                .await?;
                if cancel_failover {
                    standby.abort_all();
                }
                if let Some(n) = n {
                    crate::stratum::publish_newer(jobs, n);
                }
            }
            step = standby.next_step() => {
                match step {
                    StandbyStep::ParkedEvent(ev) => standby.on_parked_event(ev),
                    StandbyStep::TaskDone(kind, res) => {
                        let old = h.clone();
                        let close = h.clone();
                        if let Some(end) = standby
                            .handle_task_done(
                                engine,
                                jobs,
                                kind,
                                res,
                                move |out| send_out(&old, out),
                                move || close.close(),
                            )
                            .await?
                        {
                            return Ok(end);
                        }
                    }
                }
            }
            _ = async { tokio::select! { _ = tick.tick() => {}, _ = tip_wake.notified() => {} } } => {
                if standby.is_busy() {
                    let old = h.clone();
                    let close = h.clone();
                    if let Some(end) = standby
                        .tick_standby(
                            engine,
                            jobs,
                            move |out| send_out(&old, out),
                            move || close.close(),
                        )
                        .await?
                    {
                        return Ok(end);
                    }
                }
                let standby_busy = standby.is_busy();
                let (out, switch, watchdog, standby_plan, suggest) = on_engine(engine, move |e| {
                    let watchdog = e.upstream_sv1_watchdog();
                    let standby_plan = if watchdog.is_none() && !standby_busy {
                        e.upstream_standby_due_cached()
                    } else {
                        None
                    };
                    let switch = if watchdog.is_none() && standby_plan.is_none() && !standby_busy {
                        e.upstream_switch_due()
                    } else {
                        None
                    };
                    (
                        e.take_upstream_out(),
                        switch,
                        watchdog,
                        standby_plan,
                        e.upstream_sv1_suggest_due(),
                    )
                })
                .await?;
                if !flush(engine, h, out).await? {
                    return Ok(SessionEnd::Down("the session ended".into()));
                }
                if let Some(why) = switch {
                    return Ok(SessionEnd::Down(why));
                }
                if let Some(why) = watchdog {
                    return Ok(SessionEnd::Down(why));
                }
                if let Some(plan) = standby_plan {
                    standby.start(engine.clone(), plan);
                }
                if let Some(d) = suggest {
                    let _ = h.suggest_difficulty(d);
                }
            }
            _ = out_tick.tick() => {
                let (out, again) = on_engine(engine, |e| {
                    (e.take_upstream_out(), e.upstream_sv1_republish_due())
                })
                .await?;
                if !flush(engine, h, out).await? {
                    return Ok(SessionEnd::Down("the session ended".into()));
                }
                // A session id's difficulty forgotten: the newest job again,
                // with the ceilings the pool now holds.
                if let Some(n) = again {
                    crate::stratum::publish_newer(jobs, n);
                }
            }
        }
    }
}

/// The hub's tip height, read off the engine lock.
async fn hub_height(chain: &Arc<dyn ChainBackend>) -> Option<u32> {
    let c = chain.clone();
    tokio::task::spawn_blocking(move || c.tip().ok().map(|t| t.0))
        .await
        .ok()
        .flatten()
}

/// Wait for the first job, bounded by `timeout`, that is not behind the
/// hub's tip.
async fn first_fresh_job(
    events: &mut mpsc::Receiver<Event>,
    timeout: Duration,
    chain: &Arc<dyn ChainBackend>,
) -> std::result::Result<PoolJob, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let ev = match tokio::time::timeout_at(deadline, events.recv()).await {
            Ok(Some(ev)) => ev,
            Ok(None) => return Err("session events ended".into()),
            Err(_) => return Err(format!("no fresh job within {} s", timeout.as_secs())),
        };
        match ev {
            Event::JobActive(pj) => {
                let height = hubledger::btc::coinbase_height(&pj.pool_coinb1).unwrap_or(0);
                let hub = hub_height(chain).await;
                if height == 0 || hub.is_none_or(|h| h < height) {
                    return Ok(pj);
                }
            }
            Event::Disconnected { reason } => return Err(reason),
            _ => {}
        }
    }
}

/// Probe an SV1 primary while the hub mines for a backup: connect,
/// authorize, wait for a job not behind the hub's tip, close.
pub(crate) async fn probe_primary(
    cfg: ClientConfig,
    timeout: Duration,
    chain: Arc<dyn ChainBackend>,
) -> Result<()> {
    let limit = connect_limit(&cfg);
    let (h, mut events, _) = tokio::time::timeout(limit, sv1_link::connect(cfg))
        .await
        .map_err(|_| anyhow!("connect timed out"))?
        .map_err(|e| anyhow!("connect: {e}"))?;
    let res = first_fresh_job(&mut events, timeout, &chain).await;
    h.close();
    res.map(|_| ()).map_err(|e| anyhow!(e))
}

/// A standby SV1 pool whose first fresh job arrived: the cutover issues it.
pub(crate) struct Sv1StandbyReady {
    pub h: Sv1Handle,
    pub events: mpsc::Receiver<Event>,
    pub pool_addr: String,
    pub info: SessionInfo,
    pub job: PoolJob,
    pub timeout: Duration,
    pub chain: Arc<dyn ChainBackend>,
}

/// Connect to an SV1 target pool in the background while the active session
/// stays up, and wait for its first fresh job.
pub(crate) async fn run_standby(
    cfg: ClientConfig,
    timeout: Duration,
    chain: Arc<dyn ChainBackend>,
) -> std::result::Result<Sv1StandbyReady, String> {
    let limit = connect_limit(&cfg);
    let pool_addr = cfg.endpoint.clone();
    let (h, mut events, _) = tokio::time::timeout(limit, sv1_link::connect(cfg))
        .await
        .map_err(|_| "standby connect timed out".to_string())?
        .map_err(|e| format!("standby connect: {e}"))?;
    match first_fresh_job(&mut events, timeout, &chain).await {
        Ok(job) => Ok(Sv1StandbyReady {
            info: h.session_info(),
            h,
            events,
            pool_addr,
            job,
            timeout,
            chain,
        }),
        Err(why) => {
            h.close();
            Err(format!("standby job failed: {why}"))
        }
    }
}

/// Wait for a fresh job on an already-connected parked SV1 standby whose
/// previously held job fell behind the hub's tip before `failover_due`.
pub(crate) async fn refresh_standby(
    mut ready: Sv1StandbyReady,
) -> std::result::Result<Sv1StandbyReady, String> {
    match first_fresh_job(&mut ready.events, ready.timeout, &ready.chain).await {
        Ok(job) => {
            ready.info = ready.h.session_info();
            ready.job = job;
            Ok(ready)
        }
        Err(why) => {
            ready.h.close();
            Err(format!("standby job failed: {why}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_client_takes_the_pools_settings_and_never_prints_the_password() {
        let u = UpstreamCfg {
            pool: "stratum.example:3333".into(),
            user_identity: "acct.hub".into(),
            protocol: "sv1".into(),
            password: "secret-not-leaked".into(),
            connect_timeout_secs: 4,
            declare_timeout_secs: 2,
            custom_job_timeout_secs: 3,
            ..UpstreamCfg::default()
        };
        let pool = &u.pools()[0];
        let c = client_config(&u, pool);
        assert_eq!(
            (
                c.endpoint.as_str(),
                c.user_identity.as_str(),
                c.password.as_str()
            ),
            ("stratum.example:3333", "acct.hub", "secret-not-leaked")
        );
        assert_eq!(c.agent_mode, AgentMode::Auto);
        assert_eq!(c.connect_timeout, Duration::from_secs(4));
        assert!(!format!("{c:?}").contains("secret-not-leaked"));
        assert_eq!(job_timeout(&u), Duration::from_secs(5));
        for (agent, mode) in [("btcagent", AgentMode::BtcAgent), ("off", AgentMode::Off)] {
            let p = PoolCfg {
                agent: agent.into(),
                ..pool.clone()
            };
            assert_eq!(client_config(&u, &p).agent_mode, mode);
        }
    }
}
