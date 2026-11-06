//! Stratum V1 ingress (JSON-RPC lines over TCP) with per-session vardiff and
//! optional version rolling. Spec §4 says production hubs reuse Hydrapool's
//! device-tested server; this one exists so the hub runs end-to-end without it
//! and speaks the same wire format (cpuminer, Bitaxe-style clients).
//!
//! A port serves one path's job feed, or both with `path = "split"`: each
//! session then follows both feeds and routes its workers between the paths
//! by their split (TDR 06 §5.3, [`crate::split`]). Every share is checked
//! against the job it names and credited to that job's path.

use crate::config::{HubConfig, StratumCfg};
use crate::engine::{Engine, JobNotify, SubmitError, SubmitParams, VERSION_ROLLING_MASK};
use crate::split::{self, Router, Serves, Split, ALL_BPS};
use crate::SharedEngine;
use hubledger::btc::{EXTRANONCE1_SIZE, EXTRANONCE2_SIZE};
use hubledger::target::{target_from_difficulty, U256};
use hubledger::types::Path;
use hubledger::Key32;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub type JobFeed = watch::Receiver<Option<Arc<JobNotify>>>;

/// The job feeds a listener follows: its path's, or both on a split port.
#[derive(Clone)]
pub struct Feeds {
    pub federation: Option<JobFeed>,
    pub upstream: Option<JobFeed>,
}

impl Feeds {
    /// The feeds `cfg`'s listener serves, of the hub's two.
    pub fn for_listener(cfg: &StratumCfg, federation: &JobFeed, upstream: &JobFeed) -> Self {
        let serves = HubConfig::serves(cfg);
        Feeds {
            federation: serves.has(Path::Federation).then(|| federation.clone()),
            upstream: serves.has(Path::Upstream).then(|| upstream.clone()),
        }
    }

    /// One path's feed, for a single-path listener.
    pub fn single(path: Path, feed: JobFeed) -> Self {
        match path {
            Path::Federation => Feeds {
                federation: Some(feed),
                upstream: None,
            },
            Path::Upstream => Feeds {
                federation: None,
                upstream: Some(feed),
            },
        }
    }

    fn get(&self, path: Path) -> Option<&JobFeed> {
        match path {
            Path::Federation => self.federation.as_ref(),
            Path::Upstream => self.upstream.as_ref(),
        }
    }
}

/// A feed's next change; never, for a feed the port does not serve.
async fn changed(feed: &mut Option<JobFeed>) -> Result<(), watch::error::RecvError> {
    match feed {
        Some(f) => f.changed().await,
        None => std::future::pending().await,
    }
}

/// Drive the engine: poll the tip, refresh the federation path's jobs (one
/// feed), process sidecar events and payouts.
pub async fn run_driver(
    engine: SharedEngine,
    jobs: watch::Sender<Option<Arc<JobNotify>>>,
    poll_ms: u64,
) {
    tokio::spawn(run_retention_driver(engine.clone()));
    let mut iv = tokio::time::interval(Duration::from_millis(poll_ms.max(50)));
    loop {
        iv.tick().await;
        let e = engine.clone();
        let res = tokio::task::spawn_blocking(move || {
            let mut g = e.lock().unwrap();
            g.tick();
            g.maybe_refresh()
        })
        .await;
        match res {
            Ok(Ok(Some(n))) => {
                let _ = jobs.send(Some(Arc::new(n)));
            }
            Ok(Ok(None)) => {}
            Ok(Err(e)) => tracing::warn!("job refresh failed: {e:#}"),
            Err(e) => tracing::error!("driver task panicked: {e}"),
        }
    }
}

/// Prune often and little: a tick may be a second apart, and all a tick's pruning at once
/// would be a stall each miner felt.
async fn run_retention_driver(engine: SharedEngine) {
    let mut iv = tokio::time::interval(Duration::from_millis(100));
    loop {
        iv.tick().await;
        let e = engine.clone();
        let done = tokio::task::spawn_blocking(move || {
            let mut g = e.lock().unwrap();
            let now = g.now();
            g.run_retention(now);
        })
        .await;
        if let Err(e) = done {
            tracing::error!("retention task panicked: {e}");
        }
    }
}

/// Publish an upstream job unless the feed already carries a newer one.
/// Two tasks feed the upstream path with an SV2 pool (the SV2 link's custom
/// jobs and the driver's solo jobs in an outage), and each builds its job
/// under the engine lock but sends it after: job ids order them.
pub fn publish_newer(jobs: &watch::Sender<Option<Arc<JobNotify>>>, n: JobNotify) {
    let id = |j: &JobNotify| u64::from_str_radix(&j.job_id, 16).unwrap_or(0);
    jobs.send_if_modified(|cur| {
        if cur.as_ref().is_some_and(|c| id(c) > id(&n)) {
            return false;
        }
        *cur = Some(Arc::new(n));
        true
    });
}

/// Refresh the upstream path's solo jobs (its own feed) when the tip moves
/// or the refresh interval passes (TDR 06 §5.1). Run it beside
/// [`run_driver`] when a listener serves the upstream path. With an SV2 pool
/// it fills outages (TDR 06 §5.2), beside [`crate::sv2_upstream::run`].
pub async fn run_upstream_driver(
    engine: SharedEngine,
    jobs: watch::Sender<Option<Arc<JobNotify>>>,
    poll_ms: u64,
) {
    let mut iv = tokio::time::interval(Duration::from_millis(poll_ms.max(50)));
    loop {
        iv.tick().await;
        let e = engine.clone();
        let res =
            tokio::task::spawn_blocking(move || e.lock().unwrap().maybe_refresh_upstream()).await;
        match res {
            Ok(Ok(Some(n))) => publish_newer(&jobs, n),
            Ok(Ok(None)) => {}
            Ok(Err(e)) => tracing::warn!("upstream job refresh failed: {e:#}"),
            Err(e) => tracing::error!("upstream driver task panicked: {e}"),
        }
    }
}

/// Serve one listener on the feeds of the paths it serves
/// ([`Feeds::for_listener`]). A share is credited to the path of the job it
/// names.
pub async fn serve(
    engine: SharedEngine,
    listener: TcpListener,
    cfg: StratumCfg,
    feeds: Feeds,
) -> std::io::Result<()> {
    loop {
        let (sock, addr) = listener.accept().await?;
        let _ = sock.set_nodelay(true);
        let s = Session::new(next_extranonce1(), &cfg);
        let (engine, cfg, feeds) = (engine.clone(), cfg.clone(), feeds.clone());
        tokio::spawn(async move {
            if let Err(e) = handle(sock, s, engine, cfg, feeds).await {
                tracing::debug!(%addr, "stratum session ended: {e}");
            }
        });
    }
}

/// A session's extranonce1, unique across every listener of the process. A
/// job can be served on several ports (a split port shares both feeds with
/// the single-path ports), and two sessions with one extranonce1 would mine
/// the same coinbases: each other's shares would come back duplicates.
fn next_extranonce1() -> u32 {
    static NEXT: OnceLock<AtomicU32> = OnceLock::new();
    NEXT.get_or_init(|| {
        AtomicU32::new((hubledger::util::now_ms() as u32).wrapping_mul(2_654_435_761))
    })
    .fetch_add(1, Ordering::Relaxed)
}

struct Session {
    en1: [u8; EXTRANONCE1_SIZE],
    workers: HashMap<String, (Key32, String)>,
    diff: f64,
    prev_diff: Option<f64>,
    version_mask: u32,
    subscribed: bool,
    window_shares: u32,
    window_start: Instant,
    last_share: Instant,
    /// The current job's `max_difficulty`.
    ceiling: Option<f64>,
    serves: Serves,
    /// The connection's split, from its first worker's password: one job
    /// stream per connection, so every worker on it shares it.
    split: Option<Split>,
    /// The split's upstream fraction, in basis points.
    bps: u16,
    router: Router,
}

impl Session {
    fn new(en1: u32, cfg: &StratumCfg) -> Self {
        let serves = HubConfig::serves(cfg);
        Self {
            en1: en1.to_be_bytes(),
            workers: HashMap::new(),
            diff: cfg.start_difficulty.max(cfg.min_difficulty),
            prev_diff: None,
            version_mask: 0,
            subscribed: false,
            window_shares: 0,
            window_start: Instant::now(),
            last_share: Instant::now(),
            ceiling: None,
            serves,
            split: None,
            bps: 0,
            router: Router::new(serves),
        }
    }

    fn id(&self) -> u32 {
        u32::from_be_bytes(self.en1)
    }

    fn clamp(&self, d: f64, cfg: &StratumCfg) -> f64 {
        let d = if cfg.max_difficulty > 0.0 {
            d.min(cfg.max_difficulty)
        } else {
            d
        };
        // The job's ceiling lowers the difficulty, but not below the port's
        // floor: a miner may not mine below it (lab, 2026-10-31: an S21 sent
        // 1/65536 stopped hashing). A share above the ceiling is credited at
        // the ceiling, and on the upstream path the hub asks the pool to
        // re-target (`Engine::upstream_retarget_due`).
        let d = match self.ceiling {
            Some(c) if c > 0.0 => d.min(c),
            _ => d,
        };
        d.max(cfg.min_difficulty)
    }

    /// Take a new job's ceiling; returns the lowered difficulty when the
    /// session's is above it.
    fn set_ceiling(&mut self, ceiling: Option<f64>, cfg: &StratumCfg) -> Option<f64> {
        self.ceiling = ceiling;
        let d = self.clamp(self.diff, cfg);
        if d < self.diff {
            self.prev_diff = Some(self.diff);
            self.diff = d;
            self.window_shares = 0;
            self.window_start = Instant::now();
            return Some(d);
        }
        None
    }

    /// Returns a new difficulty when vardiff wants to change it.
    fn vardiff(&mut self, cfg: &StratumCfg, idle_check: bool) -> Option<f64> {
        let target = cfg.vardiff_target_secs.max(1) as f64;
        let elapsed = self.window_start.elapsed().as_secs_f64();
        let new = if idle_check {
            if self.last_share.elapsed().as_secs_f64() > target * 4.0 {
                Some(self.diff / 2.0)
            } else {
                None
            }
        } else if self.window_shares >= 16 || (elapsed >= target * 4.0 && self.window_shares >= 2) {
            let ratio = (self.window_shares as f64 * target / elapsed.max(0.001)).clamp(0.25, 4.0);
            Some(self.diff * ratio)
        } else {
            None
        };
        let new = self.clamp(new?, cfg);
        let r = new / self.diff;
        if !(0.8..=1.25).contains(&r) {
            self.prev_diff = Some(self.diff);
            self.diff = new;
            self.window_shares = 0;
            self.window_start = Instant::now();
            self.last_share = Instant::now();
            Some(new)
        } else {
            if !idle_check {
                self.window_shares = 0;
                self.window_start = Instant::now();
            }
            None
        }
    }

    /// The session's workers, each once.
    fn worker_ids(&self) -> Vec<(Key32, String)> {
        let set: BTreeSet<&(Key32, String)> = self.workers.values().collect();
        set.into_iter().cloned().collect()
    }

    /// The split the session routes by now, and today's work per path of
    /// its workers when the routing needs it (a split strictly between 0 and
    /// 100%). `split=auto`'s fraction is the day's (TDR 06 §5.4), so it is
    /// read anew each time. On a split port, an upstream outage past its
    /// solo window routes everything to the federation (TDR 06 §5.2): the
    /// split counts as 0 until the link is back.
    fn route(&mut self, engine: &SharedEngine) -> (u16, [u128; 2]) {
        if self.serves != Serves::Both {
            return (self.bps, [0, 0]);
        }
        let e = engine.lock().unwrap();
        if let Some(split) = self.split {
            self.bps = e.split_bps(split);
        }
        let bps = match e.upstream_routes_federation() {
            true => 0,
            false => self.bps,
        };
        if bps == 0 || bps >= ALL_BPS {
            return (bps, [0, 0]);
        }
        (bps, e.route_work(&self.worker_ids()))
    }

    /// The lines that send a job: the job's path's ceiling may lower the
    /// session difficulty first (`mining.set_difficulty` before the notify).
    fn job_lines(&mut self, send: &split::Send, cfg: &StratumCfg) -> Vec<String> {
        let mut out = Vec::with_capacity(2);
        if let Some(d) = self.set_ceiling(send.job.max_difficulty, cfg) {
            out.push(diff_line(d));
        }
        out.push(notify_line(&send.job, send.clean));
        out
    }

    /// Tell the engine where the session's workers mine (`/miner`, metrics).
    fn report_route(&self, engine: &SharedEngine, switched: bool) {
        let (Some(split), Some(path)) = (self.split, self.router.current()) else {
            return;
        };
        engine.lock().unwrap().note_route(
            self.id(),
            &self.worker_ids(),
            split,
            self.bps,
            path,
            switched,
        );
    }

    /// A feed has a new job: the router decides what, if anything, to send.
    fn on_feed(
        &mut self,
        path: Path,
        job: Option<Arc<JobNotify>>,
        engine: &SharedEngine,
        cfg: &StratumCfg,
    ) -> Vec<String> {
        let Some(job) = job else {
            return vec![];
        };
        if !self.subscribed || self.workers.is_empty() {
            self.router.record(path, job);
            return vec![];
        }
        let started = self.router.current().is_some();
        let (bps, work) = self.route(engine);
        let send = self
            .router
            .on_job(path, job, bps, work)
            .or_else(|| self.router.reroute(bps));
        let Some(send) = send else {
            return vec![];
        };
        self.prev_diff = None;
        if send.switched || !started {
            self.report_route(engine, send.switched);
        }
        self.job_lines(&send, cfg)
    }

    /// A split port's session whose path closed or reopened under it (an
    /// upstream outage, the link's return) moves now rather than at its next
    /// job event.
    fn reroute(&mut self, engine: &SharedEngine, cfg: &StratumCfg) -> Vec<String> {
        if self.serves != Serves::Both || !self.subscribed || self.workers.is_empty() {
            return vec![];
        }
        let (bps, _) = self.route(engine);
        let Some(send) = self.router.reroute(bps) else {
            return vec![];
        };
        self.prev_diff = None;
        self.report_route(engine, send.switched);
        self.job_lines(&send, cfg)
    }
}

fn line(v: Value) -> String {
    let mut s = v.to_string();
    s.push('\n');
    s
}

fn notify_line(n: &JobNotify, clean: bool) -> String {
    let mut params = n.params();
    params[8] = json!(clean);
    line(json!({ "id": null, "method": "mining.notify", "params": params }))
}

fn diff_line(d: f64) -> String {
    line(json!({ "id": null, "method": "mining.set_difficulty", "params": [d] }))
}

fn err(id: &Value, code: i64, msg: &str) -> String {
    line(json!({ "id": id, "result": null, "error": [code, msg, null] }))
}

fn ok(id: &Value, result: Value) -> String {
    line(json!({ "id": id, "result": result, "error": null }))
}

fn hex_u32(v: &Value) -> Option<u32> {
    u32::from_str_radix(v.as_str()?, 16).ok()
}

async fn handle(
    sock: TcpStream,
    mut s: Session,
    engine: SharedEngine,
    cfg: StratumCfg,
    mut feeds: Feeds,
) -> std::io::Result<()> {
    let res = session_loop(sock, &mut s, &engine, &cfg, &mut feeds).await;
    if !s.workers.is_empty() {
        engine.lock().unwrap().end_route(s.id(), &s.worker_ids());
    }
    res
}

async fn session_loop(
    sock: TcpStream,
    s: &mut Session,
    engine: &SharedEngine,
    cfg: &StratumCfg,
    feeds: &mut Feeds,
) -> std::io::Result<()> {
    let (r, mut w) = sock.into_split();
    let mut lines = BufReader::new(r).lines();
    let mut idle = tokio::time::interval(Duration::from_secs(5));
    for path in [Path::Federation, Path::Upstream] {
        if let Some(job) = feeds.get(path).and_then(|f| f.borrow().clone()) {
            s.router.record(path, job);
        }
    }
    loop {
        let out = tokio::select! {
            l = lines.next_line() => {
                let Some(l) = l? else { return Ok(()) };
                if l.len() > 16 * 1024 { return Ok(()); }
                let Ok(req) = serde_json::from_str::<Value>(&l) else { continue };
                handle_request(&req, s, engine, cfg)
            }
            ch = changed(&mut feeds.federation) => {
                if ch.is_err() { return Ok(()); }
                let job = feeds.get(Path::Federation).and_then(|f| f.borrow().clone());
                s.on_feed(Path::Federation, job, engine, cfg)
            }
            ch = changed(&mut feeds.upstream) => {
                if ch.is_err() { return Ok(()); }
                let job = feeds.get(Path::Upstream).and_then(|f| f.borrow().clone());
                s.on_feed(Path::Upstream, job, engine, cfg)
            }
            _ = idle.tick() => {
                let mut out = s.reroute(engine, cfg);
                if out.is_empty() && s.subscribed && !s.workers.is_empty() {
                    if let Some(d) = s.vardiff(cfg, true) {
                        out.push(diff_line(d));
                        if let Some(n) = s.router.sent() {
                            out.push(notify_line(n, false));
                        }
                    }
                }
                out
            }
        };
        for o in out {
            w.write_all(o.as_bytes()).await?;
        }
    }
}

fn handle_request(
    req: &Value,
    s: &mut Session,
    engine: &SharedEngine,
    cfg: &StratumCfg,
) -> Vec<String> {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req
        .get("params")
        .and_then(|p| p.as_array())
        .cloned()
        .unwrap_or_default();
    match method {
        "mining.subscribe" => {
            s.subscribed = true;
            vec![ok(
                &id,
                json!([
                    [["mining.set_difficulty", "1"], ["mining.notify", "1"]],
                    hex::encode(s.en1),
                    EXTRANONCE2_SIZE
                ]),
            )]
        }
        "mining.configure" => {
            let mut result = json!({});
            let wants_vr = params
                .first()
                .and_then(|e| e.as_array())
                .is_some_and(|a| a.iter().any(|x| x == "version-rolling"));
            if wants_vr {
                if cfg.version_rolling {
                    let requested = params
                        .get(1)
                        .and_then(|o| o.get("version-rolling.mask"))
                        .and_then(hex_u32)
                        .unwrap_or(VERSION_ROLLING_MASK);
                    s.version_mask = requested & VERSION_ROLLING_MASK;
                    result["version-rolling"] = json!(true);
                    result["version-rolling.mask"] = json!(format!("{:08x}", s.version_mask));
                } else {
                    result["version-rolling"] = json!(false);
                }
            }
            vec![ok(&id, result)]
        }
        "mining.authorize" => authorize(&id, &params, s, engine, cfg),
        "mining.extranonce.subscribe" | "mining.suggest_difficulty" | "mining.suggest_target" => {
            vec![ok(&id, json!(true))]
        }
        "mining.submit" => submit(&id, &params, s, engine, cfg),
        _ => vec![err(&id, 20, "unknown method")],
    }
}

/// `mining.authorize`: the password's split ([`split::parse_password`]),
/// which must be the connection's if it has one, then the username.
fn authorize(
    id: &Value,
    params: &[Value],
    s: &mut Session,
    engine: &SharedEngine,
    cfg: &StratumCfg,
) -> Vec<String> {
    let user = params.first().and_then(|u| u.as_str()).unwrap_or("");
    let password = params.get(1).and_then(|p| p.as_str()).unwrap_or("");
    let (default, auto_offered) = {
        let e = engine.lock().unwrap();
        (e.default_split(), e.auto_available())
    };
    let split = match split::parse_password(password, s.serves, default) {
        Ok(x) => x,
        Err(e) => return vec![err(id, 24, &e)],
    };
    // `split=auto` follows the share chain (TDR 06 §5.4): a hub that cannot
    // read it, or publishes no terms for it, does not offer it.
    if split == Split::Auto && s.serves == Serves::Both && !auto_offered {
        return vec![err(
            id,
            24,
            "split=auto is not offered on this hub (it needs [upstream] terms and the node's \
             read API); use split=<0..100>",
        )];
    }
    // SV1 sends one job stream per connection (TDR 06 §5.3).
    if let Some(have) = s.split.filter(|h| *h != split) {
        return vec![err(
            id,
            24,
            &format!(
                "this connection mines split={}; a worker with split={} needs a connection \
                 of its own",
                have.label(),
                split.label()
            ),
        )];
    }
    let resolved = engine.lock().unwrap().authorize(user);
    let r = match resolved {
        Ok(r) => r,
        Err(e) => return vec![err(id, 24, &e)],
    };
    s.workers.insert(user.to_string(), r);
    s.split = Some(split);
    s.bps = engine.lock().unwrap().split_bps(split);
    let mut out = vec![ok(id, json!(true))];
    let send = match s.router.sent() {
        // A further worker on the connection: the current job again.
        Some(job) => Some(split::Send {
            job: job.clone(),
            path: s.router.current().unwrap_or(Path::Federation),
            clean: false,
            switched: false,
        }),
        None => {
            let (bps, work) = s.route(engine);
            s.router.start(bps, work)
        }
    };
    match send {
        Some(send) => {
            s.set_ceiling(send.job.max_difficulty, cfg);
            out.push(diff_line(s.diff));
            out.push(notify_line(&send.job, send.clean));
            s.report_route(engine, false);
        }
        None => out.push(diff_line(s.diff)),
    }
    out
}

fn submit(
    id: &Value,
    params: &[Value],
    s: &mut Session,
    engine: &SharedEngine,
    cfg: &StratumCfg,
) -> Vec<String> {
    let user = params.first().and_then(|v| v.as_str()).unwrap_or("");
    let Some((npub, worker)) = s.workers.get(user).cloned() else {
        return vec![err(id, 24, "Unauthorized worker")];
    };
    let parsed = (|| {
        let job_id = u64::from_str_radix(params.get(1)?.as_str()?, 16).ok()?;
        let en2 = hex::decode(params.get(2)?.as_str()?).ok()?;
        let ntime = hex_u32(params.get(3)?)?;
        let nonce = hex_u32(params.get(4)?)?;
        let vbits = params.get(5).and_then(hex_u32);
        Some((job_id, en2, ntime, nonce, vbits))
    })();
    let Some((job_id, en2, ntime, nonce, vbits)) = parsed else {
        return vec![err(id, 20, "malformed submit")];
    };
    let mut g = engine.lock().unwrap();
    let refuse = |g: &mut Engine, path: Path, e: SubmitError| {
        g.note_rejected(&npub, &worker, path, &e);
        let (c, m) = e.stratum();
        vec![err(id, c, &m)]
    };
    let Some((job_version, path)) = g.job(job_id).map(|j| (j.template.version, j.path)) else {
        // An unknown job's path is the one the session mines now.
        let path = s.router.current().unwrap_or(Path::Federation);
        return refuse(&mut g, path, SubmitError::JobNotFound);
    };
    // BIP 310: the sixth parameter carries the rolled bits; some firmware sends the
    // full version instead. Accept either, as long as nothing outside the mask moved.
    let version = match vbits {
        None => job_version,
        Some(v) => {
            let outside = v & !s.version_mask;
            if outside != 0 && outside != job_version & !s.version_mask {
                let e = SubmitError::Invalid("version bits outside the negotiated mask".into());
                return refuse(&mut g, path, e);
            }
            (job_version & !s.version_mask) | (v & s.version_mask)
        }
    };
    let mut targets: Vec<U256> = vec![target_from_difficulty(s.diff)];
    if let Some(p) = s.prev_diff {
        targets.push(target_from_difficulty(p));
    }
    let p = SubmitParams {
        extranonce1: s.en1.to_vec(),
        extranonce2: en2,
        job_id,
        ntime,
        nonce,
        version,
        targets,
    };
    let res = Engine::submit(&mut g, npub, &worker, &p);
    drop(g);
    match res {
        Ok(_) => {
            s.window_shares += 1;
            s.last_share = Instant::now();
            let mut out = vec![ok(id, json!(true))];
            if let Some(d) = s.vardiff(cfg, false) {
                out.push(diff_line(d));
            }
            out
        }
        Err(e) => {
            let (c, m) = e.stratum();
            vec![err(id, c, &m)]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{notify_line, Session};
    use crate::config::StratumCfg;
    use crate::engine::JobNotify;
    use crate::split::{Router, Send, Serves};
    use hubledger::types::Path;
    use serde_json::Value;
    use std::sync::Arc;

    /// Work from the node is never mined above the share chain difficulty, so
    /// a share is credited no more than the share chain pays for it.
    #[test]
    fn session_difficulty_stays_under_the_jobs_ceiling() {
        let cfg = StratumCfg {
            start_difficulty: 1024.0,
            min_difficulty: 1.0,
            max_difficulty: 0.0,
            ..StratumCfg::default()
        };
        let mut s = Session::new(1, &cfg);
        assert_eq!(s.set_ceiling(None, &cfg), None);
        assert_eq!(s.set_ceiling(Some(100.0), &cfg), Some(100.0));
        assert_eq!((s.diff, s.prev_diff), (100.0, Some(1024.0)));
        // Vardiff wants 4x; the ceiling holds it, so nothing changes.
        s.window_shares = 64;
        assert_eq!(s.vardiff(&cfg, false), None);
        assert_eq!(s.diff, 100.0);
        // A higher ceiling lifts the cap without raising the difficulty itself.
        assert_eq!(s.set_ceiling(Some(5000.0), &cfg), None);
        assert_eq!(s.diff, 100.0);
    }

    /// A ceiling below the port's floor holds the session at the floor: the
    /// miner is never sent a difficulty its port does not allow (an upstream
    /// pool's channel left idle, lab 2026-10-31).
    #[test]
    fn the_ports_floor_holds_below_the_jobs_ceiling() {
        let cfg = StratumCfg {
            start_difficulty: 1024.0,
            min_difficulty: 16.0,
            max_difficulty: 0.0,
            ..StratumCfg::default()
        };
        let mut s = Session::new(1, &cfg);
        assert_eq!(s.set_ceiling(Some(1.0 / 65536.0), &cfg), Some(16.0));
        assert_eq!((s.diff, s.prev_diff), (16.0, Some(1024.0)));
        // Vardiff can neither raise it past the ceiling nor lower it past the floor.
        s.window_shares = 64;
        assert_eq!(s.vardiff(&cfg, false), None);
        assert_eq!(s.vardiff(&cfg, true), None);
        assert_eq!(s.diff, 16.0);
        // The pool's new target lifts the ceiling, and vardiff follows.
        assert_eq!(s.set_ceiling(Some(100_000.0), &cfg), None);
        s.window_shares = 64;
        assert_eq!(s.vardiff(&cfg, false), Some(64.0));
    }

    fn job(id: &str, max_difficulty: Option<f64>) -> Arc<JobNotify> {
        Arc::new(JobNotify {
            job_id: id.into(),
            prevhash: "00".repeat(32),
            coinb1: String::new(),
            coinb2: String::new(),
            branch: vec![],
            version: "20000000".into(),
            nbits: "1d00ffff".into(),
            ntime: "00000000".into(),
            clean: true,
            max_difficulty,
        })
    }

    fn method(line: &str) -> (String, Value) {
        let v: Value = serde_json::from_str(line).unwrap();
        (
            v["method"].as_str().unwrap().to_string(),
            v["params"].clone(),
        )
    }

    /// TDR 06 §5.3: one session difficulty, capped by the ceiling of the
    /// job's path. A switch to the federation (node work, ceiling 100) sends
    /// `mining.set_difficulty` before the notify; a switch to the upstream
    /// path (no ceiling) lifts the cap for vardiff without raising the
    /// difficulty itself; switches go out unclean.
    #[test]
    fn a_split_session_takes_the_ceiling_of_each_jobs_path() {
        let cfg = StratumCfg {
            path: "split".into(),
            start_difficulty: 1024.0,
            min_difficulty: 1.0,
            max_difficulty: 0.0,
            ..StratumCfg::default()
        };
        let mut s = Session::new(1, &cfg);
        assert_eq!(s.serves, Serves::Both);
        let mut r = Router::new(Serves::Both);
        r.record(Path::Federation, job("f1", Some(100.0)));
        r.record(Path::Upstream, job("u1", None));
        // Upstream first, at the session's own difficulty.
        let up = r.start(5000, [0, 0]).unwrap();
        assert_eq!(up.path, Path::Upstream);
        let out = s.job_lines(&up, &cfg);
        assert_eq!(out.len(), 1);
        assert_eq!(method(&out[0]).0, "mining.notify");
        assert_eq!(s.diff, 1024.0);
        // Federation: the ceiling lowers the difficulty, announced first.
        let fed = r
            .on_job(Path::Federation, job("f2", Some(100.0)), 5000, [0, 10])
            .unwrap();
        assert!(fed.switched && !fed.clean);
        let out = s.job_lines(&fed, &cfg);
        assert_eq!(
            method(&out[0]),
            ("mining.set_difficulty".into(), serde_json::json!([100.0]))
        );
        let (m, p) = method(&out[1]);
        assert_eq!(
            (m.as_str(), p[0].as_str(), &p[8]),
            ("mining.notify", Some("f2"), &Value::Bool(false))
        );
        // Shares in flight on the upstream job, at the old difficulty, still count.
        assert_eq!((s.diff, s.prev_diff), (100.0, Some(1024.0)));
        s.window_shares = 64;
        assert_eq!(
            s.vardiff(&cfg, false),
            None,
            "the federation's ceiling holds"
        );
        // Back upstream: no ceiling, the difficulty stays until vardiff moves it.
        let up = r
            .on_job(Path::Upstream, job("u2", None), 5000, [10, 0])
            .unwrap();
        assert_eq!(up.path, Path::Upstream);
        let out = s.job_lines(&up, &cfg);
        assert_eq!(out.len(), 1);
        assert_eq!(s.diff, 100.0);
        s.window_shares = 64;
        assert!(
            s.vardiff(&cfg, false).unwrap() > 100.0,
            "vardiff may rise upstream"
        );
    }

    /// TDR 06 §5.4: a split session's `split=auto` routes at the day's
    /// value, read anew on each route: the floor until the hub has it, then
    /// `1 − f_t`, and the floor again on the next UTC day until its value.
    #[test]
    fn a_split_session_routes_auto_by_the_days_value() {
        use crate::engine::split_auto::test_engine;
        use crate::split::Split;
        use hubledger::split_auto::AutoDay;
        let day = 20_400u64;
        let clock = hubledger::util::Clock::starting_at(day * 86_400_000 + 3_600_000);
        let engine = std::sync::Arc::new(std::sync::Mutex::new(test_engine(
            clock.clone(),
            Default::default(),
        )));
        let cfg = StratumCfg {
            path: "split".into(),
            ..StratumCfg::default()
        };
        let mut s = Session::new(1, &cfg);
        s.split = Some(Split::Auto);
        assert_eq!(s.route(&engine), (9_000, [0, 0]), "the floor, 10%");
        {
            let mut e = engine.lock().unwrap();
            let plan = e.auto_plan().unwrap();
            let value = AutoDay {
                day,
                from_day: day - 1,
                params: plan.params,
                lo: 0,
                hi: 0,
                shares: 1,
                left_out: 0,
                first: None,
                last: None,
                mean_q64: None,
                expected_milli: None,
                f_bps: 2_500,
                upstream_bps: 7_500,
            };
            e.apply_auto(&plan, Ok(Some(value)));
        }
        assert_eq!(s.route(&engine).0, 7_500);
        assert_eq!(s.bps, 7_500);
        // A fixed split is its own whatever the day.
        let mut fixed = Session::new(2, &cfg);
        fixed.split = Some(Split::Fixed(5_000));
        assert_eq!(fixed.route(&engine).0, 5_000);
        clock.advance_ms(86_400_000);
        assert_eq!(s.route(&engine).0, 9_000, "a new day starts at the floor");
    }

    #[test]
    fn notify_carries_the_routers_clean_flag() {
        let j = job("a", None);
        let send = Send {
            job: j.clone(),
            path: Path::Upstream,
            clean: false,
            switched: true,
        };
        let (_, p) = method(&notify_line(&send.job, send.clean));
        assert_eq!(p[8], Value::Bool(false));
        assert_eq!(p[0], "a");
        let (_, p) = method(&notify_line(&j, true));
        assert_eq!(p[8], Value::Bool(true));
    }
}
