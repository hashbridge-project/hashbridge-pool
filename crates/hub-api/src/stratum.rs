//! Stratum V1 ingress (JSON-RPC lines over TCP) with per-session vardiff and
//! optional version rolling. Spec §4 says production hubs reuse Hydrapool's
//! device-tested server; this one exists so the hub runs end-to-end without it
//! and speaks the same wire format (cpuminer, Bitaxe-style clients).

use crate::config::StratumCfg;
use crate::engine::{Engine, JobNotify, SubmitParams, VERSION_ROLLING_MASK};
use crate::SharedEngine;
use hubledger::btc::{EXTRANONCE1_SIZE, EXTRANONCE2_SIZE};
use hubledger::target::{target_from_difficulty, U256};
use hubledger::Key32;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub type JobFeed = watch::Receiver<Option<Arc<JobNotify>>>;

/// Drive the engine: poll the tip, refresh jobs, process sidecar events and payouts.
pub async fn run_driver(
    engine: SharedEngine,
    jobs: watch::Sender<Option<Arc<JobNotify>>>,
    poll_ms: u64,
) {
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

pub async fn serve(
    engine: SharedEngine,
    listener: TcpListener,
    cfg: StratumCfg,
    jobs: JobFeed,
) -> std::io::Result<()> {
    let en1 = Arc::new(AtomicU32::new(rand_seed()));
    loop {
        let (sock, addr) = listener.accept().await?;
        let _ = sock.set_nodelay(true);
        let s = Session::new(en1.fetch_add(1, Ordering::Relaxed), &cfg);
        let (engine, cfg, jobs) = (engine.clone(), cfg.clone(), jobs.clone());
        tokio::spawn(async move {
            if let Err(e) = handle(sock, s, engine, cfg, jobs).await {
                tracing::debug!(%addr, "stratum session ended: {e}");
            }
        });
    }
}

fn rand_seed() -> u32 {
    (hubledger::util::now_ms() as u32).wrapping_mul(2_654_435_761)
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
}

impl Session {
    fn new(en1: u32, cfg: &StratumCfg) -> Self {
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
        }
    }

    fn clamp(&self, d: f64, cfg: &StratumCfg) -> f64 {
        let d = d.max(cfg.min_difficulty);
        let d = if cfg.max_difficulty > 0.0 {
            d.min(cfg.max_difficulty)
        } else {
            d
        };
        // Above the job's ceiling even the configured minimum gives way.
        match self.ceiling {
            Some(c) if c > 0.0 => d.min(c),
            _ => d,
        }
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
}

fn line(v: Value) -> String {
    let mut s = v.to_string();
    s.push('\n');
    s
}

fn notify_line(n: &JobNotify) -> String {
    line(json!({ "id": null, "method": "mining.notify", "params": n.params() }))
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
    mut jobs: JobFeed,
) -> std::io::Result<()> {
    let (r, mut w) = sock.into_split();
    let mut lines = BufReader::new(r).lines();
    let mut idle = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            l = lines.next_line() => {
                let Some(l) = l? else { return Ok(()) };
                if l.len() > 16 * 1024 { return Ok(()); }
                let Ok(req) = serde_json::from_str::<Value>(&l) else { continue };
                let out = handle_request(&req, &mut s, &engine, &cfg, &jobs);
                for o in out { w.write_all(o.as_bytes()).await?; }
            }
            ch = jobs.changed() => {
                if ch.is_err() { return Ok(()); }
                if s.subscribed && !s.workers.is_empty() {
                    let n = jobs.borrow().clone();
                    if let Some(n) = n {
                        s.prev_diff = None;
                        if let Some(d) = s.set_ceiling(n.max_difficulty, &cfg) {
                            w.write_all(diff_line(d).as_bytes()).await?;
                        }
                        w.write_all(notify_line(&n).as_bytes()).await?;
                    }
                }
            }
            _ = idle.tick() => {
                if s.subscribed && !s.workers.is_empty() {
                    if let Some(d) = s.vardiff(&cfg, true) {
                        w.write_all(diff_line(d).as_bytes()).await?;
                        let n = jobs.borrow().clone();
                        if let Some(n) = n {
                            let mut n = (*n).clone();
                            n.clean = false;
                            w.write_all(notify_line(&n).as_bytes()).await?;
                        }
                    }
                }
            }
        }
    }
}

fn handle_request(
    req: &Value,
    s: &mut Session,
    engine: &SharedEngine,
    cfg: &StratumCfg,
    jobs: &JobFeed,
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
        "mining.authorize" => {
            let user = params.first().and_then(|u| u.as_str()).unwrap_or("");
            let password = params.get(1).and_then(|p| p.as_str()).unwrap_or("");
            if let Err(e) = check_password(password) {
                return vec![err(&id, 24, &e)];
            }
            let resolved = engine.lock().unwrap().authorize(user);
            match resolved {
                Ok(r) => {
                    s.workers.insert(user.to_string(), r);
                    let n = jobs.borrow().clone();
                    if let Some(n) = &n {
                        s.set_ceiling(n.max_difficulty, cfg);
                    }
                    let mut out = vec![ok(&id, json!(true)), diff_line(s.diff)];
                    if let Some(n) = n {
                        out.push(notify_line(&n));
                    }
                    out
                }
                Err(e) => vec![err(&id, 24, &e)],
            }
        }
        "mining.extranonce.subscribe" | "mining.suggest_difficulty" | "mining.suggest_target" => {
            vec![ok(&id, json!(true))]
        }
        "mining.submit" => submit(&id, &params, s, engine, cfg),
        _ => vec![err(&id, 20, "unknown method")],
    }
}

/// The worker options a password may carry (ADR-006 §6), separated by commas:
/// `x` or nothing takes the hub's defaults, and `split=`, `path=` and
/// `upstream=` choose between the federation and upstream paths. This hub has
/// only the federation path (the upstream one comes with the SV2 JD client), so
/// `split=0`, `split=auto`, `path=federation` and the defaults all mine there,
/// and anything that needs the upstream path is refused. `d=` and other
/// passwords are accepted and ignored, as before.
pub fn check_password(password: &str) -> Result<(), String> {
    const NO_UPSTREAM: &str =
        "the upstream path is not available on this hub; use path=federation, split=0 or x";
    for opt in password.split([',', ';', ' ']) {
        let Some((k, v)) = opt.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase());
        match (k.as_str(), v.as_str()) {
            ("path", "federation") | ("split", "auto") => {}
            ("path", "upstream") | ("upstream", _) => {
                return Err(format!("{opt}: {NO_UPSTREAM}"));
            }
            ("path", _) => return Err(format!("{opt}: path is federation or upstream")),
            ("split", n) => match n.parse::<u8>() {
                Ok(0) => {}
                Ok(1..=100) => return Err(format!("{opt}: {NO_UPSTREAM}")),
                _ => return Err(format!("{opt}: split is auto or 0 to 100")),
            },
            _ => {}
        }
    }
    Ok(())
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
    let Some(job_version) = g.job(job_id).map(|j| j.template.version) else {
        g.note_rejected(&npub, &worker, true);
        return vec![err(id, 21, "Job not found")];
    };
    // BIP 310: the sixth parameter carries the rolled bits; some firmware sends the
    // full version instead. Accept either, as long as nothing outside the mask moved.
    let version = match vbits {
        None => job_version,
        Some(v) => {
            let outside = v & !s.version_mask;
            if outside != 0 && outside != job_version & !s.version_mask {
                g.note_rejected(&npub, &worker, false);
                return vec![err(id, 20, "version bits outside the negotiated mask")];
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
    use super::{check_password, Session};
    use crate::config::StratumCfg;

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

    #[test]
    fn password_options() {
        for ok in [
            "",
            "x",
            "123",
            "d=1024",
            "path=federation",
            "split=0",
            "split=auto",
            "path=federation,d=512",
            "PATH=federation; split=0",
            "x,d=1e3",
        ] {
            assert_eq!(check_password(ok), Ok(()), "{ok:?}");
        }
        for (bad, says) in [
            ("path=upstream", "upstream path is not available"),
            ("split=70", "upstream path is not available"),
            ("split=100", "upstream path is not available"),
            ("upstream=alice.rig", "upstream path is not available"),
            ("d=512,split=1", "upstream path is not available"),
            ("split=101", "split is auto or 0 to 100"),
            ("split=", "split is auto or 0 to 100"),
            ("path=both", "path is federation or upstream"),
        ] {
            let e = check_password(bad).unwrap_err();
            assert!(e.contains(says), "{bad:?}: {e}");
        }
    }
}
