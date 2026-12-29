//! The per-worker split (TDR 06 §5.3, ADR-006 §5.1): a `path = "split"` port
//! serves both paths, and each worker's work is divided between them by its
//! split, the fraction of its work that goes upstream.
//!
//! - [`parse_password`] reads a worker's split from its password.
//! - [`choose`] is the routing rule: the path furthest below its target
//!   fraction of the worker's accepted work today.
//! - [`Router`] is a session's job stream. It follows both job feeds and, on
//!   each new job, decides what the session sends.
//! - [`DayWork`] accumulates accepted work over a UTC day.
//!
//! Work is counted in `share_weight` units (a share's difficulty × 2^16) and
//! fractions in basis points, all integers: the routing balances work, so a
//! day's realised split is within about one job's worth of shares of the
//! target (`tests` below), and audit rule 10 (TDR 06 §5.8) checks it from
//! the receipts. `split=auto`'s target is the day's `1 − f_t`
//! (`crate::engine::split_auto`).

use crate::engine::JobNotify;
use hubledger::types::Path;
use std::sync::Arc;

/// 100% in basis points.
pub const ALL_BPS: u16 = 10_000;
const DAY_MS: u64 = 86_400_000;

/// A worker's split: how much of its work goes to the upstream path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Split {
    /// A fixed upstream fraction in basis points: `split=<0..100>`,
    /// `path=federation` (0) or `path=upstream` (all).
    Fixed(u16),
    /// `split=auto`: the hub sets the fraction, `1 − f_t` for UTC day `t`
    /// from the share chain (TDR 06 §5.4, `crate::engine::split_auto`).
    Auto,
}

impl Split {
    pub const FEDERATION: Split = Split::Fixed(0);
    pub const UPSTREAM: Split = Split::Fixed(ALL_BPS);

    /// The upstream fraction in basis points, `auto` being `auto_bps` (the
    /// day's, [`crate::Engine::split_bps`]).
    pub fn upstream_bps(self, auto_bps: u16) -> u16 {
        match self {
            Split::Fixed(b) => b,
            Split::Auto => auto_bps,
        }
        .min(ALL_BPS)
    }

    /// As a password writes it: `auto`, or the upstream percent.
    pub fn label(self) -> String {
        match self {
            Split::Auto => "auto".into(),
            Split::Fixed(b) if b % 100 == 0 => (b / 100).to_string(),
            Split::Fixed(b) => format!("{}.{:02}", b / 100, b % 100),
        }
    }

    /// `auto` or an upstream percent, 0 to 100.
    pub fn parse(s: &str) -> Option<Split> {
        if s.eq_ignore_ascii_case("auto") {
            return Some(Split::Auto);
        }
        match s.parse::<u8>() {
            Ok(p) if p <= 100 => Some(Split::Fixed(p as u16 * 100)),
            _ => None,
        }
    }
}

/// The paths a Stratum port serves (`[[stratum]] path`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Serves {
    /// `federation` or `upstream`: a single-path port.
    One(Path),
    /// `split`: both paths, each worker by its split.
    Both,
}

impl Serves {
    pub fn parse(s: &str) -> Option<Serves> {
        match s {
            "split" => Some(Serves::Both),
            p => Path::parse(p).map(Serves::One),
        }
    }

    pub fn has(self, path: Path) -> bool {
        match self {
            Serves::One(p) => p == path,
            Serves::Both => true,
        }
    }
}

/// The other path.
pub fn other(p: Path) -> Path {
    match p {
        Path::Federation => Path::Upstream,
        Path::Upstream => Path::Federation,
    }
}

fn idx(p: Path) -> usize {
    p.byte() as usize
}

/// A worker's parsed routing options from its SV1 password or SV2 `?options`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub split: Split,
    /// Arrangement 2 (`upstream=<pool_user>`): the miner's own account at the
    /// hub's primary upstream pool, exact ASCII case preserved.
    pub account: Option<String>,
}

/// A worker's split and optional pool account from its password (ADR-006 §6,
/// TDR 06 step 7). Options are separated by commas, semicolons or spaces; keys
/// and split/path values are case-insensitive, while `upstream=` preserves
/// exact ASCII case:
///
/// - `split=<0..100>` (the upstream percent), `split=auto`,
///   `path=federation` (= `split=0`) and `path=upstream` (= `split=100`);
///   options that name different splits conflict and are refused;
/// - `upstream=<pool_user>` (a miner's own pool account, arrangement 2),
///   validated with [`hubledger::account::valid_pool_user`]; duplicate
///   `upstream=` with different values conflicts, and combining `upstream=`
///   with `split=0` / `path=federation` or on a `federation` port is refused;
/// - anything else (`x`, `d=<difficulty>`, other words) is ignored.
///
/// On a split port a password with no split takes the hub's `default`. A
/// single-path port mines its path: it takes the options that agree with it
/// (and `split=auto` on a federation port, where the hub decides) and refuses
/// the rest.
pub fn parse_password(password: &str, port: Serves, default: Split) -> Result<Route, String> {
    let not_here = |opt: &str| match port {
        Serves::One(Path::Upstream) => format!(
            "{opt}: the federation path is not available on this port; \
             use path=upstream, split=100 or x"
        ),
        _ => format!(
            "{opt}: the upstream path is not available on this port; \
             use path=federation, split=0 or x"
        ),
    };
    let mut chosen: Option<(Split, &str)> = None;
    let mut account: Option<(String, &str)> = None;
    for opt in password.split([',', ';', ' ']) {
        let Some((k, v)) = opt.split_once('=') else {
            continue;
        };
        let k_low = k.trim().to_ascii_lowercase();
        let raw_v = v.trim();
        if k_low == "upstream" {
            if port == Serves::One(Path::Federation) {
                return Err(not_here(opt));
            }
            if !hubledger::account::valid_pool_user(raw_v) {
                return Err(format!(
                    "{opt}: upstream must be a valid pool username (1 to 64 of [A-Za-z0-9._-], \
                     starting with a letter or digit, not a Bitcoin address)"
                ));
            }
            match &account {
                Some((prev, first)) if prev != raw_v => {
                    return Err(format!(
                        "{first} and {opt} conflict: give one upstream account"
                    ));
                }
                Some(_) => {}
                None => account = Some((raw_v.to_string(), opt)),
            }
            continue;
        }
        let v_low = raw_v.to_ascii_lowercase();
        let split = match (k_low.as_str(), v_low.as_str()) {
            ("path", "federation") => Split::FEDERATION,
            ("path", "upstream") => Split::UPSTREAM,
            ("path", _) => return Err(format!("{opt}: path is federation or upstream")),
            ("split", v) => {
                Split::parse(v).ok_or_else(|| format!("{opt}: split is auto or 0 to 100"))?
            }
            _ => continue,
        };
        match chosen {
            Some((c, first)) if c != split => {
                return Err(format!("{first} and {opt} conflict: give one split"))
            }
            Some(_) => {}
            None => chosen = Some((split, opt)),
        }
    }
    let split = match port {
        Serves::Both => chosen.map_or(default, |c| c.0),
        Serves::One(path) => {
            let fits = match (path, chosen) {
                (_, None) => true,
                (Path::Federation, Some((s, _))) => s == Split::FEDERATION || s == Split::Auto,
                (Path::Upstream, Some((s, _))) => s == Split::UPSTREAM,
            };
            match chosen {
                Some((_, opt)) if !fits => return Err(not_here(opt)),
                _ => match path {
                    Path::Federation => Split::FEDERATION,
                    Path::Upstream => Split::UPSTREAM,
                },
            }
        }
    };
    if let Some((_, opt)) = &account {
        if split == Split::FEDERATION {
            return Err(format!(
                "{opt}: nothing would go upstream with split=0; drop upstream= or give a nonzero split"
            ));
        }
    }
    Ok(Route {
        split,
        account: account.map(|(a, _)| a),
    })
}

/// The routing rule (TDR 06 §5.3). `work` is the worker's accepted work
/// today per path (indexed by [`Path::byte`]) and `bps` its upstream target.
/// The upstream path when it is below its target, `W_up < s·(W_up + W_fed)`,
/// the federation when above, and on a tie the current path (with none, the
/// one with the larger target). A split of 0 or 100% names its one path.
pub fn choose(bps: u16, work: [u128; 2], current: Option<Path>) -> Path {
    if bps == 0 {
        return Path::Federation;
    }
    if bps >= ALL_BPS {
        return Path::Upstream;
    }
    let (fed, up) = (work[0], work[1]);
    use hubledger::target::U256;
    let have = U256::from(up) * U256::from(ALL_BPS);
    let want = U256::from(bps) * (U256::from(fed) + U256::from(up));
    match have.cmp(&want) {
        std::cmp::Ordering::Less => Path::Upstream,
        std::cmp::Ordering::Greater => Path::Federation,
        std::cmp::Ordering::Equal => current.unwrap_or(if 2 * bps >= ALL_BPS {
            Path::Upstream
        } else {
            Path::Federation
        }),
    }
}

/// Choose the nearest post-job split using the midpoint of the two possible
/// allocations. The daily budget bounds both totals far below u128::MAX.
pub fn reserve_path(bps: u16, work: [u128; 2], quantum: u128) -> Path {
    reserve_path_of(bps, work, [quantum; 2])
}

/// [`reserve_path`], where a job is of another size on each path: a job's bounds set the
/// difficulty it is mined at.
pub fn reserve_path_of(bps: u16, work: [u128; 2], quanta: [u128; 2]) -> Path {
    let [fed, up] = work.map(|x| 2 * x);
    choose(bps, [fed + quanta[0], up + quanta[1]], None)
}

/// Accepted work over the current UTC day: it starts again from zero at
/// 00:00 UTC, so each day's split converges on that day's target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DayWork {
    /// Days since the Unix epoch, UTC.
    pub day: u64,
    pub work: u128,
}

impl DayWork {
    pub fn add(&mut self, now_ms: u64, work: u128) {
        let day = now_ms / DAY_MS;
        if day != self.day {
            *self = DayWork { day, work: 0 };
        }
        self.work = self.work.saturating_add(work);
    }

    /// The work accepted today, as of `now_ms`.
    pub fn today(&self, now_ms: u64) -> u128 {
        if now_ms / DAY_MS == self.day {
            self.work
        } else {
            0
        }
    }
}

/// What a session sends after a job event.
#[derive(Debug, Clone)]
pub struct Send {
    pub job: Arc<JobNotify>,
    pub path: Path,
    /// `clean_jobs`: true for the session's first job and the first job on a
    /// new Bitcoin tip, false for a switch, so shares in flight stay valid
    /// (each is credited to its own job's path); otherwise the job's own.
    pub clean: bool,
    /// The session moved to the other path.
    pub switched: bool,
}

/// A session's job stream (TDR 06 §5.3). It keeps the newest job of each
/// path the port serves, and when either has a new job sends the job of the
/// path [`choose`] picks. A split of 0 or 100% only ever mines its one path.
#[derive(Debug, Clone)]
pub struct Router {
    serves: Serves,
    latest: [Option<Arc<JobNotify>>; 2],
    /// The job last sent, and its path: the session's current path, and by
    /// its `prevhash` the Bitcoin tip the session mines on.
    sent: Option<(Path, Arc<JobNotify>)>,
    /// The job last sent on each path. A job sent again, a miner starts over,
    /// and sends the shares it found on it again (lab, 2026-11-06: an S21 sent
    /// 5 to 7% of its shares twice when the session went back to a path whose
    /// job had not changed): none goes out twice. A newer job with the same
    /// header space does go out: the engine keeps its newest jobs, and a miner
    /// left on an older one would mine past the snapshots it commits.
    mined: [Option<String>; 2],
    active: bool,
}

impl Router {
    pub fn new(serves: Serves) -> Self {
        Self {
            serves,
            latest: [None, None],
            sent: None,
            mined: [None, None],
            active: false,
        }
    }

    /// Whether `job` is the one last sent on `path`.
    fn mined(&self, path: Path, job: &JobNotify) -> bool {
        self.mined[idx(path)].as_deref() == Some(job.job_id.as_str())
    }

    /// The path the session mines now.
    pub fn current(&self) -> Option<Path> {
        self.sent.as_ref().map(|s| s.0)
    }

    /// The job the session mines now.
    pub fn sent(&self) -> Option<&Arc<JobNotify>> {
        self.sent.as_ref().map(|s| &s.1)
    }

    /// The newest job on `path`'s feed.
    pub(crate) fn latest(&self, path: Path) -> Option<&Arc<JobNotify>> {
        self.latest[idx(path)].as_ref()
    }

    /// Keep `path`'s newest job without deciding anything: the session has
    /// no worker yet.
    pub fn record(&mut self, path: Path, job: Arc<JobNotify>) {
        self.latest[idx(path)] = Some(job);
    }

    /// Drop any recorded job on `path` (used when an authorized session swaps
    /// its upstream feed to a miner's own arrangement-2 pool account).
    pub fn clear_path(&mut self, path: Path) {
        self.latest[idx(path)] = None;
        self.mined[idx(path)] = None;
    }

    fn allowed(&self, p: Path, bps: u16) -> bool {
        // An upstream port mines the federation only while the hub routes an
        // outage's work there, its split counting as 0 (TDR 06b §4.6).
        let outage =
            self.serves == Serves::One(Path::Upstream) && p == Path::Federation && bps == 0;
        (self.serves.has(p) || outage)
            && match bps {
                0 => p == Path::Federation,
                ALL_BPS.. => p == Path::Upstream,
                _ => true,
            }
    }

    fn send(&mut self, path: Path, job: Arc<JobNotify>, clean: bool) -> Send {
        let switched = self.current().is_some_and(|c| c != path);
        self.mined[idx(path)] = Some(job.job_id.clone());
        self.sent = Some((path, job.clone()));
        Send {
            job,
            path,
            clean,
            switched,
        }
    }

    /// The session's first worker is authorized: send the job of the path
    /// [`choose`] picks (the other, if that one has no job yet), clean.
    pub fn start(&mut self, bps: u16, work: [u128; 2]) -> Option<Send> {
        self.active = true;
        let want = choose(bps, work, None);
        let path = [want, other(want)]
            .into_iter()
            .find(|p| self.allowed(*p, bps) && self.latest[idx(*p)].is_some())?;
        let job = self.latest[idx(path)].clone()?;
        Some(self.send(path, job, true))
    }

    /// A new job on `path`'s feed; `bps` and `work` as for [`choose`].
    ///
    /// - The first job on a new Bitcoin tip goes out clean, whichever path,
    ///   and balancing resumes on the next event.
    /// - Otherwise the session mines the path [`choose`] picks, if that
    ///   path's newest job is on the session's tip, and stays put if not.
    ///   It sends the new job when it is on that path, or that path's newest
    ///   job unclean when it switches, and nothing when it stays on a path
    ///   whose job did not change.
    /// - It never sends the job it sent last on that path again: going back
    ///   to a path whose newest job it mined already waits for that path's
    ///   next job, and a job published again goes out once.
    pub fn on_job(
        &mut self,
        path: Path,
        job: Arc<JobNotify>,
        bps: u16,
        work: [u128; 2],
    ) -> Option<Send> {
        self.latest[idx(path)] = Some(job.clone());
        if !self.active || !self.allowed(path, bps) {
            return None;
        }
        let Some((current, sent)) = self.sent.clone() else {
            return self.start(bps, work);
        };
        if job.prevhash != sent.prevhash {
            return Some(self.send(path, job, true));
        }
        let want = choose(bps, work, Some(current));
        let on_tip = self.allowed(want, bps)
            && self.latest[idx(want)]
                .as_ref()
                .is_some_and(|j| j.prevhash == job.prevhash);
        let mut next = if on_tip { want } else { current };
        if next != current
            && next != path
            && self.latest[idx(next)]
                .as_ref()
                .is_some_and(|j| self.mined(next, j))
        {
            next = current;
        }
        if next == path {
            if self.mined(path, &job) {
                return None;
            }
            let clean = next == current && job.clean;
            Some(self.send(path, job, clean))
        } else if next != current {
            let j = self.latest[idx(next)].clone()?;
            Some(self.send(next, j, false))
        } else {
            None
        }
    }

    /// The session's split changed under it (an upstream outage routes a
    /// split port's work to the federation, TDR 06 §5.2, and the link's
    /// return routes it back): if the path it mines is no longer allowed,
    /// move to the other path's newest job, unclean on the same tip and clean
    /// on another. Otherwise nothing: balancing resumes on the next job.
    pub fn reroute(&mut self, bps: u16) -> Option<Send> {
        let (current, sent) = self.sent.clone()?;
        if !self.active || self.allowed(current, bps) {
            return None;
        }
        let next = other(current);
        if !self.allowed(next, bps) {
            return None;
        }
        let job = self.latest[idx(next)].clone()?;
        // Mined already: the path's next job moves the session ([`Router::on_job`]).
        if self.mined(next, &job) {
            return None;
        }
        let clean = job.prevhash != sent.prevhash;
        Some(self.send(next, job, clean))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_labels_and_bps() {
        assert_eq!(Split::parse("auto"), Some(Split::Auto));
        assert_eq!(Split::parse("AUTO"), Some(Split::Auto));
        assert_eq!(Split::parse("0"), Some(Split::FEDERATION));
        assert_eq!(Split::parse("100"), Some(Split::UPSTREAM));
        assert_eq!(Split::parse("37"), Some(Split::Fixed(3700)));
        for bad in ["101", "-1", "", "50.5", "half"] {
            assert_eq!(Split::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Split::Fixed(3700).label(), "37");
        assert_eq!(Split::Fixed(1234).label(), "12.34");
        assert_eq!(Split::Auto.label(), "auto");
        assert_eq!(Split::Auto.upstream_bps(2500), 2500);
        assert_eq!(Split::Fixed(5000).upstream_bps(2500), 5000);
        assert_eq!(Split::Auto.upstream_bps(60_000), ALL_BPS);
    }

    /// TDR 06 §5.3 & step 7: every option on a split port, the hub default for `x`,
    /// and `upstream=<pool_user>` with exact case and conflict enforcement.
    #[test]
    fn split_port_password_options() {
        let p = |pw: &str, default| parse_password(pw, Serves::Both, default);
        let r = |split, acct: Option<&str>| Route {
            split,
            account: acct.map(str::to_string),
        };
        let d = Split::Fixed(2500);
        for (pw, want) in [
            ("", r(d, None)),
            ("x", r(d, None)),
            ("123", r(d, None)),
            ("d=1024", r(d, None)),
            ("x,d=1e3", r(d, None)),
            ("split=50", r(Split::Fixed(5000), None)),
            ("SPLIT=50", r(Split::Fixed(5000), None)),
            ("split=0", r(Split::FEDERATION, None)),
            ("split=100", r(Split::UPSTREAM, None)),
            ("split=auto", r(Split::Auto, None)),
            ("path=federation", r(Split::FEDERATION, None)),
            ("path=upstream", r(Split::UPSTREAM, None)),
            ("PATH=Upstream", r(Split::UPSTREAM, None)),
            // The same split twice is one split.
            ("path=federation; split=0", r(Split::FEDERATION, None)),
            ("path=upstream split=100", r(Split::UPSTREAM, None)),
            ("split=70,d=512,split=70", r(Split::Fixed(7000), None)),
            ("x,split=auto", r(Split::Auto, None)),
            // Arrangement 2 (`upstream=<pool_user>`), preserving exact ASCII case.
            ("upstream=alice.s19", r(d, Some("alice.s19"))),
            ("UPSTREAM=Alice.S19", r(d, Some("Alice.S19"))),
            (
                "split=40,upstream=alice.s19",
                r(Split::Fixed(4000), Some("alice.s19")),
            ),
            (
                "split=auto,upstream=Alice.S19",
                r(Split::Auto, Some("Alice.S19")),
            ),
            (
                "path=upstream,upstream=alice.s19",
                r(Split::UPSTREAM, Some("alice.s19")),
            ),
            // Duplicate same upstream= is allowed.
            (
                "upstream=Alice.S19; upstream=Alice.S19",
                r(d, Some("Alice.S19")),
            ),
        ] {
            assert_eq!(p(pw, d), Ok(want), "{pw:?}");
        }
        assert_eq!(p("x", Split::Auto), Ok(r(Split::Auto, None)));
        assert_eq!(
            p("upstream=alice.s19", Split::Auto),
            Ok(r(Split::Auto, Some("alice.s19")))
        );
        // Default split=0 with bare upstream= refuses (nothing would go upstream).
        assert!(p("upstream=alice.s19", Split::FEDERATION)
            .unwrap_err()
            .contains("nothing would go upstream"));
        for (bad, says) in [
            ("split=50,path=federation", "conflict"),
            ("path=upstream,path=federation", "conflict"),
            ("split=auto,split=0", "conflict"),
            ("split=0,split=auto", "conflict"),
            ("split=100,split=99", "conflict"),
            ("split=101", "split is auto or 0 to 100"),
            ("split=", "split is auto or 0 to 100"),
            ("split=-5", "split is auto or 0 to 100"),
            ("path=both", "path is federation or upstream"),
            ("split=0,upstream=alice.s19", "nothing would go upstream"),
            (
                "path=federation,upstream=alice.s19",
                "nothing would go upstream",
            ),
            ("upstream=alice.s19,upstream=bob.s19", "conflict"),
            ("upstream=Alice.s19,upstream=alice.s19", "conflict"),
            ("upstream=", "valid pool username"),
            ("upstream=.alice", "valid pool username"),
            ("upstream=sri/solo", "valid pool username"),
            (
                "upstream=bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
                "valid pool username",
            ),
            (
                "upstream=bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq.s19",
                "valid pool username",
            ),
        ] {
            let e = p(bad, d).unwrap_err();
            assert!(e.contains(says), "{bad:?}: {e}");
        }
    }

    /// A federation port mines the federation alone (amendment 12, step 1).
    #[test]
    fn federation_port_password_options() {
        let port = Serves::One(Path::Federation);
        let fed = Route {
            split: Split::FEDERATION,
            account: None,
        };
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
            // The hub's default plays no part on a single-path port.
            assert_eq!(
                parse_password(ok, port, Split::UPSTREAM),
                Ok(fed.clone()),
                "{ok:?}"
            );
        }
        for (bad, says) in [
            ("path=upstream", "upstream path is not available"),
            ("split=70", "upstream path is not available"),
            ("split=100", "upstream path is not available"),
            ("upstream=alice.rig", "upstream path is not available"),
            (
                "d=512,split=1",
                "split=1: the upstream path is not available",
            ),
            ("split=101", "split is auto or 0 to 100"),
            ("split=", "split is auto or 0 to 100"),
            ("path=both", "path is federation or upstream"),
            ("split=auto,path=federation", "conflict"),
        ] {
            let e = parse_password(bad, port, Split::FEDERATION).unwrap_err();
            assert!(e.contains(says), "{bad:?}: {e}");
        }
    }

    /// TDR 06 step 1 & step 7: an upstream port serves the upstream path alone.
    #[test]
    fn upstream_port_password_options() {
        let port = Serves::One(Path::Upstream);
        let r = |acct: Option<&str>| Route {
            split: Split::UPSTREAM,
            account: acct.map(str::to_string),
        };
        for (ok, want) in [
            ("", r(None)),
            ("x", r(None)),
            ("d=1024", r(None)),
            ("path=upstream", r(None)),
            ("split=100", r(None)),
            ("PATH=upstream; split=100", r(None)),
            ("upstream=alice.s19", r(Some("alice.s19"))),
            ("split=100,upstream=Alice.S19", r(Some("Alice.S19"))),
            ("path=upstream,upstream=alice.s19", r(Some("alice.s19"))),
        ] {
            assert_eq!(
                parse_password(ok, port, Split::FEDERATION),
                Ok(want),
                "{ok:?}"
            );
        }
        for (bad, says) in [
            ("path=federation", "federation path is not available"),
            ("split=0", "federation path is not available"),
            ("split=50", "federation path is not available"),
            ("split=auto", "federation path is not available"),
            (
                "split=50,upstream=alice.s19",
                "federation path is not available",
            ),
            ("upstream=alice.s19,upstream=bob.s19", "conflict"),
            ("split=101", "split is auto or 0 to 100"),
            ("path=both", "path is federation or upstream"),
        ] {
            let e = parse_password(bad, port, Split::UPSTREAM).unwrap_err();
            assert!(e.contains(says), "{bad:?}: {e}");
        }
    }

    #[test]
    fn choose_follows_the_deficit() {
        use Path::{Federation as F, Upstream as U};
        // Upstream below its target goes upstream, above goes federation.
        assert_eq!(choose(5000, [10, 9], Some(F)), U);
        assert_eq!(choose(5000, [9, 10], Some(U)), F);
        // A tie keeps the current path; with none, the larger target.
        assert_eq!(choose(5000, [10, 10], Some(F)), F);
        assert_eq!(choose(5000, [10, 10], Some(U)), U);
        assert_eq!(choose(5000, [0, 0], None), U);
        assert_eq!(choose(2500, [0, 0], None), F);
        assert_eq!(choose(2500, [30, 10], Some(F)), F);
        assert_eq!(choose(2500, [31, 10], Some(F)), U);
        // 0 and 100% name their path whatever the work.
        assert_eq!(choose(0, [0, 1_000], Some(U)), F);
        assert_eq!(choose(ALL_BPS, [1_000, 0], Some(F)), U);
        // No overflow at the top of the range.
        assert_eq!(choose(1, [u128::MAX, u128::MAX], None), F);
    }

    #[test]
    fn day_work_resets_at_utc_midnight() {
        let midnight = 20_000 * DAY_MS;
        let mut d = DayWork::default();
        assert_eq!(d.today(midnight), 0);
        d.add(midnight - 2, 7);
        d.add(midnight - 1, 5);
        assert_eq!(d.today(midnight - 1), 12);
        assert_eq!(d.today(midnight), 0, "a new day starts from zero");
        d.add(midnight, 3);
        assert_eq!((d.day, d.work), (20_000, 3));
        assert_eq!(d.today(midnight + DAY_MS - 1), 3);
        assert_eq!(d.today(midnight + DAY_MS), 0);
    }

    fn job(id: u64, tip: u64, clean: bool) -> Arc<JobNotify> {
        Arc::new(JobNotify {
            job_id: format!("{id:x}"),
            prevhash: format!("{tip:064x}"),
            coinb1: String::new(),
            coinb2: String::new(),
            branch: vec![],
            version: "20000000".into(),
            nbits: "1d00ffff".into(),
            ntime: "00000000".into(),
            clean,
            max_difficulty: None,
            space: id,
            version_mask: None,
            session_ceilings: None,
        })
    }

    #[test]
    fn router_switches_unclean_and_starts_clean_on_a_new_tip() {
        use Path::{Federation as F, Upstream as U};
        let mut r = Router::new(Serves::Both);
        // Jobs before any worker are kept, not sent.
        assert!(r.on_job(F, job(1, 1, true), 5000, [0, 0]).is_none());
        assert!(r.on_job(U, job(2, 1, true), 5000, [0, 0]).is_none());
        // The first job is the chosen path's, clean.
        let s = r.start(5000, [0, 0]).unwrap();
        assert_eq!(
            (s.path, s.job.job_id.as_str(), s.clean, s.switched),
            (U, "2", true, false)
        );
        // Upstream over its target: the next federation job switches, unclean.
        let s = r.on_job(F, job(3, 1, true), 5000, [10, 20]).unwrap();
        assert_eq!(
            (s.path, s.job.job_id.as_str(), s.clean, s.switched),
            (F, "3", false, true)
        );
        // A new upstream job while federation is still below target: nothing.
        assert!(r.on_job(U, job(4, 1, false), 5000, [15, 20]).is_none());
        // A federation job on the same path goes out with its own flag.
        let s = r.on_job(F, job(5, 1, true), 5000, [15, 20]).unwrap();
        assert_eq!((s.path, s.clean, s.switched), (F, true, false));
        // Federation now over target: the next event on either path switches
        // back to upstream's newest job (4), unclean.
        let s = r.on_job(F, job(6, 1, false), 5000, [25, 20]).unwrap();
        assert_eq!(
            (s.path, s.job.job_id.as_str(), s.clean, s.switched),
            (U, "4", false, true)
        );
        // A new tip: its first job goes out clean whichever path the balance
        // wants, and the other path's job on the old tip is not mined.
        let s = r.on_job(F, job(7, 2, true), 5000, [25, 20]).unwrap();
        assert_eq!(
            (s.path, s.job.job_id.as_str(), s.clean, s.switched),
            (F, "7", true, true)
        );
        // Upstream's newest job (4) is on the old tip, so the balance cannot
        // move the session there yet: federation's next job goes out.
        let s = r.on_job(F, job(8, 2, false), 5000, [25, 20]).unwrap();
        assert_eq!((s.path, s.job.job_id.as_str(), s.switched), (F, "8", false));
        // Upstream's job on the new tip: balancing resumes, unclean.
        let s = r.on_job(U, job(9, 2, true), 5000, [25, 20]).unwrap();
        assert_eq!(
            (s.path, s.job.job_id.as_str(), s.clean, s.switched),
            (U, "9", false, true)
        );
        assert_eq!(r.current(), Some(U));
        assert_eq!(r.sent().unwrap().job_id, "9");
    }

    /// A job sent again, a miner starts over and sends its shares again: the
    /// router never sends a job twice on a path. Going back to a path
    /// whose newest job the session mined waits for that path's next job, and
    /// meanwhile its own path's new jobs go out.
    #[test]
    fn router_never_sends_a_job_twice() {
        use Path::{Federation as F, Upstream as U};
        let mut r = Router::new(Serves::Both);
        r.record(F, job(1, 1, true));
        r.record(U, job(2, 1, true));
        assert_eq!(r.start(5000, [0, 0]).unwrap().job.job_id, "2");
        // Upstream over its target: the next federation job switches.
        let s = r.on_job(F, job(3, 1, true), 5000, [10, 20]).unwrap();
        assert_eq!((s.path, s.job.job_id.as_str()), (F, "3"));
        // Federation over its target now, but upstream's newest job is the one
        // the session mined: it stays, and takes federation's new job.
        let s = r.on_job(F, job(5, 1, false), 5000, [25, 20]).unwrap();
        assert_eq!((s.path, s.job.job_id.as_str(), s.switched), (F, "5", false));
        assert!(
            r.on_job(F, job(5, 1, false), 5000, [25, 20]).is_none(),
            "published again"
        );
        // Upstream's next job takes it back.
        let s = r.on_job(U, job(6, 1, false), 5000, [25, 20]).unwrap();
        assert_eq!((s.path, s.job.job_id.as_str(), s.switched), (U, "6", true));
        // A newer engine job with the same header space goes out: the engine
        // keeps its newest jobs, and the one the session mines must be one.
        let mut same = (*job(7, 1, false)).clone();
        same.space = 6;
        let s = r.on_job(U, Arc::new(same), 5000, [25, 20]).unwrap();
        assert_eq!((s.path, s.job.job_id.as_str()), (U, "7"));
        // An outage moving it to a federation job it mined waits for the next.
        assert!(r.reroute(0).is_none());
        let s = r.on_job(F, job(8, 1, false), 0, [25, 20]).unwrap();
        assert_eq!((s.path, s.job.job_id.as_str(), s.switched), (F, "8", true));
    }

    #[test]
    fn router_keeps_a_single_path_worker_on_its_path() {
        use Path::{Federation as F, Upstream as U};
        for (bps, mine) in [(0, F), (ALL_BPS, U)] {
            let mut r = Router::new(Serves::Both);
            // Only the other path has a job: nothing to send yet.
            r.on_job(other(mine), job(1, 1, true), bps, [0, 0]);
            assert!(r.start(bps, [0, 0]).is_none());
            // Its path's first job starts it.
            let s = r.on_job(mine, job(2, 1, true), bps, [0, 0]).unwrap();
            assert_eq!((s.path, s.clean), (mine, true));
            // Neither the other path's new tip nor any balance moves it.
            assert!(r
                .on_job(other(mine), job(3, 2, true), bps, [5, 5])
                .is_none());
            let s = r.on_job(mine, job(4, 2, true), bps, [5, 5]).unwrap();
            assert_eq!((s.path, s.clean, s.switched), (mine, true, false));
            assert_eq!(r.current(), Some(mine));
        }
        // A single-path port has one feed.
        let mut r = Router::new(Serves::One(U));
        assert!(r.on_job(U, job(1, 1, true), ALL_BPS, [0, 0]).is_none());
        assert_eq!(r.start(ALL_BPS, [0, 0]).unwrap().path, U);
        let s = r.on_job(U, job(2, 1, false), ALL_BPS, [0, 0]).unwrap();
        assert_eq!((s.path, s.clean), (U, false));
    }

    /// TDR 06 §5.2: an upstream outage past its solo window routes a split
    /// port's sessions to the federation (their split counts as 0 until the
    /// link is back), and the link's return routes them back. The move goes
    /// out unclean on the same tip, clean on another; a session already on
    /// an allowed path, or a single-path port, stays put.
    #[test]
    fn router_reroutes_when_the_upstream_path_closes_and_reopens() {
        use Path::{Federation as F, Upstream as U};
        for bps in [5000, ALL_BPS] {
            let mut r = Router::new(Serves::Both);
            assert!(r.reroute(0).is_none(), "nothing sent yet");
            r.record(F, job(1, 1, true));
            r.record(U, job(2, 1, true));
            assert_eq!(r.start(bps, [0, 0]).unwrap().path, U);
            assert!(r.reroute(bps).is_none(), "upstream is allowed");
            // The outage routes everything to the federation: unclean, same tip.
            let s = r.reroute(0).unwrap();
            assert_eq!(
                (s.path, s.job.job_id.as_str(), s.clean, s.switched),
                (F, "1", false, true)
            );
            assert!(r.reroute(0).is_none());
            // New upstream jobs (solo, in the outage) do not move it back.
            assert!(r.on_job(U, job(3, 1, false), 0, [0, 0]).is_none());
            assert_eq!(r.current(), Some(F));
            // The federation moves to a new tip; the link comes back with a
            // custom job on it: balancing resumes.
            let s = r.on_job(F, job(4, 2, true), 0, [9, 0]).unwrap();
            assert_eq!((s.path, s.clean), (F, true));
            let s = r.on_job(U, job(5, 2, true), bps, [9, 0]).unwrap();
            assert_eq!((s.path, s.clean, s.switched), (U, false, true));
            // An outage while the federation's newest job is on an older tip:
            // the move goes out clean.
            r.record(U, job(6, 3, true));
            let s = r.on_job(U, job(6, 3, true), bps, [9, 0]).unwrap();
            assert_eq!((s.path, s.clean), (U, true));
            // (One the session has not mined: one it has waits for the next,
            // `router_never_sends_a_job_twice`.)
            r.record(F, job(7, 2, false));
            let s = r.reroute(0).unwrap();
            assert_eq!((s.path, s.job.job_id.as_str(), s.clean), (F, "7", true));
        }
        // A worker on `path=federation` never moves.
        let mut r = Router::new(Serves::Both);
        r.record(F, job(1, 1, true));
        r.start(0, [0, 0]).unwrap();
        assert!(r.reroute(0).is_none() && r.reroute(5000).is_none());
        // An upstream port moves too (TDR 06b §4.6): to the federation while
        // the outage routes it there, back on the upstream path's next job.
        let mut r = Router::new(Serves::One(U));
        r.record(F, job(1, 1, true));
        r.record(U, job(2, 1, true));
        assert_eq!(r.start(ALL_BPS, [0, 0]).unwrap().path, U);
        let s = r.reroute(0).unwrap();
        assert_eq!((s.path, s.clean, s.switched), (F, false, true));
        let s = r.on_job(U, job(3, 2, true), ALL_BPS, [0, 0]).unwrap();
        assert_eq!((s.path, s.clean), (U, true));
        // Outside an outage it never mines the federation.
        assert!(r.on_job(F, job(4, 2, false), ALL_BPS, [0, 0]).is_none());
        assert_eq!(r.current(), Some(U));
    }

    /// splitmix64: a small deterministic generator for the property test.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        /// Uniform in `lo..=hi`.
        fn range(&mut self, lo: u64, hi: u64) -> u64 {
            lo + self.next() % (hi - lo + 1)
        }
        /// Exponential with mean `mean_ms`, in ms (at least 1).
        fn exp_ms(&mut self, mean_ms: f64) -> u64 {
            let u = ((self.next() >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
            ((-u.ln() * mean_ms) as u64).max(1)
        }
    }

    /// The day's simulated outcome.
    struct Day {
        bps: u16,
        work: [u128; 2],
        /// The most work found during one job of either feed, plus what was
        /// still in flight when it ended: "one job's worth of shares".
        job_worth: u128,
        switches: u64,
    }

    /// One UTC day of a worker on a split port, event by event: two feeds
    /// with their own random job intervals, Bitcoin tips that reach each
    /// feed after its own delay, a hashrate that steps up and down, shares
    /// whose weight depends on the path (a lower ceiling on the federation),
    /// found at random and credited after a random latency to the path of
    /// the job they were found on. The router sees only credited work.
    fn simulate_day(seed: u64) -> Day {
        const DAY: u64 = 86_400_000;
        const FEEDS: [Path; 2] = [Path::Federation, Path::Upstream];
        let mut rng = Rng(seed);
        let bps = match seed % 10 {
            0 => 0,
            1 => ALL_BPS,
            _ => rng.range(1, ALL_BPS as u64 - 1) as u16,
        };
        // Mean job interval per feed (ms), share weight per path, latency.
        let interval = [rng.range(500, 60_000) as f64, rng.range(500, 60_000) as f64];
        let weight = [rng.range(1, 64) as u128, rng.range(1, 64) as u128];
        let max_latency = rng.range(0, 2_000);
        // Mean time to a share of weight 1 (ms); it steps by up to 4x either
        // way about hourly, a share taking no less than 100 ms on average.
        let floor = 100.0 / weight[0].min(weight[1]) as f64;
        let mut per_unit_ms = (rng.range(100, 5_000) as f64 / weight[0] as f64).max(floor);
        let mut next_rate_change = rng.exp_ms(3_600_000.0);
        let share_delay =
            |rng: &mut Rng, per_unit: f64, p: Path| rng.exp_ms(per_unit * weight[idx(p)] as f64);

        let mut r = Router::new(Serves::Both);
        let mut credited = [0u128; 2];
        // (credit time, path, weight), credited when due.
        let mut in_flight: Vec<(u64, Path, u128)> = Vec::new();
        let mut tip = 1u64;
        let mut next_tip = rng.exp_ms(600_000.0);
        // Per feed: the next job, the tip its last job was on, and when it
        // sees the current tip.
        let mut next_job = [rng.exp_ms(interval[0]), rng.exp_ms(interval[1])];
        let mut feed_tip = [1u64, 1u64];
        let mut sees_tip_at = [u64::MAX, u64::MAX];
        // Work found during each feed's current job.
        let mut found_in_job = [0u128; 2];
        let mut job_worth = 0u128;
        let mut switches = 0u64;
        let mut id = 0u64;
        for p in FEEDS {
            id += 1;
            let _ = r.on_job(p, job(id, tip, true), bps, credited);
        }
        let mut mining = r.start(bps, credited).unwrap().path;
        let mut next_share = share_delay(&mut rng, per_unit_ms, mining);
        loop {
            let feed_at = [
                next_job[0].min(sees_tip_at[0]),
                next_job[1].min(sees_tip_at[1]),
            ];
            let t = [
                next_share,
                feed_at[0],
                feed_at[1],
                next_tip,
                next_rate_change,
            ]
            .into_iter()
            .min()
            .unwrap();
            // Credit what arrived by then.
            in_flight.retain(|&(at, p, w)| {
                let due = at <= t.min(DAY);
                if due {
                    credited[idx(p)] += w;
                }
                !due
            });
            if t >= DAY {
                break;
            }
            if t == next_share {
                let w = weight[idx(mining)];
                in_flight.push((t + rng.range(0, max_latency), mining, w));
                found_in_job[0] += w;
                found_in_job[1] += w;
                next_share = t + share_delay(&mut rng, per_unit_ms, mining);
            } else if t == next_tip {
                tip += 1;
                sees_tip_at = [t + rng.range(0, 2_000), t + rng.range(0, 2_000)];
                next_tip = t + rng.exp_ms(600_000.0);
            } else if t == next_rate_change {
                let f = rng.range(25, 400) as f64 / 100.0;
                per_unit_ms = (per_unit_ms * f).clamp(floor, 20_000.0);
                next_rate_change = t + rng.exp_ms(3_600_000.0);
                next_share = t + share_delay(&mut rng, per_unit_ms, mining);
            } else {
                let i = if feed_at[0] == t { 0 } else { 1 };
                let clean = sees_tip_at[i] == t;
                if clean {
                    feed_tip[i] = tip;
                    sees_tip_at[i] = u64::MAX;
                }
                next_job[i] = t + rng.exp_ms(interval[i]);
                let pending: u128 = in_flight.iter().map(|x| x.2).sum();
                job_worth = job_worth.max(found_in_job[i] + pending);
                found_in_job[i] = 0;
                id += 1;
                if let Some(s) = r.on_job(FEEDS[i], job(id, feed_tip[i], clean), bps, credited) {
                    switches += s.switched as u64;
                    if s.path != mining {
                        mining = s.path;
                        next_share = t + share_delay(&mut rng, per_unit_ms, mining);
                    }
                }
            }
        }
        let pending: u128 = in_flight.iter().map(|x| x.2).sum();
        Day {
            bps,
            work: credited,
            job_worth: job_worth.max(found_in_job[0].max(found_in_job[1]) + pending),
            switches,
        }
    }

    /// Property (TDR 06 §5.3, §7 step 2): whatever the hashrate, its changes,
    /// the job and tip timings, the path difficulties and the latency, a
    /// day's realised split is within one job's worth of shares of the
    /// target, `|W_up − s·W| ≤ J`, and a split of 0 or 100% puts every share
    /// on its one path.
    #[test]
    fn a_days_split_lands_within_one_jobs_worth_of_its_target() {
        let mut worst_ppm = 0u128;
        let mut worst_vs_job = 0f64;
        for seed in 0..200u64 {
            let d = simulate_day(seed);
            let total = d.work[0] + d.work[1];
            assert!(total > 0, "seed {seed}: no work");
            match d.bps {
                0 => assert_eq!(d.work[1], 0, "seed {seed}"),
                ALL_BPS => assert_eq!(d.work[0], 0, "seed {seed}"),
                _ => assert!(d.switches > 0, "seed {seed}: never switched"),
            }
            let have = d.work[1] * ALL_BPS as u128;
            let want = d.bps as u128 * total;
            let off = have.abs_diff(want); // |W_up − s·W| · 10^4
            assert!(
                off <= d.job_worth * ALL_BPS as u128,
                "seed {seed}: split {} bps, work {:?}, off by {} units, one job's worth {}",
                d.bps,
                d.work,
                off / ALL_BPS as u128,
                d.job_worth
            );
            worst_ppm = worst_ppm.max(off * 100 / total);
            worst_vs_job = worst_vs_job.max(off as f64 / (d.job_worth as f64 * 1e4));
        }
        // For the record: the worst error, in ppm of the day's work and as a
        // fraction of one job's worth.
        eprintln!("split property: worst {worst_ppm} ppm, {worst_vs_job:.3} of one job's worth");
    }
}
