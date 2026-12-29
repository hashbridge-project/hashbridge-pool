//! Shared by both ingress protocols under the engine lock.
use super::{Engine, Key32, Path, Split, DAY_MS};
use hubledger::target::share_weight;
use std::{collections::HashMap, net::IpAddr};

#[derive(Clone, Copy)]
struct Bucket {
    last: u64,
    milli: u64,
}
impl Bucket {
    fn new(now: u64, burst: u64) -> Self {
        Self {
            last: now,
            milli: burst * 1000,
        }
    }
    fn take(&mut self, now: u64, rate: u64, burst: u64) -> bool {
        self.milli = self
            .milli
            .saturating_add(now.saturating_sub(self.last).saturating_mul(rate))
            .min(burst * 1000);
        self.last = now.max(self.last);
        if self.milli < 1000 {
            return false;
        }
        self.milli -= 1000;
        true
    }
}

fn subnet(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v) => (u32::from(v) & 0xffffff00).to_be_bytes().into(),
        IpAddr::V6(v) => (u128::from(v) & (u128::MAX << 80)).to_be_bytes().into(),
    }
}
// Signed bindings share a daily pin. An address or unbound identity is
// public, so a different declaration gets its own counters and no veto.
type Group = (Key32, Option<Key32>, Option<Split>);
struct Session {
    net: IpAddr,
    budget: Bucket,
    account: Option<Key32>,
    split: Split,
    interval: u64,
    /// `(expiry_ms, path, quantum, reserved_miner)` — remember the exact miner
    /// that owns the reservation so releasing it always decrements the right
    /// key even when another miner on a multi-worker SV1 connection takes over.
    reservation: Option<(u64, Path, u128, Key32)>,
    /// Distinct miners authorized on this session (bounded by `max_workers_per_session`).
    miners: Vec<Key32>,
    /// Active miner identity driving routing and reservations on this session:
    /// follows the submitting miner once shares arrive (P-H11).
    active_miner: Key32,
    has_submitted: bool,
    audited: bool,
}
#[derive(Default)]
pub(super) struct Ingress {
    day: u64,
    pub(super) count: u64,
    pub(super) disk_budget: Option<u64>,
    spilled: bool,
    sessions: HashMap<u32, Session>,
    miners: HashMap<Key32, Bucket>,
    nets: HashMap<IpAddr, Bucket>,
    opens: HashMap<IpAddr, Bucket>,
    invalid: HashMap<IpAddr, Bucket>,
    learned: HashMap<Key32, (u64, f64)>,
    groups: std::collections::BTreeMap<Group, (Split, [u128; 2])>,
    reserved: HashMap<(Key32, Option<Key32>, Split), [u128; 2]>,
    expiries: std::collections::BTreeSet<(u64, u32)>,
    cleanup: u64,
}

impl Ingress {
    fn release(&mut self, sid: u32) {
        let Some(s) = self.sessions.get_mut(&sid) else {
            return;
        };
        if let Some((until, path, q, miner)) = s.reservation.take() {
            self.expiries.remove(&(until, sid));
            let key = (miner, s.account, s.split);
            if let Some(r) = self.reserved.get_mut(&key) {
                r[path.byte() as usize] -= q;
                if *r == [0; 2] {
                    self.reserved.remove(&key);
                }
            }
        }
    }
    fn rollover(&mut self, now: u64) {
        while let Some(&(until, sid)) = self.expiries.first() {
            if until > now {
                break;
            }
            self.release(sid);
        }
        if self.day != now / DAY_MS {
            self.groups.clear();
            self.spilled = false;
            self.disk_budget = None;
            self.reserved.clear();
            self.expiries.clear();
            self.day = now / DAY_MS;
            self.count = 0;
            for s in self.sessions.values_mut() {
                s.reservation = None;
            }
        }
        if now.saturating_sub(self.cleanup) >= 60_000 {
            self.cleanup = now;
            let recent = |b: &Bucket| now.saturating_sub(b.last) < 60_000;
            self.miners.retain(|_, b| recent(b));
            self.nets.retain(|_, b| recent(b));
            self.opens.retain(|_, b| recent(b));
            self.invalid.retain(|_, b| recent(b));
            self.learned
                .retain(|_, (t, _)| now.saturating_sub(*t) < 3_600_000);
        }
    }
    // Keep all rows touched by a single batch until SQLite has committed them.
    pub(super) fn trim(&mut self) {
        while self.groups.len() > 100_000 {
            self.groups.pop_first();
            self.spilled = true;
        }
    }
    pub(super) fn limited(&self, now: u64, cap: u64) -> bool {
        now / DAY_MS == self.day
            && self.count
                >= if cap == 0 {
                    self.disk_budget.unwrap_or(u64::MAX)
                } else {
                    cap
                }
    }
}

impl Engine {
    fn route_key(&self, miner: Key32, account: Option<Key32>, split: Split) -> Group {
        let signed = self
            .state
            .bindings
            .get(&miner)
            .and_then(|b| b.active.as_ref())
            .is_some_and(|b| b.raw_event.is_some());
        (miner, account, (!signed).then_some(split))
    }

    pub(super) fn restore_routes(&mut self) -> anyhow::Result<()> {
        self.ingress.rollover(self.now());
        let day = self.ingress.day;
        let db = self.store.conn();
        self.ingress.count = db.query_row(
            "SELECT COALESCE((SELECT n FROM receipt_counts WHERE day=?1),0)",
            [day],
            |r| r.get(0),
        )?;
        let mut st = db.prepare(
            "SELECT miner,account,split,fed,up,scope FROM route_groups WHERE day=?1 LIMIT 100001",
        )?;
        let mut rows = st.query([day])?;
        while let Some(r) = rows.next()? {
            let m = Key32(r.get(0)?);
            let a: Vec<u8> = r.get(1)?;
            let account = if a.is_empty() {
                None
            } else {
                Some(Key32(
                    a.try_into()
                        .map_err(|_| anyhow::anyhow!("invalid account"))?,
                ))
            };
            let split = Split::parse(&r.get::<_, String>(2)?)
                .ok_or_else(|| anyhow::anyhow!("invalid persisted split"))?;
            let scope: String = r.get(5)?;
            anyhow::ensure!(
                scope.is_empty() || scope == split.label(),
                "invalid route scope"
            );
            self.ingress.groups.insert(
                (m, account, (!scope.is_empty()).then_some(split)),
                (
                    split,
                    [
                        r.get::<_, String>(3)?.parse()?,
                        r.get::<_, String>(4)?.parse()?,
                    ],
                ),
            );
        }
        self.ingress.trim();
        Ok(())
    }

    // Point lookup only after the cache has spilled. Authorizing or sending
    // jobs never allocates entries in the daily cache.
    fn group(&mut self, key: Group) -> Result<Option<(Split, [u128; 2])>, &'static str> {
        if !self.ingress.spilled || self.ingress.groups.contains_key(&key) {
            return Ok(self.ingress.groups.get(&key).copied());
        }
        let read = || -> anyhow::Result<_> {
            let mut st = self.store.conn().prepare_cached(
                "SELECT split,fed,up FROM route_groups WHERE day=?1 AND miner=?2 AND account=?3 AND scope=?4",
            )?;
            let account = key.1.as_ref().map_or(&[][..], |a| &a.0[..]);
            let scope = key.2.map(Split::label).unwrap_or_default();
            let mut rows = st.query(rusqlite::params![
                self.ingress.day,
                key.0 .0,
                account,
                scope
            ])?;
            let Some(r) = rows.next()? else {
                return Ok(None);
            };
            let split = Split::parse(&r.get::<_, String>(0)?)
                .ok_or_else(|| anyhow::anyhow!("invalid persisted split"))?;
            Ok(Some((
                split,
                [
                    r.get::<_, String>(1)?.parse()?,
                    r.get::<_, String>(2)?.parse()?,
                ],
            )))
        };
        read().map_err(|e| {
            self.storage_failed("reading route group", e);
            "hub storage unavailable"
        })
    }

    pub(crate) fn allow_open(&mut self, ip: IpAddr) -> bool {
        let now = self.now();
        let ip = crate::stratum::client_key(ip);
        let i = &mut self.ingress;
        i.rollover(now);
        if i.opens.len() >= 65536 && !i.opens.contains_key(&ip) {
            return false;
        }
        if i.invalid
            .get(&subnet(ip))
            .is_some_and(|b| b.milli < 1000 && now.saturating_sub(b.last) < 60_000)
        {
            return false;
        }
        i.opens
            .entry(ip)
            .or_insert_with(|| Bucket::new(now, 128))
            .take(now, 8, 128)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_worker(
        &mut self,
        sid: u32,
        ip: IpAddr,
        miner: Key32,
        split: Split,
        account: Option<Key32>,
        interval: u64,
        audited: bool,
    ) -> Option<f64> {
        let now = self.now();
        let i = &mut self.ingress;
        i.rollover(now);
        match i.sessions.get_mut(&sid) {
            Some(s) => {
                if !s.miners.contains(&miner) {
                    s.miners.push(miner);
                }
                if !s.has_submitted {
                    s.active_miner = miner;
                }
            }
            None => {
                i.sessions.insert(
                    sid,
                    Session {
                        audited,
                        net: subnet(ip),
                        budget: Bucket::new(now, 32),
                        account,
                        split,
                        interval: interval.max(1),
                        reservation: None,
                        miners: vec![miner],
                        active_miner: miner,
                        has_submitted: false,
                    },
                );
            }
        }
        Some(
            i.learned
                .get(&miner)
                .filter(|(t, _)| now.saturating_sub(*t) < 3_600_000)
                .map_or(0.0, |(_, d)| *d),
        )
    }
    #[cfg(test)]
    pub(crate) fn reservation(&self, sid: u32) -> Option<(u64, Path, u128)> {
        self.ingress
            .sessions
            .get(&sid)?
            .reservation
            .map(|(u, p, q, _)| (u, p, q))
    }

    pub(crate) fn close_worker(&mut self, sid: u32) {
        self.ingress.release(sid);
        self.ingress.sessions.remove(&sid);
    }

    pub(crate) fn note_submit(&mut self, sid: u32, miner: Key32, diff: f64, ok: bool) {
        let now = self.now();
        let i = &mut self.ingress;
        let Some(s) = i.sessions.get(&sid) else {
            return;
        };
        if ok {
            if i.learned.len() < 100_000 || i.learned.contains_key(&miner) {
                i.learned.insert(miner, (now, diff));
            }
        } else {
            i.invalid
                .entry(s.net)
                .or_insert_with(|| Bucket::new(now, 64))
                .take(now, 2, 64);
        }
    }

    pub(crate) fn admit_credit(
        &mut self,
        sid: u32,
        miner: Key32,
        now: u64,
    ) -> Result<(), &'static str> {
        self.ingress.rollover(now);
        let Some(s) = self.ingress.sessions.get(&sid) else {
            return Ok(());
        };
        if s.audited {
            let key = self.route_key(miner, s.account, s.split);
            let split = s.split;
            if let Some(row) = self.group(key)? {
                if row.0 != split {
                    return Err("split conflict for miner and account on this UTC day");
                }
                self.ingress.groups.insert(key, row);
            }
        }
        let i = &mut self.ingress;
        let s = i.sessions.get_mut(&sid).unwrap();
        if self.cfg.network.chain == "regtest" && self.cfg.storage.simulated_load {
            return Ok(());
        }
        if i.miners.len() >= 100_000 && !i.miners.contains_key(&miner) {
            return Err("share rate limit");
        }
        if i.invalid
            .get(&s.net)
            .is_some_and(|b| b.milli < 1000 && now.saturating_sub(b.last) < 60_000)
        {
            return Err("share rate limit");
        }
        let mut session = s.budget;
        let mut identity = i
            .miners
            .get(&miner)
            .copied()
            .unwrap_or_else(|| Bucket::new(now, 256));
        let mut network = i
            .nets
            .get(&s.net)
            .copied()
            .unwrap_or_else(|| Bucket::new(now, 256));
        if !session.take(now, 2, 32) || !identity.take(now, 32, 256) || !network.take(now, 32, 256)
        {
            return Err("share rate limit");
        }
        s.budget = session;
        i.miners.insert(miner, identity);
        i.nets.insert(s.net, network);
        Ok(())
    }

    /// The path the session's next job is to be of. `weights`: a share's on a job of each path, at
    /// the difficulty the job is to be sent with.
    pub(crate) fn route_preference(&mut self, sid: u32, bps: u16, weights: [u64; 2]) -> [u128; 2] {
        self.ingress.rollover(self.now());
        let Some(s) = self.ingress.sessions.get(&sid) else {
            return [0; 2];
        };
        let key = (s.active_miner, s.account, s.split);
        let own = s.reservation;
        let refresh = self.cfg.bitcoind.template_refresh_secs.clamp(1, 300);
        let interval = u128::from(s.interval);
        let quanta = weights.map(|w| (u128::from(w) * u128::from(refresh) / interval).max(1));
        let mut work = self
            .group(self.route_key(key.0, key.1, key.2))
            .ok()
            .flatten()
            .map_or([0; 2], |row| row.1);
        if let Some(r) = self.ingress.reserved.get(&key) {
            work[0] += r[0];
            work[1] += r[1];
            if let Some((_, path, q, who)) = own {
                if who == key.0 {
                    work[path.byte() as usize] -= q;
                }
            }
        }
        match crate::split::reserve_path_of(bps, work, quanta) {
            Path::Federation => [0, 1],
            Path::Upstream => [1, 0],
        }
    }

    pub(crate) fn reserve_sent(&mut self, sid: u32, path: Path, weight: u64) {
        let now = self.now();
        let i = &mut self.ingress;
        i.rollover(now);
        i.release(sid);
        let Some(s) = i.sessions.get_mut(&sid).filter(|s| s.audited) else {
            return;
        };
        let miner = s.active_miner;
        let refresh = self.cfg.bitcoind.template_refresh_secs.clamp(1, 300);
        let quantum = (u128::from(weight) * u128::from(refresh) / u128::from(s.interval)).max(1);
        let expiry = now.saturating_add(refresh * 1000);
        i.reserved.entry((miner, s.account, s.split)).or_default()[path.byte() as usize] += quantum;
        i.expiries.insert((expiry, sid));
        s.reservation = Some((expiry, path, quantum, miner));
    }

    pub(super) fn commit_route(
        &mut self,
        sid: u32,
        miner: Key32,
        path: Path,
        target: u32,
        ms: u64,
        account: Option<Key32>,
    ) -> Option<crate::store::RouteTotals> {
        self.ingress.rollover(ms);
        self.ingress.count += 1;
        self.ingress.release(sid);
        let s = self.ingress.sessions.get_mut(&sid)?;
        if !s.miners.contains(&miner) {
            s.miners.push(miner);
        }
        s.active_miner = miner;
        s.has_submitted = true;
        if !s.audited {
            return None;
        }
        let account = account.or(s.account);
        let split = s.split;
        let left_out = match account {
            Some(a) => self.account_outage_left_out(&a, ms),
            None => self.outage_left_out(ms),
        };
        let key = self.route_key(miner, account, split);
        let row = self.ingress.groups.entry(key).or_insert((split, [0; 2]));
        if !left_out {
            row.1[path.byte() as usize] += u128::from(share_weight(target));
        }
        Some(crate::store::RouteTotals {
            pinned: key.2.is_none(),
            account,
            split,
            work: row.1,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::split_auto::test_engine;
    use super::*;
    use hubledger::util::Clock;

    fn bind_signed(e: &mut Engine) -> Key32 {
        use hubledger::nostr::{kinds, Event};
        let key = hubledger::SigningKey::from_seed("daily split");
        let event = Event::new_signed(
            &key,
            kinds::PAYOUT_BINDING,
            vec![
                vec!["d".into(), "any".into()],
                vec![
                    "script".into(),
                    "0014751e76e8199196d454941c45d1b3a323f1433bd6".into(),
                ],
            ],
            String::new(),
            e.now() / 1000,
        );
        e.apply_binding(&event).unwrap();
        key.pubkey()
    }

    #[test]
    fn one_public_address_share_cannot_pin_another_workers_split() {
        let mut e = test_engine(Clock::starting_at(20400 * DAY_MS), Default::default());
        let mut script = vec![0, 20];
        script.extend([7; 20]);
        let address = hubledger::btc::script_to_address(&script, &e.cfg.network.chain).unwrap();
        let attacker = e.resolve_username(&format!("{address}.x")).unwrap();
        let victim = e.resolve_username(&format!("{address}.farm")).unwrap();
        let miner = victim.miner;
        assert_eq!(attacker.miner, miner);
        let ip = "127.0.0.1".parse().unwrap();
        let target = 0x1b3fffc0;
        assert_eq!(u128::from(share_weight(target)), hubledger::scoring::Q_WORK);
        e.open_worker(1, ip, miner, Split::FEDERATION, None, 1, true)
            .unwrap();
        e.admit_credit(1, miner, e.now()).unwrap();
        let first = e
            .commit_route(1, miner, Path::Federation, target, e.now(), None)
            .unwrap();
        assert!(!first.pinned);
        e.bind_address(miner, &script).unwrap();
        e.close_worker(1);
        e.open_worker(2, ip, miner, Split::Fixed(5000), None, 1, true)
            .unwrap();
        e.admit_credit(2, miner, e.now()).unwrap();
        let second = e
            .commit_route(2, miner, Path::Upstream, target, e.now(), None)
            .unwrap();
        assert!(!second.pinned);
        assert_eq!(second.work, [0, hubledger::scoring::Q_WORK]);
        assert_eq!(e.ingress.groups.len(), 2);
    }

    #[test]
    fn ingress_limits_follow_identity_and_network_across_reconnects() {
        let clock = Clock::starting_at(20400 * DAY_MS);
        let mut e = test_engine(clock.clone(), Default::default());
        e.cfg.storage.simulated_load = false;
        let miner = Key32([1; 32]);
        let ip = "10.2.3.4".parse().unwrap();
        assert_eq!(subnet(ip), subnet("::ffff:10.2.3.99".parse().unwrap()));
        assert_eq!(
            subnet("2001:db8:1::1".parse().unwrap()),
            subnet("2001:db8:1:ffff::2".parse().unwrap())
        );
        for sid in 0..8 {
            e.open_worker(sid, ip, miner, Split::Auto, None, 10, true)
                .unwrap();
            for _ in 0..32 {
                assert!(e.admit_credit(sid, miner, e.now()).is_ok());
            }
            assert!(e.admit_credit(sid, miner, e.now()).is_err());
            e.note_submit(sid, miner, 2048., true);
            e.close_worker(sid);
        }
        let other = Key32([2; 32]);
        assert_eq!(
            e.open_worker(
                9,
                "10.2.4.4".parse().unwrap(),
                miner,
                Split::Auto,
                None,
                10,
                true
            ),
            Some(2048.)
        );
        assert!(e.admit_credit(9, miner, e.now()).is_err());
        e.open_worker(10, ip, other, Split::Auto, None, 10, true)
            .unwrap();
        assert!(e.admit_credit(10, other, e.now()).is_err());
        clock.advance_ms(500);
        assert!(e.admit_credit(10, other, e.now()).is_ok());
        for _ in 0..64 {
            e.note_submit(10, other, 1., false);
        }
        assert!(!e.allow_open(ip));
        clock.advance_ms(3_600_000);
        assert!(e.allow_open(ip));
        assert_eq!(
            e.open_worker(11, ip, miner, Split::Auto, None, 10, true),
            Some(0.)
        );
    }

    #[test]
    fn restart_loads_only_committed_totals_for_the_current_day() {
        let clock = Clock::starting_at(20400 * DAY_MS);
        let mut e = test_engine(clock, Default::default());
        let m = bind_signed(&mut e);
        let db = e.store.conn();
        db.execute(
            "INSERT INTO route_groups VALUES(20400,?1,x'','50','125','20','')",
            [m.0],
        )
        .unwrap();
        db.execute("INSERT INTO receipt_counts VALUES(20400,99)", [])
            .unwrap();
        e.restore_routes().unwrap();
        assert_eq!(e.ingress.count, 99);
        assert_eq!(e.ingress.groups[&(m, None, None)].1, [125, 20]);
        assert!(e.ingress.reserved.is_empty());
        let ip = "127.0.0.1".parse().unwrap();
        assert!(e
            .open_worker(5, ip, m, Split::Auto, None, 1, true)
            .is_some());
        e.ingress.groups.clear();
        e.ingress.spilled = true;
        assert!(e
            .admit_credit(5, m, e.now())
            .unwrap_err()
            .contains("split conflict"));
        e.open_worker(6, ip, m, Split::Fixed(5000), None, 1, true)
            .unwrap();
        assert_eq!(e.route_preference(6, 5000, [1; 2]), [1, 0]);
        e.reserve_sent(6, Path::Upstream, 1);
        assert!(e.ingress.reserved[&(m, None, Split::Fixed(5000))][1] > 0);
    }

    #[test]
    fn simultaneous_sessions_share_reservations_until_close_or_midnight() {
        // The clock runs: midnight is far enough off for a slow machine, and nearer than a
        // reservation's own expiry.
        let clock = Clock::starting_at(20400 * DAY_MS - 10_000);
        let mut e = test_engine(clock.clone(), Default::default());
        let miner = bind_signed(&mut e);
        let ip = "127.0.0.1".parse().unwrap();
        for sid in 1..=20 {
            e.open_worker(sid, ip, miner, Split::Fixed(3500), None, 1, true)
                .unwrap();
            let path = if e.route_preference(sid, 3500, [10; 2]) == [0, 1] {
                Path::Federation
            } else {
                Path::Upstream
            };
            e.reserve_sent(sid, path, 10);
        }
        let [fed, up] = e.ingress.reserved[&(miner, None, Split::Fixed(3500))];
        assert_eq!(up * 13, fed * 7);
        e.open_worker(21, ip, miner, Split::Auto, None, 1, true)
            .unwrap();
        assert!(e.ingress.groups.is_empty());
        e.admit_credit(21, miner, e.now()).unwrap();
        e.commit_route(21, miner, Path::Federation, 0x1d00ffff, e.now(), None)
            .unwrap();
        assert!(e
            .admit_credit(1, miner, e.now())
            .unwrap_err()
            .contains("split conflict"));
        e.close_worker(20);
        assert!(
            e.ingress.reserved[&(miner, None, Split::Fixed(3500))]
                .iter()
                .sum::<u128>()
                < fed + up
        );
        clock.advance_ms(10_000);
        assert!(e
            .open_worker(21, ip, miner, Split::Auto, None, 1, true)
            .is_some());
        assert!(e.ingress.reserved.is_empty());
        e.admit_credit(1, miner, e.now()).unwrap();
        let row = e
            .commit_route(1, miner, Path::Upstream, 0x1d00ffff, e.now(), None)
            .unwrap();
        assert_eq!(row.split, Split::Fixed(3500));
        assert_eq!(e.ingress.count, 1);
        assert!(e.admit_credit(21, miner, e.now()).is_err());
    }

    #[test]
    fn ipv6_open_rate_is_per_64_and_disk_budget_tracks_samples() {
        let mut e = test_engine(Clock::starting_at(20400 * DAY_MS), Default::default());
        for n in 1..=128 {
            assert!(e.allow_open(format!("2001:db8::{n:x}").parse().unwrap()));
        }
        assert!(!e.allow_open("2001:db8::ffff".parse().unwrap()));
        assert!(e.allow_open("2001:db8:0:1::1".parse().unwrap()));
        e.cfg.storage.min_free_mib = 2048;
        e.note_disk(Some((2048 << 20) + 1200));
        assert!(!e.ingress.limited(e.now(), 0));
        e.ingress.count += 1;
        assert!(e.ingress.limited(e.now(), 0));
        e.note_disk(Some(1 << 36));
        assert!(!e.ingress.limited(e.now(), 0));
        assert!(e.ingress.limited(e.now(), 1));
    }

    /// P-H11: On a single SV1 TCP connection (`sid`) authorizing multiple
    /// distinct miners, routing and reservations must follow the active /
    /// submitting miner rather than staying pinned to the first authorized
    /// worker's miner identity.
    #[test]
    fn p_h11_multi_miner_single_sv1_session_routes_by_submitting_miner() {
        let clock = Clock::starting_at(20400 * DAY_MS);
        let mut e = test_engine(clock, Default::default());
        let ip = "127.0.0.1".parse().unwrap();
        let miner_a = Key32([0xaa; 32]);
        let miner_b = Key32([0xbb; 32]);
        let split = Split::Fixed(5000);
        let sid = 42;

        // First authorize miner_a, then authorize miner_b on the same SV1 TCP session.
        e.open_worker(sid, ip, miner_a, split, None, 1, true)
            .unwrap();
        e.open_worker(sid, ip, miner_b, split, None, 1, true)
            .unwrap();

        // miner_b submits heavy Federation work while miner_a stays idle.
        let target = 0x1b3fffc0;
        for _ in 0..4 {
            e.admit_credit(sid, miner_b, e.now()).unwrap();
            e.commit_route(sid, miner_b, Path::Federation, target, e.now(), None)
                .unwrap();
        }

        // Next routing decision on `sid` must balance miner_b's Federation surplus
        // by choosing Upstream ([1, 0]), NOT miner_a's empty [0, 0] group.
        assert_eq!(e.route_preference(sid, 5000, [10; 2]), [1, 0]);
        e.reserve_sent(sid, Path::Upstream, 10);
        assert!(
            e.ingress.reserved.contains_key(&(miner_b, None, split)),
            "reservation must be recorded under submitting miner_b"
        );
        assert!(
            !e.ingress.reserved.contains_key(&(miner_a, None, split)),
            "idle first worker miner_a must not receive miner_b's reservation"
        );

        // If miner_a now submits Upstream work on the same connection, miner_b's
        // prior reservation is released cleanly (no leak/underflow) and routing
        // immediately tracks miner_a's Upstream surplus -> Federation ([0, 1]).
        e.admit_credit(sid, miner_a, e.now()).unwrap();
        e.commit_route(sid, miner_a, Path::Upstream, target, e.now(), None)
            .unwrap();
        assert!(
            e.ingress.reserved.is_empty(),
            "switching submitting miner must release prior miner's reservation"
        );
        assert_eq!(e.route_preference(sid, 5000, [10; 2]), [0, 1]);
        e.reserve_sent(sid, Path::Federation, 10);
        assert!(e.ingress.reserved.contains_key(&(miner_a, None, split)));

        // Closing the connection releases the active reservation cleanly.
        e.close_worker(sid);
        assert!(e.ingress.reserved.is_empty());
    }
}
