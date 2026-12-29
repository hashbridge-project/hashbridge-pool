//! What the hub stands to owe for upstream work, and when it stops taking more (B11,
//! amendment 62).
//!
//! Under arrangement 1 the hub owes its miners FPPS for every receipted upstream share,
//! whatever the pool pays the hub. A receipt is a debt from the moment it is signed, though its
//! day settles a day later, so the hub keeps count of the open work
//! (`upstream_open_work`, written with the receipts) and values it above what it will likely
//! cost. With `[upstream] max_unsettled_sats` set, no receipt is signed that would take the hub
//! past what it said it would owe, or past what its wallet can pay. The same goes for a pool
//! that pays less than it should: the hub stops when what it lost, or the share of its
//! miners' work the pool takes, passes a bound.
//!
//! A stop is an upstream outage routed to the federation at once (no solo jobs: their work
//! would be owed for too), so rule 10 reads it like any other. A miner whose shares meet the
//! pool's target far less often than chance allows is refused alone, and not rerouted.

use super::*;
use crate::chain::WalletBalances;
use crate::split::Split;
use crate::store::LuckRow;
use hubledger::fpps as hf;
use primitive_types::U512;
use std::net::IpAddr;

/// How often the wallet's balances are read again with no new block.
const WALLET_READ_MS: u64 = 60_000;
/// A balance older than this backs no new receipt.
const WALLET_STALE_MS: u64 = 600_000;
/// Settled days whose highest rate values the open work.
const RATE_DAYS: u64 = 7;
/// Percent of a limit at which the hub warns, and under which it must be to start again.
const WARN_PCT: u128 = 80;
/// The forwarding breaker: hours looked at, and pool shares expected in them before it judges.
const FORWARD_HOURS: u64 = 24;
const FORWARD_MIN_SHARES: u128 = 1_000;
/// Expected pool shares after which not one accepted is a fault by itself.
const FORWARD_NONE_SHARES: u128 = 32;
const FORWARD_ALERT_BPS: u64 = 9_500;
const FORWARD_STOP_BPS: u64 = 9_000;
/// Pool shares expected of a miner before its luck is judged, then counted anew.
const LUCK_WINDOW: u128 = 64;
const Q32: u128 = 1 << 32;
const HOUR: u64 = 3_600_000;
const TICK_MS: u64 = 1_000;
const REALIZED_READ_MS: u64 = 60_000;
/// Miners whose address is remembered.
const MAX_IPS: usize = 65_536;

/// The wallet as its driver last read it.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct WalletSeen {
    balances: Option<WalletBalances>,
    at_ms: u64,
    failed: bool,
}

/// An hour of the hub's work on the pool's jobs.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Hour {
    /// Work credited, in `share_weight` units, and the pool shares it should have given (Q32).
    credited: u128,
    expected_q32: u128,
    /// Work of the pool shares the pool accepted.
    accepted: u128,
}

#[derive(Debug, Default)]
pub(super) struct Exposure {
    open: HashMap<(u64, u32, Key32), u128>,
    /// `open` by day and terms version.
    totals: BTreeMap<(u64, u32), u128>,
    /// `(bits, reward)` of the last settled days.
    rates: Vec<(u32, u64)>,
    /// For a hub with no day settled ([`Engine::note_price`]): the newest upstream job's, any
    /// job's, for one that has issued no upstream job since it started, and that of the newest
    /// job on a template of the hub's own node, which says its fees. A pool's job that does not
    /// say them takes the place of the first two and never of the last.
    template: Option<(u32, u64)>,
    any_template: Option<(u32, u64)>,
    own_template: Option<(u32, u64)>,
    hours: BTreeMap<u64, Hour>,
    luck: HashMap<Key32, LuckRow>,
    suspended_ips: HashSet<String>,
    ips: HashMap<Key32, String>,
    /// Sats owed for settled days, and received from the pools, ever.
    realized: (u64, u64),
    realized_at: u64,
    /// Rows the batch being staged moved.
    dirty_open: BTreeSet<(u64, u32, Key32)>,
    dirty_hours: BTreeSet<u64>,
    dirty_luck: BTreeSet<Key32>,
    /// Federated blocks that paid the hub and are not split yet ([`Engine::set_undecided`]).
    pub(super) undecided: Vec<(u32, Key32, u64)>,
    /// Why arrangement 1 is stopped.
    stop: Option<String>,
    standing: Vec<String>,
    warned: bool,
    forward_alerted: bool,
    next_tick_ms: u64,
}

/// The rows of [`Exposure`] a batch moved, for its transaction.
#[derive(Default)]
pub(super) struct ExposureRows {
    pub open_work: Vec<(u64, u32, Key32, u128)>,
    pub forwarding: Vec<(u64, u128, u128)>,
    pub luck: Vec<LuckRow>,
}

/// `part` as a percentage of `whole` is over `pct`.
fn over(part: u128, whole: u128, pct: u128) -> bool {
    part.saturating_mul(100) > whole.saturating_mul(pct)
}

/// What a block at `height` pays its miner before fees.
fn subsidy(chain: &str, height: u32) -> u64 {
    let halvings = height / if chain == "regtest" { 150 } else { 210_000 };
    if halvings < 64 {
        50_0000_0000 >> halvings
    } else {
        0
    }
}

/// How often work at `credited` meets `pool`, Q32: at most always.
fn hit_rate_q32(credited: U256, pool: U256) -> u128 {
    if credited.is_zero() {
        return 0;
    }
    ((U512::from(pool) << 32) / U512::from(credited))
        .min(U512::from(Q32))
        .as_u128()
}

impl Engine {
    // ---- the wallet ----

    /// Whether the wallet's balances are due to be read again.
    pub fn wallet_read_due(&self) -> bool {
        self.now().saturating_sub(self.wallet_seen.at_ms) >= WALLET_READ_MS
    }

    /// What the wallet's driver read that the wallet holds, less what the hub recorded that the
    /// wallet does not show yet.
    pub fn note_wallet(&mut self, b: WalletBalances) {
        self.wallet_seen = WalletSeen {
            balances: Some(b),
            at_ms: self.now(),
            failed: false,
        };
        self.metrics.wallet_spendable_sats = b.spendable;
        self.metrics.wallet_total_sats = b.total;
        self.exposure.next_tick_ms = 0;
    }

    /// The wallet was read, and holds what it held.
    pub fn wallet_current(&mut self) {
        self.wallet_seen.at_ms = self.now();
        self.wallet_seen.failed = false;
    }

    pub fn wallet_unread(&mut self) {
        self.wallet_seen.failed = true;
    }

    /// The hub signed away `sats`, which the balances last read still count.
    pub(crate) fn wallet_paid(&mut self, sats: u64) {
        if let Some(b) = self.wallet_seen.balances.as_mut() {
            b.spendable = b.spendable.saturating_sub(sats);
            b.total = b.total.saturating_sub(sats);
        }
        self.exposure.next_tick_ms = 0;
    }

    /// Record a sweep built while `owed` was held back ([`Engine::sweep_reserve_sats`]), which
    /// takes `takes` sats from the wallet, its fee with them: as `raw`, signed, or with `psbt` for
    /// the external signer. From here on no work is credited against what it takes, whether or
    /// not it has left yet. Not recorded, it must not be sent; nor is it if more is owed by now.
    #[must_use]
    pub fn record_sweep(
        &mut self,
        txid: &Key32,
        raw: &[u8],
        psbt: bool,
        owed: u64,
        takes: u64,
        meta: CandidateMeta,
    ) -> bool {
        if self.sweep_reserve_sats() > owed {
            return false;
        }
        let written = if psbt {
            self.record_psbt(txid, "sweep", txid, raw, meta)
        } else {
            self.record_wallet_tx(txid, raw, "sweep", Some(meta))
        };
        if written {
            self.wallet_paid(takes);
        }
        written
    }

    /// Record a fee bump that takes `more` sats than the transaction it replaces from a wallet that
    /// can spend `spendable`: as `raw`, signed, or with `psbt` for the external signer. One hold of
    /// the lock checks that a sweep's leaves what is owed, records it and takes `more` from what
    /// backs receipts, so that no receipt signed meanwhile counts on the same sats. A sweep can
    /// wait; a payment to miners is bumped all the same. Not recorded, it must not be sent.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn record_fee_bump(
        &mut self,
        origin: &Key32,
        kind: &str,
        txid: &Key32,
        raw: &[u8],
        psbt: bool,
        spendable: u64,
        more: u64,
        meta: CandidateMeta,
    ) -> bool {
        if kind == "sweep" && spendable < self.sweep_reserve_sats().saturating_add(more) {
            self.alert_once(format!(
                "sweep {}: its fee bump of {more} sats would take what the hub owes: not made",
                hubledger::btc::display_hex(&origin.0)
            ));
            return false;
        }
        let written = if psbt {
            self.record_psbt(txid, "bump", origin, raw, meta)
        } else {
            self.record_bump(origin, kind, txid, raw, meta)
        };
        if written {
            self.wallet_paid(more);
        }
        written
    }

    /// What the wallet can pay with, once it was read.
    pub fn wallet_spendable(&self) -> Option<u64> {
        self.wallet_seen.balances.map(|b| b.spendable)
    }

    /// What the wallet has for what the ledger owes. The hub credits a coinbase at 100
    /// confirmations; the balance last read may be from before that, and Bitcoin Core's wallet
    /// spends one at 101 besides. One credited that the balance does not count yet, still in the
    /// wallet's total, counts here, or `/health` would call the hub short after each reward. It
    /// backs nothing: what the hub may owe goes by what the wallet can spend now
    /// ([`Self::funds_problem`]).
    fn wallet_cover(&self) -> Option<u64> {
        let b = self.wallet_seen.balances?;
        let Some(to) = b.coinbases_to else {
            return Some(b.spendable);
        };
        let credited: u64 = self
            .state
            .window_payouts
            .iter()
            .rev()
            .take(64)
            .filter(|w| w.height > to)
            .fold(0, |n, w| n.saturating_add(w.total_sats));
        Some(b.spendable.saturating_add(credited).min(b.total))
    }

    /// What the wallet can spend, or can from the next block, of rewards the hub has not split
    /// between its miners yet: the ledger does not owe them, and they are not the hub's.
    pub(super) fn undecided_sats(&self) -> u64 {
        let Some((tip, _)) = self.tip else {
            return 0;
        };
        let maturity = self.cfg.wallet.coinbase_maturity;
        let matured = |height: u32| tip.saturating_add(1) >= height.saturating_add(maturity);
        let own = self
            .state
            .standalone_blocks
            .iter()
            .filter(|b| b.path == Path::Federation && !b.paid && matured(b.height))
            .map(|b| b.value);
        let federated = self
            .exposure
            .undecided
            .iter()
            .filter(|(h, hash, _)| matured(*h) && !self.window_paid(hash) && !self.own_block(hash))
            .map(|(_, _, sats)| *sats);
        own.chain(federated).fold(0, u64::saturating_add)
    }

    // ---- the open work ----

    /// At start: the open work, the last rates, the breaker's day and the suspensions. A
    /// database from before schema 16 has its open work counted from its receipts, once.
    pub(super) fn load_exposure(&mut self) -> anyhow::Result<()> {
        if !self.store.open_work_counted()? {
            let rows = self.count_open_work()?;
            self.store.replace_open_work(&rows)?;
        }
        for (day, seq, npub, work) in self.store.open_work()? {
            self.exposure.open.insert((day, seq, npub), work);
            *self.exposure.totals.entry((day, seq)).or_default() += work;
        }
        self.exposure.undecided = self.store.fedwatch_undecided()?;
        for l in self.store.luck()? {
            if l.suspended_ms.is_some() {
                self.exposure.suspended_ips.extend(l.suspended_ip.clone());
            }
            self.exposure.luck.insert(l.npub, l);
        }
        let from = (self.now() / HOUR).saturating_sub(FORWARD_HOURS - 1);
        for (hour, credited, expected_q32) in self.store.forwarding(from)? {
            let h = self.exposure.hours.entry(hour).or_default();
            h.credited = credited;
            h.expected_q32 = expected_q32;
        }
        for (hour, target, n) in self.store.pool_shares_accepted(from * HOUR)? {
            self.exposure.hours.entry(hour).or_default().accepted +=
                share_weight(target) as u128 * n as u128;
        }
        self.load_rates()?;
        self.exposure.realized = self.store.upstream_realized()?;
        Ok(())
    }

    /// The receipted work of days not settled, from the receipts.
    fn count_open_work(&self) -> anyhow::Result<Vec<(u64, u32, Key32, u128)>> {
        let Some(first) = hf::first_day(&self.terms) else {
            return Ok(Vec::new());
        };
        let from = self.fpps.last_settled.map_or(first, |d| d + 1);
        let mut rows: BTreeMap<(u64, u32, Key32), u128> = BTreeMap::new();
        for day in from..=self.now() / DAY_MS {
            for (a, b) in self.terms_pieces(day) {
                let Some(seq) = self.terms_at(a).map(|v| v.terms.seq) else {
                    continue;
                };
                for (npub, target, n) in self.store.upstream_work(a, b)? {
                    *rows.entry((day, seq, npub)).or_default() +=
                        n as u128 * share_weight(target) as u128;
                }
            }
        }
        Ok(rows
            .into_iter()
            .map(|((d, s, n), w)| (d, s, n, w))
            .collect())
    }

    fn load_rates(&mut self) -> anyhow::Result<()> {
        let Some(last) = self.fpps.last_settled else {
            return Ok(());
        };
        self.exposure.rates = self
            .store
            .upstream_rates(last.saturating_sub(RATE_DAYS - 1), last)?
            .into_iter()
            .map(|(r, _)| (r.bits, r.reward_sats))
            .collect();
        Ok(())
    }

    /// Day `day` is settled: what it owed is in the ledger, and no longer open.
    pub(super) fn exposure_settled(&mut self, day: u64) {
        self.exposure.open.retain(|(d, _, _), _| *d > day);
        self.exposure.totals.retain(|(d, _), _| *d > day);
        if let Err(e) = self.load_rates() {
            tracing::warn!("reading the upstream rates: {e:#}");
        }
        self.read_realized();
    }

    /// A job went out: the difficulty and the reward open work is valued by until a day is
    /// settled. A job that does not say its reward (an SV1 pool's, the node's) is taken at its
    /// block's subsidy; the quarter more that [`Self::reserve_for`] adds stands for its fees.
    pub(super) fn note_price(&mut self, job: &Job) {
        let t = &job.template;
        // The hub's own tip: a pool's word for the height would be a word for the reward too.
        let height = self.tip.map_or(t.height, |(tip, _)| tip.saturating_add(1));
        let reward = match t.coinbase_value {
            0 => subsidy(&self.cfg.network.chain, height),
            v => v,
        };
        if t.bits == 0 || reward == 0 {
            return;
        }
        let price = Some((t.bits, reward));
        self.exposure.any_template = price;
        if t.coinbase_value > 0 {
            self.exposure.own_template = price;
        }
        if job.path == Path::Upstream && job.account.is_none() {
            self.exposure.template = price;
        }
    }

    /// What `work` under terms `seq` is taken to cost: at 5/4 of the last settled days' highest
    /// rate, or, before a day is settled, of the newest jobs' (the pool's, and the hub's own); or
    /// at the operator's own cap.
    /// `None` when there is nothing to value it by: work never costs nothing.
    fn reserve_for(&self, seq: u32, work: u128) -> Option<u64> {
        if work == 0 {
            return Some(0);
        }
        let cap = self
            .cfg
            .upstream
            .as_ref()
            .map_or(0, |u| u.reserve_rate_cap_sats_per_eh);
        if cap > 0 {
            // A unit of work is 2^48 / 0xffff / 2^16 hashes, just over 65,537.
            let hashes = U512::from(work) * U512::from(65_538u32);
            let v = hashes * U512::from(cap) / U512::from(1_000_000_000_000_000_000u64);
            return Some(v.min(U512::from(u64::MAX - 1)).as_u64() + 1);
        }
        let fee = self
            .terms
            .iter()
            .find(|v| v.terms.seq == seq)
            .map_or(0, |v| v.terms.pool_fee_bps());
        let x = &self.exposure;
        let most = x
            .rates
            .iter()
            .chain(
                x.template
                    .iter()
                    .chain(&x.any_template)
                    .chain(&x.own_template)
                    .filter(|_| x.rates.is_empty()),
            )
            .map(|(bits, reward)| hf::fpps_value(work, *bits, *reward, fee))
            .max()?;
        // Rounded up: the least work is still owed for.
        Some((most as u128 * 5).div_ceil(4).clamp(1, u64::MAX as u128) as u64)
    }

    /// The reserve for the open work, `more` added; `None` when it cannot be valued yet.
    fn reserve_with(&self, more: Option<(u64, u32, u128)>) -> Option<u64> {
        let mut sum = 0u64;
        let mut more = more;
        for ((day, seq), work) in &self.exposure.totals {
            let add = more
                .take_if(|(d, s, _)| (*d, *s) == (*day, *seq))
                .map_or(0, |m| m.2);
            sum = sum.saturating_add(self.reserve_for(*seq, work.saturating_add(add))?);
        }
        if let Some((_, seq, work)) = more {
            sum = sum.saturating_add(self.reserve_for(seq, work)?);
        }
        Some(sum)
    }

    /// What the hub stands to owe for upstream work not settled yet; `None` with work open and
    /// nothing to value it by, as between a start and the first job after it.
    pub fn fpps_open_reserve_sats(&self) -> Option<u64> {
        self.reserve_with(None)
    }

    // ---- the limits ----

    /// The guardrails' configuration, when they are on.
    fn guardrails(&self) -> Option<&crate::config::UpstreamCfg> {
        self.cfg
            .upstream
            .as_ref()
            .filter(|u| u.max_unsettled_sats > 0)
    }

    /// Why `reserve` may not be owed: past `pct` percent of the cap, or of what the wallet has over
    /// what the ledger owes.
    fn funds_problem(&self, reserve: Option<u64>, pct: u128) -> Option<String> {
        let u = self.guardrails()?;
        let Some(reserve) = reserve else {
            return Some("no job since the start says what the open upstream work is worth".into());
        };
        let of = |what: String| {
            if pct < 100 {
                format!("over {pct}% of {what}")
            } else {
                what
            }
        };
        if over(reserve as u128, u.max_unsettled_sats as u128, pct) {
            return Some(format!(
                "unsettled upstream work reserves {reserve} sats, {}",
                of(format!("max_unsettled_sats ({})", u.max_unsettled_sats))
            ));
        }
        // Only what it can spend now: a reward still maturing, or credited and not the wallet's
        // to spend yet, pays nobody. One it can spend that is not split yet is its miners'.
        let Some(spendable) = self.wallet_spendable() else {
            return Some("the hub's wallet has not been read".into());
        };
        let undecided = self.undecided_sats();
        let spendable = spendable.saturating_sub(undecided);
        let age = self.now().saturating_sub(self.wallet_seen.at_ms);
        if age > WALLET_STALE_MS {
            return Some(format!(
                "the hub's wallet was last read {} minutes ago",
                age / 60_000
            ));
        }
        let owed = self.total_owed_sats();
        let need = reserve as u128 + owed as u128 + u.fee_reserve_sats as u128;
        if over(need, spendable as u128, pct) {
            return Some(format!(
                "the hub owes {owed} sats, reserves {reserve} for unsettled upstream work and {} \
                 for fees, {}",
                u.fee_reserve_sats,
                of(match undecided {
                    0 => format!("the {spendable} sats its wallet can spend"),
                    n => format!(
                        "the {spendable} sats its wallet can spend beside {n} of blocks not split yet"
                    ),
                })
            ));
        }
        None
    }

    /// Why the hub's losses to its pools stop it.
    fn shortfall_problem(&self) -> Option<String> {
        let u = self.guardrails()?;
        let max = match u.max_realized_shortfall_sats {
            0 => u.max_unsettled_sats,
            n => n,
        };
        let (owed, received) = self.exposure.realized;
        let short = owed.saturating_sub(received);
        (short > max).then(|| {
            format!(
                "the hub owed {owed} sats for settled upstream days and its pools paid {received}: \
                 {short} short, over max_realized_shortfall_sats ({max})"
            )
        })
    }

    /// Of the work credited on pool jobs in the last 24 h, the part the pools accepted (bps),
    /// and the pool shares it should have given. Shares with no answer yet are neither accepted
    /// nor expected: they and their work are left out until the pool answers, or
    /// `share_ack_timeout_secs` makes them unconfirmed, which counts against it.
    fn forwarding(&self) -> (u64, u128, bool) {
        let mut sum = Hour::default();
        for h in self.exposure.hours.values() {
            sum.credited += h.credited;
            sum.expected_q32 += h.expected_q32;
            sum.accepted += h.accepted;
        }
        let waiting: u128 = self
            .sv2
            .pending
            .values()
            .map(|r| share_weight(r.target) as u128)
            .sum();
        let expected = (sum.expected_q32 / Q32).saturating_sub(self.sv2.pending.len() as u128);
        let bps = match sum.credited.saturating_sub(waiting) {
            0 => 10_000,
            answered => {
                (sum.accepted.saturating_mul(10_000) / answered).min(u64::MAX as u128) as u64
            }
        };
        (bps, expected, sum.accepted == 0)
    }

    /// Why the pool's own part stops the hub; `least` is the ratio it must hold.
    fn forwarding_problem(&self, least: u64) -> Option<String> {
        let (bps, expected, none) = self.forwarding();
        if none && expected >= FORWARD_NONE_SHARES {
            return Some(format!(
                "the pool accepted none of about {expected} shares in 24 h"
            ));
        }
        (expected >= FORWARD_MIN_SHARES && bps < least).then(|| {
            format!(
                "the pool accepted {}.{:02}% of the upstream work credited in 24 h, under {}%",
                bps / 100,
                bps % 100,
                least / 100
            )
        })
    }

    // ---- shares ----

    /// Whether arrangement 1 is offered: the hub's own pool account, paid on as FPPS.
    pub fn operator_fpps(&self) -> bool {
        self.cfg.operator_fpps()
    }

    /// Why a worker may not mine the hub's own upstream path, or `None`: asked when it
    /// authorizes with no pool account of its own, for a split that has upstream work.
    pub fn operator_refusal(&mut self, npub: &Key32, ip: IpAddr, split: Split) -> Option<String> {
        self.cfg.upstream.as_ref()?;
        if self.split_bps(split) == 0 {
            return None;
        }
        if !self.operator_fpps() {
            return Some(
                "this hub offers upstream mining only to your own pool account: put \
                 upstream=<pool account> in the password, or split=0 on a split port"
                    .into(),
            );
        }
        let ip = crate::accounts::client_key(ip).to_string();
        let refused = self.exposure.suspended_ips.contains(&ip) || self.suspended(npub);
        if self.exposure.ips.len() < MAX_IPS || self.exposure.ips.contains_key(npub) {
            self.exposure.ips.insert(*npub, ip);
        }
        refused.then(|| {
            "upstream mining is suspended for this miner or address: its shares met the pool's \
             target far less often than its work should; ask the hub's operator"
                .into()
        })
    }

    fn suspended(&self, npub: &Key32) -> bool {
        let x = &self.exposure;
        x.luck.get(npub).is_some_and(|l| l.suspended_ms.is_some())
            || (!x.suspended_ips.is_empty()
                && x.ips
                    .get(npub)
                    .is_some_and(|ip| x.suspended_ips.contains(ip)))
    }

    /// Before a receipt on the hub's own upstream path is signed: whether the hub may owe for
    /// `weight` more. A refusal for the hub's sake stops the path.
    pub(super) fn admit_upstream(
        &mut self,
        job: &Job,
        npub: &Key32,
        weight: u64,
    ) -> Result<(), SubmitError> {
        if self.cfg.upstream.is_none() {
            return Ok(());
        }
        if !self.operator_fpps() {
            return Err(SubmitError::Invalid(
                "this hub offers upstream mining only to miners' own pool accounts".into(),
            ));
        }
        if self.suspended(npub) {
            return Err(SubmitError::Invalid(
                "upstream mining is suspended for this miner".into(),
            ));
        }
        self.note_price(job);
        if self.guardrails().is_none() {
            return Ok(());
        }
        if self.exposure.stop.is_some() {
            return Err(SubmitError::Stale);
        }
        let now = self.now();
        let Some(seq) = self.terms_at(now).map(|v| v.terms.seq) else {
            return Ok(());
        };
        let reserve = self.reserve_with(Some((now / DAY_MS, seq, weight as u128)));
        if let Some(why) = self.funds_problem(reserve, 100) {
            self.exposure_stop(why);
            return Err(SubmitError::Stale);
        }
        Ok(())
    }

    /// A receipt on the hub's own upstream path was signed: count what it opened, and on a
    /// pool's job (`pool_target`) what the pool should see of it.
    pub(super) fn count_upstream(
        &mut self,
        npub: &Key32,
        compact: u32,
        hash: &Hash32,
        pool_target: Option<U256>,
        now: u64,
    ) {
        let weight = share_weight(compact) as u128;
        let guarded = self.guardrails().is_some();
        if let Some(seq) = self.terms_at(now).map(|v| v.terms.seq) {
            let day = now / DAY_MS;
            let x = &mut self.exposure;
            *x.open.entry((day, seq, *npub)).or_default() += weight;
            *x.totals.entry((day, seq)).or_default() += weight;
            x.dirty_open.insert((day, seq, *npub));
        }
        let Some(pool) = pool_target else {
            return;
        };
        let rate = hit_rate_q32(from_compact(compact), pool);
        let x = &mut self.exposure;
        let h = x.hours.entry(now / HOUR).or_default();
        h.credited += weight;
        h.expected_q32 += rate;
        x.dirty_hours.insert(now / HOUR);

        let l = x.luck.entry(*npub).or_insert_with(|| LuckRow {
            npub: *npub,
            expected_q32: 0,
            hits: 0,
            since_ms: now,
            suspended_ms: None,
            suspended_ip: None,
        });
        l.expected_q32 += rate;
        l.hits += meets(hash, pool) as u64;
        x.dirty_luck.insert(*npub);
        if l.expected_q32 < LUCK_WINDOW * Q32 {
            return;
        }
        let (expected, hits) = (l.expected_q32 / Q32, l.hits);
        if hits as u128 * 4 * Q32 >= l.expected_q32 {
            // Judged, and counted anew: a long honest past hides nothing later.
            (l.expected_q32, l.hits, l.since_ms) = (0, 0, now);
            return;
        }
        if guarded {
            let ip = x.ips.get(npub).cloned();
            l.suspended_ms = Some(now);
            l.suspended_ip = ip.clone();
            x.suspended_ips.extend(ip);
            self.metrics.upstream_suspensions += 1;
            self.alert(format!(
                "miner {} is suspended from the upstream path: {hits} of its shares met the pool's \
                 target where about {expected} should have; if that is explained, stop the hub and \
                 run `hb-hub upstream-reset --miner {}`",
                npub.short(),
                npub.hex()
            ));
        } else {
            (l.expected_q32, l.hits, l.since_ms) = (0, 0, now);
            self.alert(format!(
                "miner {}: {hits} of its upstream shares met the pool's target where about \
                 {expected} should have",
                npub.short()
            ));
        }
    }

    /// What the batch moved, for its transaction.
    pub(super) fn take_exposure_rows(&mut self) -> ExposureRows {
        let x = &mut self.exposure;
        ExposureRows {
            open_work: std::mem::take(&mut x.dirty_open)
                .into_iter()
                .filter_map(|k| Some((k.0, k.1, k.2, *x.open.get(&k)?)))
                .collect(),
            forwarding: std::mem::take(&mut x.dirty_hours)
                .into_iter()
                .filter_map(|k| x.hours.get(&k).map(|h| (k, h.credited, h.expected_q32)))
                .collect(),
            luck: std::mem::take(&mut x.dirty_luck)
                .into_iter()
                .filter_map(|k| x.luck.get(&k).cloned())
                .collect(),
        }
    }

    /// The pool accepted a share of the hub's, queued at `created_ms`.
    pub(super) fn count_pool_accepted(&mut self, target: u32, created_ms: u64) {
        // An hour whose work is not counted (left behind, or from before the count started over)
        // has nothing to hold it to.
        if let Some(h) = self.exposure.hours.get_mut(&(created_ms / HOUR)) {
            h.accepted += share_weight(target) as u128;
        }
    }

    // ---- stopping and starting ----

    /// Whether arrangement 1 is stopped: the pool taking jobs does not end its outage.
    pub(super) fn exposure_stopped(&self) -> bool {
        self.exposure.stop.is_some()
    }

    fn exposure_stop(&mut self, why: String) {
        if self.exposure.stop.is_some() {
            return;
        }
        // At a start the wallet is read within a poll or two: nothing to raise.
        let quiet = self.wallet_seen.balances.is_none()
            && self.now().saturating_sub(self.started_ms) < WALLET_STALE_MS;
        self.exposure.stop = Some(why.clone());
        self.metrics.upstream_exposure_stops += 1;
        self.upstream_outage_routed(&format!("exposure: {why}"));
        if quiet {
            tracing::info!("upstream work waits: {why}");
        } else {
            self.alert(format!(
                "upstream work stopped, its miners mine the federation: {why}"
            ));
        }
    }

    fn read_realized(&mut self) {
        self.exposure.realized_at = self.now();
        match self.store.upstream_realized() {
            Ok(r) => self.exposure.realized = r,
            Err(e) => tracing::warn!("reading what the pools paid: {e:#}"),
        }
    }

    /// Once a second: judge the pool, the hub's losses and its funds; stop, start again, and
    /// say what stands.
    pub(super) fn exposure_tick(&mut self) {
        let now = self.now();
        if now < self.exposure.next_tick_ms || self.storage_error.is_some() {
            return;
        }
        self.exposure.next_tick_ms = now + TICK_MS;
        let mut standing = Vec::new();
        if self.cfg.upstream.is_some() && self.operator_fpps() {
            let oldest = (now / HOUR).saturating_sub(FORWARD_HOURS - 1);
            self.exposure.hours.retain(|h, _| *h >= oldest);
            if now.saturating_sub(self.exposure.realized_at) >= REALIZED_READ_MS {
                self.read_realized();
            }
            self.judge_exposure(&mut standing);
        }
        // Whatever the paths: the ledger's debts are the wallet's to pay.
        if let Some(spendable) = self.wallet_cover() {
            let reserve = self.fpps_open_reserve_sats().unwrap_or(0);
            if self.total_owed_sats().saturating_add(reserve) > spendable {
                standing.push(format!(
                    "the wallet is underfunded: the hub owes {} sats and reserves {reserve} for \
                     unsettled upstream work, and can spend {spendable}",
                    self.total_owed_sats(),
                ));
            }
        }
        self.exposure.standing = standing;
    }

    fn judge_exposure(&mut self, standing: &mut Vec<String>) {
        let stopped = self.exposure.stop.is_some();
        // Stopped, it starts again only well inside what stopped it.
        let (pct, least) = if stopped {
            (WARN_PCT, FORWARD_ALERT_BPS)
        } else {
            (100, FORWARD_STOP_BPS)
        };
        // Not valued yet: no share is taken before the job that will, so there is nothing to
        // judge until then.
        let Some(reserve) = self.fpps_open_reserve_sats() else {
            if let Some(why) = &self.exposure.stop {
                standing.push(format!("upstream work is stopped: {why}"));
            }
            return;
        };
        let reserve = Some(reserve);
        let guarded = self.guardrails().is_some();
        let why = self
            .funds_problem(reserve, pct)
            .or_else(|| self.shortfall_problem())
            .or_else(|| self.forwarding_problem(least).filter(|_| guarded));
        match why {
            Some(why) => {
                self.exposure_stop(why.clone());
                standing.push(format!("upstream work is stopped: {why}"));
            }
            None if stopped => {
                self.exposure.stop = None;
                tracing::info!("upstream work starts again with the pool's next job");
                // The pool's next job ends the outage.
                self.sv2.redeclare = true;
                self.sv2.next_ms = 0;
            }
            None => {}
        }
        if self.exposure.stop.is_none() {
            let near = self.funds_problem(reserve, WARN_PCT);
            if let (Some(why), false) = (&near, self.exposure.warned) {
                self.alert(format!("upstream work is close to its limit: {why}"));
            }
            self.exposure.warned = near.is_some();
            standing.extend(near.map(|why| format!("upstream work is close to its limit: {why}")));
        }
        let low = self.forwarding_problem(FORWARD_ALERT_BPS);
        if let (Some(why), false) = (&low, self.exposure.forward_alerted) {
            self.alert(why.clone());
        }
        self.exposure.forward_alerted = low.is_some();
    }

    // ---- what it shows ----

    /// `/health` alerts true for as long as they stand.
    pub(super) fn exposure_alerts(&self) -> Vec<&str> {
        self.exposure.standing.iter().map(|s| s.as_str()).collect()
    }

    /// `/hub`'s `upstream.exposure`.
    pub(super) fn exposure_json(&self) -> Value {
        let u = self.guardrails();
        json!({
            "operator_fpps": self.operator_fpps(),
            "open_reserve_sats": self.fpps_open_reserve_sats(),
            "max_unsettled_sats": u.map(|u| u.max_unsettled_sats),
            "stopped": self.exposure.stop,
        })
    }

    pub(super) fn exposure_metrics(&self) -> String {
        let (bps, expected, _) = self.forwarding();
        let (owed, received) = self.exposure.realized;
        format!(
            "# TYPE hb_fpps_open_reserve_sats gauge\nhb_fpps_open_reserve_sats {}\n\
             # TYPE hb_fpps_realized_shortfall_sats gauge\nhb_fpps_realized_shortfall_sats {}\n\
             # TYPE hb_upstream_forwarded_bps gauge\nhb_upstream_forwarded_bps {bps}\n\
             # TYPE hb_upstream_expected_pool_shares gauge\nhb_upstream_expected_pool_shares {expected}\n\
             # TYPE hb_upstream_exposure_stopped gauge\nhb_upstream_exposure_stopped {}\n\
             # TYPE hb_upstream_exposure_stops_total counter\nhb_upstream_exposure_stops_total {}\n\
             # TYPE hb_upstream_suspensions_total counter\nhb_upstream_suspensions_total {}\n",
            self.fpps_open_reserve_sats().unwrap_or(0),
            owed.saturating_sub(received),
            self.exposure.stop.is_some() as u8,
            self.metrics.upstream_exposure_stops,
            self.metrics.upstream_suspensions,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{grind_share, upstream_job_at};
    use super::*;
    use crate::state::EntryKind;

    const MINER: Key32 = Key32([0xa1; 32]);
    const OTHER: Key32 = Key32([0xa2; 32]);
    const RICH: WalletBalances = WalletBalances {
        total: u64::MAX / 4,
        spendable: u64::MAX / 4,
        coinbases_to: None,
    };

    /// The shares' target and the pool's: difficulty 2^-14, four units of work.
    const EASY: u32 = 0x1e3f_ffff;

    fn engine() -> (Engine, Job) {
        engine_at(Clock::starting_at(20_400 * DAY_MS + 3_600_000), 0x1d00_ffff)
    }

    /// An engine whose pool job has `bits`, and takes shares at [`EASY`].
    fn engine_at(clock: Clock, bits: u32) -> (Engine, Job) {
        let (mut e, mut job) = upstream_job_at(clock);
        job.template.bits = bits;
        let s = job.sv2.as_mut().unwrap();
        (s.pool_bits, s.pool_target) = (EASY, from_compact(EASY));
        e.jobs.insert(job.job_id, Arc::new(job.clone()));
        e.note_price(&job);
        (e, job)
    }

    fn share(job: &Job, n: u8, block: bool) -> SubmitParams {
        grind_share(job, n, from_compact(EASY), block)
    }

    fn guard(e: &mut Engine, max: u64) {
        let u = e.cfg.upstream.as_mut().unwrap();
        u.max_unsettled_sats = max;
        u.fee_reserve_sats = 0;
    }

    fn submit(e: &mut Engine, job: &Job, n: u8) -> Result<(), SubmitError> {
        e.submit(MINER, "rig", &share(job, n, false)).map(|_| ())
    }

    /// A merge's fee is the hub's own to pay: not while nobody has read what the wallet can
    /// spend, and not from what is owed.
    #[test]
    fn coins_are_not_merged_before_the_balance_is_read() {
        let (mut e, _) = engine();
        let short = |e: &Engine, fees| crate::wallet::merge_takes_what_is_owed(e, fees);
        assert_eq!(e.wallet_spendable(), None);
        let why = short(&e, 0).expect("refused").to_string();
        assert!(why.contains("has not been read"), "{why}");
        let owed = e.sweep_reserve_sats();
        e.note_wallet(WalletBalances {
            total: owed + 1_000,
            spendable: owed + 1_000,
            coinbases_to: None,
        });
        assert!(short(&e, 1_000).is_none());
        assert!(short(&e, 1_001).is_some());
    }

    fn owe(e: &mut Engine, sats: i64) {
        e.state.push_entries([crate::state::LedgerEntry {
            npub: MINER,
            path: Path::Upstream,
            kind: EntryKind::Credit,
            sats,
            block_hash: None,
            snapshot_seq: None,
            txid: None,
            created_ms: 0,
            period_day: Some(1),
        }]);
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    /// What `n` of the tests' shares reserve, at the job's own template.
    fn cost(e: &mut Engine, job: &Job, n: u128) -> u64 {
        e.exposure.template = Some((job.template.bits, job.template.coinbase_value));
        let seq = e.terms.last().unwrap().terms.seq;
        e.reserve_for(seq, n * share_weight(EASY) as u128).unwrap()
    }

    #[test]
    fn b11_no_receipt_is_signed_past_max_unsettled_sats() {
        let (mut e, job) = engine();
        let two = cost(&mut e, &job, 2);
        assert!(two > 1_000, "{two}");
        guard(&mut e, two);
        e.note_wallet(RICH);
        let receipts = e.metrics.receipts_issued;
        submit(&mut e, &job, 1).unwrap();
        submit(&mut e, &job, 2).unwrap();
        assert_eq!(e.fpps_open_reserve_sats(), Some(two));
        assert!(e.sv2.outage.is_none());

        assert_eq!(submit(&mut e, &job, 3), Err(SubmitError::Stale));
        assert_eq!(e.metrics.receipts_issued, receipts + 2);
        assert_eq!(e.fpps_open_reserve_sats(), Some(two));
        // An outage like any other to rule 10, and routed at once: solo work is owed for too.
        assert!(e.upstream_routes_federation());
        let rows = e.store.outages(0, u64::MAX).unwrap();
        let row = rows.last().unwrap();
        assert!(row.reason.starts_with("exposure: "), "{}", row.reason);
        assert_eq!(row.routed_ms, Some(row.start_ms));
        // The pool still takes jobs, which does not end it.
        e.upstream_took_job();
        assert!(e.sv2.outage.is_some());
        e.exposure.next_tick_ms = 0;
        e.exposure_tick();
        assert!(
            e.health_body()["alerts"]
                .to_string()
                .contains("upstream work is stopped"),
            "{}",
            e.health_body()
        );

        // At 100% of the cap it stays stopped; well inside it, the next job ends the outage.
        guard(&mut e, two + 1);
        e.exposure.next_tick_ms = 0;
        e.exposure_tick();
        assert!(e.exposure_stopped());
        guard(&mut e, two * 2);
        e.exposure.next_tick_ms = 0;
        e.exposure_tick();
        assert!(!e.exposure_stopped());
        assert!(e.sv2.outage.is_some());
        e.upstream_took_job();
        assert!(e.sv2.outage.is_none());
        submit(&mut e, &job, 3).unwrap();
    }

    #[test]
    fn b11_a_refused_share_that_is_a_block_is_still_submitted() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let (mut e, job) = engine_at(clock, EASY);
        guard(&mut e, 1);
        e.note_wallet(RICH);
        e.enable_async_block_submit();
        let r = e.submit(MINER, "rig", &share(&job, 1, true)).map(|_| ());
        assert_eq!(r, Err(SubmitError::Stale));
        assert_eq!(e.store.queued_block_count().unwrap(), 1);
        assert_eq!(e.fpps_open_reserve_sats(), Some(0));
    }

    #[test]
    fn b11_the_wallet_must_cover_what_is_owed_and_reserved() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let (mut e, job) = engine_at(clock.clone(), 0x1d00_ffff);
        let v = cost(&mut e, &job, 1);
        guard(&mut e, u64::MAX / 8);
        // Not read yet: nothing is signed.
        assert_eq!(submit(&mut e, &job, 1), Err(SubmitError::Stale));
        let holds = |e: &mut Engine, sats| {
            e.note_wallet(WalletBalances {
                total: sats,
                spendable: sats,
                coinbases_to: None,
            });
            e.exposure_tick();
        };
        owe(&mut e, v as i64);
        holds(&mut e, v * 10);
        assert!(!e.exposure_stopped());
        submit(&mut e, &job, 1).unwrap();
        // Owed one, reserved one: a second reserved is a sat too much.
        let two = cost(&mut e, &job, 2);
        holds(&mut e, v + two - 1);
        assert_eq!(submit(&mut e, &job, 2), Err(SubmitError::Stale));
        holds(&mut e, v * 10);
        submit(&mut e, &job, 2).unwrap();
        // A payment signed is out of the wallet before the wallet is read again.
        e.wallet_paid(v * 7);
        assert_eq!(submit(&mut e, &job, 3), Err(SubmitError::Stale));
        holds(&mut e, v * 10);
        assert!(!e.exposure_stopped());
        // Ten minutes unread, it stops by itself.
        clock.advance_ms(WALLET_STALE_MS as i64 + 1);
        e.exposure_tick();
        assert!(e.exposure_stopped());
        assert!(e.exposure.stop.as_ref().unwrap().contains("minutes ago"));
        // And what the ledger owes over the wallet is said, guardrails or not.
        guard(&mut e, 0);
        holds(&mut e, 5);
        assert!(!e.exposure_stopped());
        assert!(e.health_body()["alerts"]
            .to_string()
            .contains("underfunded"));
        assert!(e.metrics_text().contains("hb_wallet_spendable_sats 5\n"));
    }

    /// A reward the hub has credited that the wallet's last balance does not count as spendable
    /// yet is no shortfall; one the wallet does not hold is, and one it counts is not counted
    /// twice.
    #[test]
    fn b11_a_reward_the_wallet_spends_a_block_later_is_no_shortfall() {
        let (mut e, _) = engine();
        owe(&mut e, 4_000);
        let paid = |height| crate::state::WindowPayoutRow {
            block_hash: Key32([height as u8; 32]),
            height,
            total_sats: 5_000,
            donation_sats: 0,
            received_ms: 0,
            shares: Vec::new(),
        };
        e.state.window_payouts.push(paid(50));
        let short = |e: &mut Engine, to: u32, total, spendable| {
            e.note_wallet(WalletBalances {
                total,
                spendable,
                coinbases_to: Some(to),
            });
            e.exposure_tick();
            e.exposure
                .standing
                .iter()
                .any(|a| a.contains("underfunded"))
        };
        assert!(!short(&mut e, 49, 5_010, 10));
        assert!(short(&mut e, 49, 10, 10), "not in the wallet");
        assert!(short(&mut e, 50, 5_010, 10), "already counted");
        assert!(!short(&mut e, 50, 5_010, 5_010));
    }

    #[test]
    fn b11_open_work_survives_a_restart_and_an_older_database_is_counted_once() {
        let (mut e, job) = engine();
        for n in 1..=3 {
            submit(&mut e, &job, n).unwrap();
        }
        let reserve = e.fpps_open_reserve_sats();
        let rows = e.store.open_work().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].2, MINER);
        assert_eq!(e.count_open_work().unwrap(), rows);
        let hours = e.exposure.hours.clone();
        assert_eq!(
            hours.values().map(|h| h.expected_q32).sum::<u128>(),
            3 * Q32
        );

        let template = e.exposure.template;
        e.exposure = Exposure::default();
        e.load_exposure().unwrap();
        e.exposure.template = template;
        assert_eq!(e.fpps_open_reserve_sats(), reserve);
        assert_eq!(e.exposure.hours, hours);
        assert_eq!(e.exposure.luck[&MINER].expected_q32, 3 * Q32);

        // Settled, it is the ledger's.
        let day = e.now() / DAY_MS;
        e.exposure_settled(day);
        assert_eq!(e.fpps_open_reserve_sats(), Some(0));
    }

    #[test]
    fn b11_open_work_is_valued_at_the_highest_recent_rate_or_the_operators_cap() {
        let (mut e, _) = engine();
        let seq = e.terms.last().unwrap().terms.seq;
        let work = 1u128 << 40;
        e.exposure.rates = vec![
            (0x1d00_ffff, 1_000),
            (0x1d00_ffff, 4_000),
            (0x1c7f_ffff, 4_000),
        ];
        let most = hf::fpps_value(work, 0x1d00_ffff, 4_000, 0);
        assert_eq!(e.reserve_for(seq, work), Some((most * 5).div_ceil(4)));
        // 2^48 / 0xffff hashes are difficulty 1: at 1 EH that is 2^40 units and about 72 PH.
        e.cfg
            .upstream
            .as_mut()
            .unwrap()
            .reserve_rate_cap_sats_per_eh = 1_000_000;
        let v = e.reserve_for(seq, work).unwrap();
        assert!((72_057..=72_070).contains(&v), "{v}");
    }

    #[test]
    fn b11_a_pool_that_takes_too_little_of_the_work_stops_the_path() {
        let credited = 0x1d00_ffff;
        let run = |shares: u64, accepted: u64| {
            let (mut e, _) = engine();
            guard(&mut e, u64::MAX / 8);
            e.note_wallet(RICH);
            let now = e.now();
            for _ in 0..shares {
                e.count_upstream(
                    &MINER,
                    credited,
                    &[0; 32],
                    Some(from_compact(credited)),
                    now,
                );
            }
            for _ in 0..accepted {
                e.count_pool_accepted(credited, now);
            }
            e.exposure.next_tick_ms = 0;
            e.exposure_tick();
            let low = e.alerts.iter().any(|a| a.contains("the pool accepted"));
            (e.exposure_stopped(), low)
        };
        assert_eq!(run(31, 0), (false, false));
        assert_eq!(run(32, 0), (true, true));
        assert_eq!(run(999, 700), (false, false));
        assert_eq!(run(1_000, 950), (false, false));
        assert_eq!(run(1_000, 949), (false, true));
        assert_eq!(run(1_000, 900), (false, true));
        assert_eq!(run(1_000, 899), (true, true));
    }

    /// Before a day is settled, on a pool whose jobs do not say what a block pays (an SV1 pool's,
    /// the node's), the open work is valued at the block's subsidy and a quarter; and with no job
    /// to go by at all, nothing is signed. Work is never taken to cost nothing.
    #[test]
    fn b11_open_work_costs_something_before_the_first_settled_day() {
        let (mut e, mut job) = engine();
        guard(&mut e, u64::MAX / 8);
        e.note_wallet(RICH);
        job.template.coinbase_value = 0;
        e.jobs.insert(job.job_id, Arc::new(job.clone()));
        assert!(e.exposure.rates.is_empty());
        (e.exposure.template, e.exposure.any_template) = (None, None);
        e.exposure.own_template = None;
        let seq = e.terms.last().unwrap().terms.seq;
        let work = share_weight(EASY) as u128;
        assert_eq!(e.reserve_for(seq, 0), Some(0));
        assert_eq!(e.reserve_for(seq, work), None);
        assert!(e.funds_problem(None, 100).is_some());

        e.note_price(&job);
        let height = e.tip.unwrap().0 + 1;
        let sats = subsidy(&e.cfg.network.chain, height);
        assert!(sats > 0);
        let fee = e.terms.last().unwrap().terms.pool_fee_bps();
        let due = hf::fpps_value(work, job.template.bits, sats, fee) as u128;
        assert_eq!(e.reserve_for(seq, work), Some((due * 5).div_ceil(4) as u64));

        // So that both limits hold from the first share on.
        let one = e.reserve_for(seq, work).unwrap();
        guard(&mut e, one);
        submit(&mut e, &job, 1).unwrap();
        assert_eq!(e.fpps_open_reserve_sats(), Some(one));
        assert_eq!(submit(&mut e, &job, 2), Err(SubmitError::Stale));
        assert!(e.exposure_stopped());

        // The least work rounds up; a job with no difficulty or no reward prices nothing.
        assert_eq!(e.reserve_for(seq, 1).map(|v| v > 0), Some(true));
        let before = e.exposure.template;
        job.template.bits = 0;
        e.note_price(&job);
        assert_eq!(e.exposure.template, before);
        assert_eq!(subsidy("regtest", 0), 50_0000_0000);
        assert_eq!(subsidy("regtest", 150), 25_0000_0000);
        assert_eq!(subsidy("mainnet", 840_000), 3_1250_0000);
        assert_eq!(subsidy("mainnet", u32::MAX), 0);
    }

    /// A restart finds the open work of a hub with no day settled, and no job yet: it keeps all
    /// it has from a sweep, and signs nothing it cannot value.
    #[test]
    fn b11_open_work_with_nothing_to_value_it_by_keeps_the_wallet_whole() {
        let (mut e, job) = engine();
        guard(&mut e, u64::MAX / 8);
        e.cfg.upstream.as_mut().unwrap().fee_reserve_sats = 7;
        e.note_wallet(RICH);
        owe(&mut e, 1_000);
        assert_eq!(e.sweep_reserve_sats(), 1_007);
        submit(&mut e, &job, 1).unwrap();
        submit(&mut e, &job, 2).unwrap();
        // What the miners will be owed is no money to spare, though no ledger entry says so yet.
        let open = e.fpps_open_reserve_sats().unwrap();
        assert!(open > 0);
        assert_eq!(e.sweep_reserve_sats(), 1_007 + open);
        (e.exposure.template, e.exposure.any_template) = (None, None);
        e.exposure.own_template = None;
        assert_eq!(e.fpps_open_reserve_sats(), None);
        assert!(e.sweep_reserve_sats() > RICH.spendable);
    }

    /// Shares the pool has not answered are not taken for accepted: neither they nor their work
    /// count until it does.
    #[test]
    fn b11_unanswered_shares_do_not_hold_the_forwarding_up() {
        let credited = 0x1d00_ffff;
        let (mut e, _) = engine();
        guard(&mut e, u64::MAX / 8);
        e.note_wallet(RICH);
        let now = e.now();
        let row = |n: u64| crate::state::PoolShareRow {
            share_hash: Key32([n as u8; 32]),
            job_id: 1,
            pool_job_id: 1,
            channel_id: 1,
            target: credited,
            seq: None,
            verdict: crate::state::PoolVerdict::Pending,
            code: None,
            ack_seq: None,
            block: false,
            created_ms: now,
            updated_ms: now,
            pool: None,
        };
        // 1,000 answered, 899 of them accepted, and 500 with no answer.
        for _ in 0..1_500 {
            let pool = Some(from_compact(credited));
            e.count_upstream(&MINER, credited, &[0; 32], pool, now);
        }
        for _ in 0..899 {
            e.count_pool_accepted(credited, now);
        }
        e.sv2.pending = (0..500).map(|n| (n, row(n))).collect();
        let (bps, expected, none) = e.forwarding();
        assert_eq!((bps, expected, none), (8_990, 1_000, false));
        e.exposure.next_tick_ms = 0;
        e.exposure_tick();
        assert!(e.exposure_stopped());
    }

    /// The shares accepted before `upstream-reset`, or before the hub counted the work, stand
    /// against no work that is counted: they are left out as it is.
    #[test]
    fn b11_shares_accepted_before_a_reset_do_not_count_after_it() {
        let (mut e, _) = engine();
        // The reset takes the time from the system's clock.
        let wall = hubledger::util::now_ms();
        let now = e.now();
        let accept = |e: &mut Engine, id: u8, at: u64| {
            e.store
                .put_pool_share(&crate::state::PoolShareRow {
                    share_hash: Key32([id; 32]),
                    job_id: 1,
                    pool_job_id: 1,
                    channel_id: 1,
                    target: EASY,
                    seq: None,
                    verdict: crate::state::PoolVerdict::Accepted,
                    code: None,
                    ack_seq: None,
                    block: false,
                    created_ms: at,
                    updated_ms: at,
                    pool: None,
                })
                .unwrap();
        };
        let credit = |e: &Engine, at: u64| {
            e.store
                .conn()
                .execute(
                    "INSERT OR REPLACE INTO upstream_forwarding (hour, credited, expected_q32)
                     VALUES (?1, '4', '4294967296')",
                    [(at / HOUR) as i64],
                )
                .unwrap();
        };
        let load = |e: &mut Engine| {
            e.exposure = Exposure::default();
            e.load_exposure().unwrap();
            e.exposure.hours.values().map(|h| h.accepted).sum::<u128>()
        };
        let one = share_weight(EASY) as u128;
        // An accepted share of an hour with no work counted has nothing to stand against.
        accept(&mut e, 1, now);
        accept(&mut e, 2, now - HOUR);
        credit(&e, now);
        assert_eq!(load(&mut e), one);

        let clock = Clock::starting_at(wall + 60_000);
        let (mut e, _) = engine_at(clock, 0x1d00_ffff);
        accept(&mut e, 1, wall - 1);
        credit(&e, wall);
        assert_eq!(load(&mut e), one);
        assert!(e.store.reset_upstream(None).unwrap());
        // The hour goes on after it, with new work of its own.
        credit(&e, wall);
        assert_eq!(load(&mut e), 0);
        accept(&mut e, 2, hubledger::util::now_ms() + 1_000);
        credit(&e, hubledger::util::now_ms() + 1_000);
        assert_eq!(load(&mut e), one);
    }

    /// What the hub may owe goes by what its wallet can spend: a reward credited to its miners
    /// that the wallet cannot spend yet backs no receipt, though `/health` calls it no shortfall.
    #[test]
    fn b11_a_reward_not_spendable_yet_backs_nothing() {
        let (mut e, job) = engine();
        guard(&mut e, u64::MAX / 8);
        e.state.window_payouts.push(crate::state::WindowPayoutRow {
            block_hash: Key32([50; 32]),
            height: 50,
            total_sats: RICH.spendable,
            donation_sats: 0,
            received_ms: 0,
            shares: Vec::new(),
        });
        e.note_wallet(WalletBalances {
            total: RICH.total,
            spendable: 10,
            coinbases_to: Some(49),
        });
        e.exposure_tick();
        assert!(!e
            .exposure
            .standing
            .iter()
            .any(|a| a.contains("underfunded")));
        assert_eq!(submit(&mut e, &job, 1), Err(SubmitError::Stale));
        assert!(e.exposure.stop.as_ref().unwrap().contains("10 sats"));
        e.note_wallet(RICH);
        e.exposure_tick();
        submit(&mut e, &job, 1).unwrap();
    }

    /// A matured reward the hub has not split yet is in the wallet and in nobody's account. It
    /// backs no receipt and no sweep takes it, after a restart with no node to ask too.
    #[test]
    fn b11_a_reward_not_split_yet_is_not_the_hubs() {
        let (mut e, job) = engine();
        guard(&mut e, u64::MAX / 8);
        let (tip, hash) = e.tip.unwrap();
        e.tip = Some((tip + 1_000, hash));
        e.note_wallet(RICH);
        let swept_before = e.sweep_reserve_sats();
        let maturity = e.cfg.wallet.coinbase_maturity;
        let matured = e.tip.unwrap().0 + 1 - maturity;
        // Still maturing, the wallet does not count it either.
        e.set_undecided(vec![(matured + 1, Key32([1; 32]), RICH.spendable)]);
        assert_eq!(e.undecided_sats(), 0);
        let block = (matured, Key32([2; 32]), RICH.spendable);
        e.set_undecided(vec![block]);
        assert_eq!(e.sweep_reserve_sats(), swept_before + RICH.spendable);
        let why = e.funds_problem(e.fpps_open_reserve_sats(), 100);
        assert!(why.is_none(), "no work is open: {why:?}");
        assert_eq!(submit(&mut e, &job, 1), Err(SubmitError::Stale));
        assert!(e.exposure.stop.as_ref().unwrap().contains("not split yet"));

        // A restart knows of it.
        e.exposure = Exposure::default();
        e.load_exposure().unwrap();
        assert_eq!(e.undecided_sats(), RICH.spendable);

        // Split, it is owed instead; and one of the hub's own is held the same way.
        e.state.window_payouts.push(crate::state::WindowPayoutRow {
            block_hash: block.1,
            height: matured,
            total_sats: RICH.spendable,
            donation_sats: 0,
            received_ms: 0,
            shares: Vec::new(),
        });
        assert_eq!(e.undecided_sats(), 0);
        let mut own = crate::state::StandaloneBlock {
            block_hash: Key32([3; 32]),
            height: matured,
            value: 77,
            snapshot_seq: 1,
            paid: false,
            path: Path::Federation,
        };
        e.state.standalone_blocks.push(own.clone());
        assert_eq!(e.undecided_sats(), 77);
        own.paid = true;
        e.state.standalone_blocks[0] = own.clone();
        assert_eq!(e.undecided_sats(), 0);
        // A solo block on the upstream path is the hub's own.
        (own.paid, own.path) = (false, Path::Upstream);
        e.state.standalone_blocks[0] = own;
        assert_eq!(e.undecided_sats(), 0);
    }

    #[test]
    fn b11_what_the_pools_did_not_pay_stops_the_path() {
        let (mut e, _) = engine();
        guard(&mut e, 1_000);
        e.note_wallet(RICH);
        let tick = |e: &mut Engine, realized| {
            e.exposure.realized = realized;
            e.exposure.realized_at = e.now();
            e.exposure.next_tick_ms = 0;
            e.exposure_tick();
            e.exposure_stopped()
        };
        assert!(!tick(&mut e, (5_000, 4_000)));
        assert!(tick(&mut e, (5_001, 4_000)));
        // Paying miners changes nothing of it; the pool paying does.
        owe(&mut e, -10);
        assert!(tick(&mut e, (5_001, 4_000)));
        assert!(!tick(&mut e, (5_001, 4_001)));
        e.cfg.upstream.as_mut().unwrap().max_realized_shortfall_sats = 10;
        assert!(tick(&mut e, (5_012, 5_001)));
    }

    #[test]
    fn b11_a_miner_whose_shares_miss_the_pools_target_is_suspended_alone() {
        let (mut e, job) = engine();
        guard(&mut e, u64::MAX / 8);
        e.note_wallet(RICH);
        assert_eq!(e.operator_refusal(&MINER, ip(1), Split::UPSTREAM), None);
        assert_eq!(e.operator_refusal(&OTHER, ip(2), Split::UPSTREAM), None);
        let now = e.now();
        let (credited, pool) = (0x1d00_ffff, from_compact(0x1d00_ffff) / 2);
        // One share in two should meet the pool's target. OTHER's do: judged, counted anew.
        for i in 0..128 {
            let hash = if i % 2 == 0 { [0; 32] } else { [0xff; 32] };
            e.count_upstream(&OTHER, credited, &hash, Some(pool), now);
        }
        assert_eq!(e.exposure.luck[&OTHER].expected_q32, 0);
        // 16 of an expected 64 is within what is let pass; 15 is not.
        for (hits, suspended) in [(16, false), (15, true)] {
            for i in 0..128 {
                assert!(!e.suspended(&MINER));
                let hash = if i < hits { [0; 32] } else { [0xff; 32] };
                e.count_upstream(&MINER, credited, &hash, Some(pool), now);
            }
            assert_eq!(e.suspended(&MINER), suspended, "{hits}");
        }
        assert!(e.alerts.iter().any(|a| a.contains("upstream-reset")));

        // Refused, with no outage for the others and nothing to route by.
        let r = submit(&mut e, &job, 1);
        assert!(
            matches!(&r, Err(SubmitError::Invalid(why)) if why.contains("suspended")),
            "{r:?}"
        );
        assert!(e.sv2.outage.is_none());
        let again =
            |e: &mut Engine, who, at, split| e.operator_refusal(who, ip(at), split).is_some();
        assert!(again(&mut e, &MINER, 9, Split::UPSTREAM));
        assert!(!again(&mut e, &MINER, 9, Split::FEDERATION));
        assert!(!again(&mut e, &OTHER, 2, Split::UPSTREAM));
        // Nor under another name from there.
        assert!(again(&mut e, &OTHER, 1, Split::Fixed(5_000)));

        // On disk with the next batch, and lifted by the operator.
        let _ = e.submit(Key32([7; 32]), "rig", &share(&job, 2, false));
        let kept = e.store.luck().unwrap();
        assert!(kept
            .iter()
            .any(|l| l.npub == MINER && l.suspended_ms.is_some()));
        assert!(e.store.reset_upstream(Some(&MINER)).unwrap());
        e.exposure = Exposure::default();
        e.load_exposure().unwrap();
        assert!(!again(&mut e, &MINER, 1, Split::UPSTREAM));
    }

    #[test]
    fn b11_without_arrangement_1_only_miners_own_accounts_mine_upstream() {
        let (mut e, job) = engine();
        let u = e.cfg.upstream.as_mut().unwrap();
        u.allow_operator_fpps = Some(false);
        u.allow_miner_accounts = true;
        let why = e.operator_refusal(&MINER, ip(1), Split::UPSTREAM).unwrap();
        assert!(why.contains("your own pool account"), "{why}");
        assert_eq!(e.operator_refusal(&MINER, ip(1), Split::FEDERATION), None);
        assert!(matches!(
            submit(&mut e, &job, 1),
            Err(SubmitError::Invalid(_))
        ));
        assert_eq!(e.store.open_work().unwrap(), vec![]);
    }

    /// A pool's SV1 job does not say its block's fees. It does not take the place of what the
    /// hub's own node said they are.
    #[test]
    fn b11_an_sv1_job_does_not_lower_the_price_the_hubs_own_template_gave() {
        let (mut e, mut job) = engine();
        guard(&mut e, u64::MAX / 8);
        assert!(e.exposure.rates.is_empty());
        let seq = e.terms.last().unwrap().terms.seq;
        let work = share_weight(EASY) as u128;
        let sats = subsidy(&e.cfg.network.chain, e.tip.unwrap().0 + 1);
        job.path = Path::Federation;
        job.template.coinbase_value = sats * 3;
        e.note_price(&job);
        let own = e.reserve_for(seq, work).unwrap();
        job.path = Path::Upstream;
        job.template.coinbase_value = 0;
        e.note_price(&job);
        assert_eq!(e.reserve_for(seq, work), Some(own));
        // A pool's job on easier work is worth more still, and counts.
        job.template.bits = EASY;
        e.note_price(&job);
        assert!(e.reserve_for(seq, work).unwrap() >= own);
        // The hub's next template says anew.
        job.template.bits = 0x1d00_ffff;
        e.note_price(&job);
        job.path = Path::Federation;
        job.template.coinbase_value = sats;
        e.note_price(&job);
        assert!(e.reserve_for(seq, work).unwrap() < own);
    }

    /// From the moment a sweep is recorded, before the wallet is read again, no work is credited
    /// against the money it takes, its fee included; and one built while less was owed is not
    /// recorded.
    #[test]
    fn b11_a_recorded_sweep_backs_no_work() {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let (mut e, job) = engine_at(clock, 0x1d00_ffff);
        let v = cost(&mut e, &job, 1);
        guard(&mut e, u64::MAX / 8);
        e.note_wallet(WalletBalances {
            total: v * 10,
            spendable: v * 10,
            coinbases_to: None,
        });
        submit(&mut e, &job, 1).unwrap();
        let owed = e.sweep_reserve_sats();
        assert!(owed >= v, "{owed}");
        let (t, m) = (Key32([5; 32]), CandidateMeta::default());
        assert!(!e.record_sweep(&t, &[1], false, owed - 1, v, m));
        assert!(!e.store.knows_spend(&t).unwrap());
        assert_eq!(e.wallet_spendable(), Some(v * 10));
        // All but what the one share needs, and one sat of that as its fee.
        assert!(e.record_sweep(&t, &[1], false, owed, v * 10 - owed + 1, m));
        assert_eq!(e.wallet_spendable(), Some(owed - 1));
        assert_eq!(submit(&mut e, &job, 2), Err(SubmitError::Stale));
        assert!(e.exposure_stopped());
    }

    /// What a sweep's fee bump adds and what a receipt rests on are the same sats once only,
    /// whichever comes first, as two threads that race for them find.
    #[test]
    fn b11_a_sweeps_fee_bump_and_a_receipt_do_not_share_their_money() {
        let (sweep, new, m) = (Key32([5; 32]), Key32([6; 32]), CandidateMeta::default());
        for psbt in [false, true] {
            for order in ["receipt", "bump", "race", "race", "race", "race"] {
                let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
                let (mut e, job) = engine_at(clock, 0x1d00_ffff);
                let v = cost(&mut e, &job, 1);
                guard(&mut e, u64::MAX / 8);
                // Enough for the receipt or for the bump, and not for both.
                let held = v * 2;
                e.note_wallet(WalletBalances {
                    total: held,
                    spendable: held,
                    coinbases_to: None,
                });
                assert!(e.record_wallet_tx(&sweep, &[1], "sweep", Some(m)));
                let more = held - e.sweep_reserve_sats();
                let e = std::sync::Mutex::new(e);
                let bump = || {
                    let mut e = e.lock().unwrap();
                    e.record_fee_bump(&sweep, "sweep", &new, &[2], psbt, held, more, m)
                };
                let receipt = || submit(&mut e.lock().unwrap(), &job, 1).is_ok();
                let (bumped, credited) = match order {
                    "receipt" => {
                        let r = receipt();
                        (bump(), r)
                    }
                    "bump" => (bump(), receipt()),
                    _ => std::thread::scope(|s| {
                        let b = s.spawn(bump);
                        let r = receipt();
                        (b.join().unwrap(), r)
                    }),
                };
                assert!(bumped != credited, "{order}: {bumped} {credited}");
                assert!(order == "race" || bumped == (order == "bump"));
                let e = e.into_inner().unwrap();
                assert_eq!(e.store.knows_spend(&new).unwrap(), bumped);
                let left = if bumped { held - more } else { held };
                assert_eq!(e.wallet_spendable(), Some(left));
                assert!(left >= e.sweep_reserve_sats());
            }
        }
    }
}
