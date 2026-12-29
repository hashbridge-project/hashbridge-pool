//! Upstream terms and the FPPS obligation (TDR 06 §5.6 and §5.7, ADR-006 U1
//! and U2; audit rules 8 and 9). Arrangement 1: the hub mines into its own
//! account at an FPPS pool and owes each miner, per UTC day, the FPPS value of
//! the miner's receipted upstream work, whatever the pool paid.
//!
//! **Terms** are a hash chain of kind-1383 events signed by the hub. Version 1
//! takes effect when it is published; every later version no sooner than
//! [`TERMS_DELAY_S`] after it (as a payout script change waits, spec §10, and
//! a first binding does not). A receipt is valued under the version whose
//! `effective_from` is the latest at or before its signed `unix_ms`.
//!
//! **Method `hb-fpps-1`**, for UTC day `t` (`[t · 86400, (t + 1) · 86400)`):
//!
//! ```text
//! blocks(t) = main-chain blocks with header time in day t
//! R_t = floor( Σ (subsidy_b + totalfee_b) / n )        getblockstats over blocks(t)
//! T_t = min target(bits_b)                             the day's hardest target
//! V   = floor( W · T_t · R_t · (10^4 − pool_fee_bps) / (2^16 · T_1 · 10^4) )   512-bit
//! due = miner_due(V, 1, 1, b_m, 0, hub_fee_bps)        donation V − gross, fee, net
//! ```
//!
//! `W` is the sum of `share_weight` over the miner's upstream receipts in the
//! day under one terms version. A day with no blocks takes the previous day's
//! `R` and `T` (source `previous`); the first day, the UTC day terms version 1
//! took effect, takes the newest block whose header time is before the day's
//! end instead (source `tip`, the FPPS simulator's word for it), since it has
//! no previous day. Every later day has one, so the rule is the same for the
//! hub, the auditor and `tools/pyledger` whatever day each starts from.
//!
//! A day is **final** once a block's median time past reaches its end: no
//! later block can have a header time in it (a block's time exceeds the median
//! time past of its parent). The blocks of day `t` are looked for from the
//! first height whose median time past is at least `start − 7200` to the first
//! whose median time past is at least `end`; every implementation uses that
//! same range, so they agree on the set even for blocks dated far from their
//! neighbours.

use crate::due::miner_due;
use crate::keys::SigningKey;
use crate::nostr::{kinds, tag, Event};
use crate::target::{diff1_target, from_compact, share_weight};
use crate::util::Key32;
use primitive_types::U512;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The obligation method these functions implement.
pub const METHOD: &str = "hb-fpps-1";
pub const DAY_S: u64 = 86_400;
pub const DAY_MS: u64 = 86_400_000;
/// How long after its publication a terms version other than the first may
/// take effect, at the soonest.
pub const TERMS_DELAY_S: u64 = 86_400;
/// How far before a day's start the search for its blocks begins, in median
/// time past (a header time may run 2 h ahead of the network's clock).
pub const PAST_SLACK_S: u64 = 7_200;
const BPS: u64 = 10_000;

// ---------------------------------------------------------------- terms (U1, rule 8)

/// One pool the upstream path mines for, as the terms publish it. The
/// primary pool is first; backups follow when they are built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolTerms {
    pub name: String,
    pub mining_url: String,
    pub jds_url: String,
    pub authority_pubkey: String,
    /// The hub's account at the pool (arrangement 1).
    pub user_identity: String,
    /// `fpps` (the only scheme built).
    pub scheme: String,
    pub pool_fee_bps: u16,
    /// `"sv1"` for a Stratum V1 pool-template upstream; `None` (or `"sv2"`)
    /// for an SV2 Job Declaration upstream. Omitted when `None` so existing
    /// SV2 terms events keep their exact bytes and event ids.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

fn is_safe_token(s: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Whether `name` is a valid pool identifier in published terms: 1..=255
/// printable ASCII bytes without whitespace, quotes, or backslashes (allowing
/// host-derived IPv6 literals such as `[2001:db8::1]` and long FQDNs).
pub fn valid_pool_name(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && name
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !b"\"'\\".contains(&b))
}

impl PoolTerms {
    /// Effective protocol (`"sv2"` when `protocol` is omitted).
    pub fn protocol_str(&self) -> &str {
        self.protocol.as_deref().unwrap_or("sv2")
    }

    /// Why this pool entry cannot be used, or `None` if valid.
    pub fn problem(&self) -> Option<String> {
        self.problem_in_chain(0, false)
    }

    fn problem_in_chain(&self, index: usize, is_primary: bool) -> Option<String> {
        if !valid_pool_name(&self.name) {
            return Some(format!("pool {} has invalid pool name", index + 1));
        }
        match self.protocol_str() {
            "sv2" => {
                if self.jds_url.is_empty() || self.authority_pubkey.is_empty() {
                    return Some(format!(
                        "pool \"{}\" is sv2 without jds_url and authority_pubkey",
                        self.name
                    ));
                }
            }
            "sv1" => {
                if !self.jds_url.is_empty() || !self.authority_pubkey.is_empty() {
                    return Some(format!(
                        "pool \"{}\" is sv1 with jds_url or authority_pubkey",
                        self.name
                    ));
                }
            }
            other => {
                return Some(if is_safe_token(other, 32) {
                    format!("pool \"{}\" names unknown protocol \"{other}\"", self.name)
                } else {
                    format!("pool \"{}\" names unknown protocol", self.name)
                });
            }
        }
        if self.mining_url.is_empty() {
            return Some(format!("pool \"{}\" has empty mining_url", self.name));
        }
        if self.user_identity.is_empty() {
            return Some(format!("pool \"{}\" has empty user_identity", self.name));
        }
        // `check_terms_chain_by` already reports `"names no FPPS pool"` when
        // the primary pool's scheme is not `"fpps"`; avoid double-reporting it.
        if !is_primary && self.scheme != "fpps" {
            return Some(if is_safe_token(&self.scheme, 32) {
                format!(
                    "pool \"{}\" names scheme \"{}\", not fpps",
                    self.name, self.scheme
                )
            } else {
                format!("pool \"{}\" names non-fpps scheme", self.name)
            });
        }
        if self.pool_fee_bps > BPS as u16 {
            return Some(format!(
                "pool \"{}\" has pool_fee_bps {} above {BPS}",
                self.name, self.pool_fee_bps
            ));
        }
        None
    }
}

/// Arrangement 1 (TDR 06 §5.5): the hub's own pool account, paid by FPPS
/// through the hub. Every terms version lists it.
pub const ARRANGEMENT_HUB: u8 = 1;
/// Arrangement 2 (B#6): the miner's own account at the primary pool, paid by
/// the pool, with no hub fee and no hub obligation.
pub const ARRANGEMENT_ACCOUNT: u8 = 2;

/// Why a terms version's `arrangements` cannot be used, or `None`: they must be
/// `[1]` or `[1, 2]`, ascending, each listed once, and arrangement 1 always.
pub fn arrangements_problem(a: &[u8]) -> Option<String> {
    if a.is_empty() {
        return Some("lists no arrangements".into());
    }
    if let Some(x) = a
        .iter()
        .find(|x| ![ARRANGEMENT_HUB, ARRANGEMENT_ACCOUNT].contains(x))
    {
        return Some(format!("lists unknown arrangement {x}"));
    }
    if a.windows(2).any(|w| w[0] >= w[1]) {
        return Some("lists arrangements out of order or twice".into());
    }
    if a[0] != ARRANGEMENT_HUB {
        return Some("does not list arrangement 1".into());
    }
    None
}

/// A terms version: the content of its kind-1383 event, as canonical JSON in
/// this field order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    pub seq: u32,
    /// The event id of version `seq − 1`; `None` for version 1.
    pub prev: Option<String>,
    /// Unix seconds.
    pub effective_from: u64,
    pub pools: Vec<PoolTerms>,
    pub arrangements: Vec<u8>,
    pub hub_fee_bps: u16,
    pub donation_bps: u16,
    pub settle_days: u32,
    pub fpps_method: String,
    /// Where the pool pays the hub (a hub-wallet address).
    pub payout_address: String,
    /// The per-worker split's terms (TDR 06 §5.4, step 6): what `x` means
    /// and the `split=auto` parameters. Absent in versions published before
    /// step 6, which then publish no auto parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split: Option<crate::split_auto::SplitTerms>,
}

impl Terms {
    /// Whether two versions say the same thing, their place in the chain aside.
    pub fn same_policy(&self, o: &Terms) -> bool {
        let strip = |t: &Terms| Terms {
            seq: 0,
            prev: None,
            effective_from: 0,
            ..t.clone()
        };
        strip(self) == strip(o)
    }

    /// Whether the version offers arrangement 2: miners mining into their own
    /// account at the primary pool (`upstream=` in the password, B#6).
    /// A list [`arrangements_problem`] refuses offers nothing.
    pub fn allows_miner_accounts(&self) -> bool {
        arrangements_problem(&self.arrangements).is_none()
            && self.arrangements.contains(&ARRANGEMENT_ACCOUNT)
    }

    /// The primary pool's fee.
    pub fn pool_fee_bps(&self) -> u16 {
        self.pools.first().map_or(0, |p| p.pool_fee_bps)
    }

    /// The signed kind-1383 event for this version, published at `created_at`.
    pub fn to_event(&self, key: &SigningKey, created_at: u64, chain: &str) -> Event {
        let mut tags = vec![
            tag("seq", self.seq.to_string()),
            tag("effective_from", self.effective_from.to_string()),
            tag("method", self.fpps_method.clone()),
            tag("chain", chain),
        ];
        if let Some(p) = &self.prev {
            tags.push(tag("prev", p.clone()));
        }
        let content = serde_json::to_string(self).expect("terms serialize");
        Event::new_signed(key, kinds::UPSTREAM_TERMS, tags, content, created_at)
    }
}

/// A terms version with its event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TermsVersion {
    pub event: Event,
    pub terms: Terms,
}

impl TermsVersion {
    /// When the version took or takes effect, in milliseconds.
    pub fn effective_ms(&self) -> u64 {
        self.terms.effective_from.saturating_mul(1000)
    }
}

/// The terms a kind-1383 event of `hub` carries; its tags must agree.
pub fn parse_terms_event(hub: &Key32, ev: &Event) -> Result<Terms, String> {
    parse_terms_event_by(std::slice::from_ref(hub), ev)
}

/// As [`parse_terms_event`], for a hub that has rotated keys: a version is signed
/// by whichever of them was in force.
pub fn parse_terms_event_by(keys: &[Key32], ev: &Event) -> Result<Terms, String> {
    if !ev.verify() {
        return Err("does not verify".into());
    }
    if !keys.iter().any(|k| ev.pubkey == k.hex()) {
        return Err("is signed by another key".into());
    }
    if ev.kind != kinds::UPSTREAM_TERMS {
        return Err(format!("has kind {}", ev.kind));
    }
    let t: Terms = serde_json::from_str(&ev.content).map_err(|e| format!("holds no terms: {e}"))?;
    if ev.tag("seq") != Some(t.seq.to_string().as_str())
        || ev.tag("effective_from") != Some(t.effective_from.to_string().as_str())
        || ev.tag("prev") != t.prev.as_deref()
    {
        return Err("has tags its content disagrees with".into());
    }
    Ok(t)
}

/// Check a hub's terms chain, oldest first (rule 8): every event signed by
/// the hub and well formed, sequence numbers 1, 2, … each naming its
/// predecessor's id, `effective_from` rising, version 1 effective no sooner
/// than published, and every later version no sooner than
/// [`TERMS_DELAY_S`] after it. Returns the versions that parse, in order, and
/// each problem found as `(seq, why)`.
pub fn check_terms_chain(hub: &Key32, events: &[Event]) -> (Vec<TermsVersion>, Vec<(u32, String)>) {
    check_terms_chain_by(std::slice::from_ref(hub), events)
}

/// As [`check_terms_chain`], for a hub that has rotated keys.
pub fn check_terms_chain_by(
    keys: &[Key32],
    events: &[Event],
) -> (Vec<TermsVersion>, Vec<(u32, String)>) {
    let mut versions: Vec<TermsVersion> = Vec::new();
    let mut problems = Vec::new();
    for (i, ev) in events.iter().enumerate() {
        let want = i as u32 + 1;
        let t = match parse_terms_event_by(keys, ev) {
            Ok(t) => t,
            Err(why) => {
                problems.push((want, format!("the event {why}")));
                continue;
            }
        };
        if t.seq != want {
            problems.push((
                t.seq,
                format!("is version {} of the chain, numbered {}", want, t.seq),
            ));
        }
        let prev = versions.last();
        if t.prev.as_deref() != prev.map(|p| p.event.id.as_str()) {
            problems.push((
                t.seq,
                "does not name the version before it (a rewritten history)".into(),
            ));
        }
        if let Some(p) = prev {
            if t.effective_from <= p.terms.effective_from {
                problems.push((
                    t.seq,
                    "takes effect no later than the version before it".into(),
                ));
            }
            if ev.created_at < p.event.created_at {
                problems.push((t.seq, "was published before the version before it".into()));
            }
        }
        let delay = if t.seq == 1 { 0 } else { TERMS_DELAY_S };
        if t.effective_from < ev.created_at.saturating_add(delay) {
            problems.push((
                t.seq,
                format!(
                    "took effect {} s after it was published; a {} needs {delay} s",
                    i128::from(t.effective_from) - i128::from(ev.created_at),
                    if t.seq == 1 {
                        "first version"
                    } else {
                        "change"
                    }
                ),
            ));
        }
        if t.fpps_method != METHOD {
            problems.push((
                t.seq,
                format!("names method {:?}, not {METHOD}", t.fpps_method),
            ));
        }
        if t.pools.first().is_none_or(|p| p.scheme != "fpps") {
            problems.push((t.seq, "names no FPPS pool".into()));
        }
        for (idx, p) in t.pools.iter().enumerate() {
            if let Some(why) = p.problem_in_chain(idx, idx == 0) {
                problems.push((t.seq, why));
            }
        }
        if t.hub_fee_bps > BPS as u16 {
            problems.push((
                t.seq,
                format!("has hub_fee_bps {} above {BPS}", t.hub_fee_bps),
            ));
        }
        if t.donation_bps > BPS as u16 {
            problems.push((
                t.seq,
                format!("has donation_bps {} above {BPS}", t.donation_bps),
            ));
        }
        if let Some(why) = t.split.as_ref().and_then(|s| s.problem()) {
            problems.push((t.seq, format!("has split terms that cannot be used: {why}")));
        }
        if let Some(why) = arrangements_problem(&t.arrangements) {
            problems.push((t.seq, why));
        }
        versions.push(TermsVersion {
            event: ev.clone(),
            terms: t,
        });
    }
    (versions, problems)
}

/// As [`check_terms_chain_by`], for a hub on `chain`: a version whose `chain` tag
/// names another chain is a problem too (the same key may publish terms on both).
pub fn check_terms_chain_on(
    keys: &[Key32],
    events: &[Event],
    chain: &str,
) -> (Vec<TermsVersion>, Vec<(u32, String)>) {
    let (versions, mut problems) = check_terms_chain_by(keys, events);
    for (i, ev) in events.iter().enumerate() {
        if !crate::keyrot::names_chain(ev, chain) {
            problems.push((
                i as u32 + 1,
                format!(
                    "is for chain {:?}, not {chain}",
                    ev.tag("chain").unwrap_or("none")
                ),
            ));
        }
    }
    (versions, problems)
}

/// The version a receipt signed at `unix_ms` is valued under: the latest
/// whose `effective_from` is at or before it. `None` before version 1.
pub fn in_force(versions: &[TermsVersion], unix_ms: u64) -> Option<&TermsVersion> {
    versions.iter().rev().find(|v| v.effective_ms() <= unix_ms)
}

/// The first day of the rate sequence: the UTC day version 1 took effect.
pub fn first_day(versions: &[TermsVersion]) -> Option<u64> {
    versions.first().map(|v| v.terms.effective_from / DAY_S)
}

/// Work by `(day, terms seq)`: the `share_weight` sum and the receipt count.
pub type WorkByDay = BTreeMap<(u64, u32), (u128, u32)>;

/// The miner's upstream work by `(day, terms seq)`: the sum of
/// `share_weight(local_target)` and the count of its receipts, given as
/// `(unix_ms, local_target)`; receipts before version 1 are counted apart.
pub fn group_work(
    receipts: impl IntoIterator<Item = (u64, u32)>,
    versions: &[TermsVersion],
) -> (WorkByDay, u32) {
    let mut out = WorkByDay::new();
    let mut early = 0;
    for (ms, target) in receipts {
        match in_force(versions, ms) {
            Some(v) => {
                let e = out.entry((ms / DAY_MS, v.terms.seq)).or_default();
                e.0 = e.0.saturating_add(share_weight(target) as u128);
                e.1 += 1;
            }
            None => early += 1,
        }
    }
    (out, early)
}

// ---------------------------------------------------------------- rates (U2, rule 9)

/// What the rate needs from a block's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockFacts {
    pub height: u32,
    pub time: u32,
    /// The median time past including this block (Bitcoin Core's
    /// `mediantime`): the median of its own and its ten predecessors' times.
    pub mediantime: u32,
    pub bits: u32,
}

/// A block with `getblockstats`' `subsidy` and `totalfee`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayBlock {
    #[serde(flatten)]
    pub facts: BlockFacts,
    pub subsidy: u64,
    pub totalfee: u64,
}

/// The main chain as the rate reads it: a node's RPC, an Esplora, the
/// devnet's chain, or a list.
pub trait BlockSource {
    fn tip(&mut self) -> Result<u32, String>;
    fn header(&mut self, height: u32) -> Result<BlockFacts, String>;
    /// `(subsidy, totalfee)`, as `getblockstats` reports them.
    fn reward(&mut self, height: u32) -> Result<(u64, u64), String>;
}

/// Where a day's `R` and `T` came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateSource {
    /// The day's own blocks.
    Day,
    /// No blocks: the previous day's rate.
    Previous,
    /// No blocks on the first day: the newest block before its end.
    Tip,
}

/// A UTC day's rate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayRate {
    /// Days since the Unix epoch.
    pub day: u64,
    pub source: RateSource,
    /// The day whose blocks gave `R` and `T`.
    pub from_day: u64,
    /// Blocks counted (none for `previous`).
    pub blocks: u32,
    pub first_height: Option<u32>,
    pub last_height: Option<u32>,
    pub subsidy_sats: u64,
    pub fees_sats: u64,
    /// `R`, sats per block.
    pub reward_sats: u64,
    /// `T`, compact: the hardest block's bits.
    pub bits: u32,
}

/// The lowest height whose median time past is at least `t`; `None` while
/// the tip's is below it.
pub fn first_mtp_at_least(src: &mut dyn BlockSource, t: u64) -> Result<Option<u32>, String> {
    let tip = src.tip()?;
    if (src.header(tip)?.mediantime as u64) < t {
        return Ok(None);
    }
    let (mut lo, mut hi) = (0u32, tip);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if src.header(mid)?.mediantime as u64 >= t {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok(Some(lo))
}

/// Day `day`'s blocks, with the top of the height range searched; `None`
/// while the day is not final.
pub fn day_blocks(
    src: &mut dyn BlockSource,
    day: u64,
) -> Result<Option<(u32, Vec<DayBlock>)>, String> {
    let (start, end) = (day * DAY_S, (day + 1) * DAY_S);
    let Some(hi) = first_mtp_at_least(src, end)? else {
        return Ok(None);
    };
    let lo = first_mtp_at_least(src, start.saturating_sub(PAST_SLACK_S))?
        .unwrap_or(hi)
        .min(hi);
    let mut out = Vec::new();
    for h in lo..=hi {
        let f = src.header(h)?;
        if (start..end).contains(&(f.time as u64)) {
            let (subsidy, totalfee) = src.reward(h)?;
            out.push(DayBlock {
                facts: f,
                subsidy,
                totalfee,
            });
        }
    }
    Ok(Some((hi, out)))
}

/// `R` and `T` of a non-empty set of blocks.
pub fn rate_of(day: u64, source: RateSource, from_day: u64, blocks: &[DayBlock]) -> DayRate {
    assert!(!blocks.is_empty(), "a rate needs a block");
    let subsidy: u128 = blocks.iter().map(|b| b.subsidy as u128).sum();
    let fees: u128 = blocks.iter().map(|b| b.totalfee as u128).sum();
    let reward = ((subsidy + fees) / blocks.len() as u128).min(u64::MAX as u128) as u64;
    let hardest = blocks
        .iter()
        .min_by_key(|b| from_compact(b.facts.bits))
        .expect("non-empty");
    DayRate {
        day,
        source,
        from_day,
        blocks: blocks.len() as u32,
        first_height: blocks.iter().map(|b| b.facts.height).min(),
        last_height: blocks.iter().map(|b| b.facts.height).max(),
        subsidy_sats: subsidy.min(u64::MAX as u128) as u64,
        fees_sats: fees.min(u64::MAX as u128) as u64,
        reward_sats: reward,
        bits: hardest.facts.bits,
    }
}

/// Day `day`'s rate (method [`METHOD`]), `None` while it is not final.
/// `memo` holds rates already known (the hub's stored ones, or this run's);
/// the new ones are added to it. `first_day` is [`first_day`] of the terms.
pub fn rate_for(
    src: &mut dyn BlockSource,
    day: u64,
    first_day: u64,
    memo: &mut BTreeMap<u64, DayRate>,
) -> Result<Option<DayRate>, String> {
    if day < first_day {
        return Err(format!(
            "day {day} is before the terms' first day {first_day}"
        ));
    }
    // Days with no blocks, newest first, until a day that has a rate.
    let mut empty = Vec::new();
    let mut d = day;
    let base = loop {
        if let Some(r) = memo.get(&d) {
            break r.clone();
        }
        let Some((hi, blocks)) = day_blocks(src, d)? else {
            return Ok(None);
        };
        if !blocks.is_empty() {
            let r = rate_of(d, RateSource::Day, d, &blocks);
            memo.insert(d, r.clone());
            break r;
        }
        if d <= first_day {
            let end = (d + 1) * DAY_S;
            let mut h = hi;
            let f = loop {
                let f = src.header(h)?;
                if (f.time as u64) < end {
                    break f;
                }
                if h == 0 {
                    return Err(format!("no block before the end of day {d}"));
                }
                h -= 1;
            };
            let (subsidy, totalfee) = src.reward(f.height)?;
            let r = rate_of(
                d,
                RateSource::Tip,
                d,
                &[DayBlock {
                    facts: f,
                    subsidy,
                    totalfee,
                }],
            );
            memo.insert(d, r.clone());
            break r;
        }
        empty.push(d);
        d -= 1;
    };
    let mut last = base;
    for d in empty.into_iter().rev() {
        let r = DayRate {
            day: d,
            source: RateSource::Previous,
            from_day: last.from_day,
            blocks: 0,
            first_height: None,
            last_height: None,
            subsidy_sats: 0,
            fees_sats: 0,
            reward_sats: last.reward_sats,
            bits: last.bits,
        };
        memo.insert(d, r.clone());
        last = r;
    }
    Ok(memo.get(&day).cloned())
}

/// `V = floor(W · T · R · (10^4 − pool_fee_bps) / (2^16 · T_1 · 10^4))`,
/// computed in 512 bits and saturated at `u64::MAX`: the FPPS value of `work`
/// (in `share_weight` units) at the pool's fee.
pub fn fpps_value(work: u128, bits: u32, reward_sats: u64, pool_fee_bps: u16) -> u64 {
    let keep = BPS - (pool_fee_bps as u64).min(BPS);
    let num = U512::from(work)
        * U512::from(from_compact(bits))
        * U512::from(reward_sats)
        * U512::from(keep);
    let den = (U512::from(diff1_target()) << 16) * U512::from(BPS);
    let v = num / den;
    if v > U512::from(u64::MAX) {
        u64::MAX
    } else {
        v.low_u64()
    }
}

/// A miner's obligation for one day and terms version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Obligation {
    /// `V`: the FPPS value of the work, at the pool's fee.
    pub value: u64,
    /// `V` less the miner's donation.
    pub gross: u64,
    /// To the project: `V − gross`.
    pub donation: u64,
    /// The hub fee, `floor(gross · hub_fee / 10^4)`.
    pub fee: u64,
    /// The miner's: `gross − fee`.
    pub net: u64,
}

/// Amendment 5's split of `value` at the miner's donation rate and the hub fee.
pub fn obligation(value: u64, donation_bps: u16, hub_fee_bps: u16) -> Obligation {
    let d = miner_due(value, 1, 1, donation_bps, 0, hub_fee_bps);
    Obligation {
        value,
        gross: d.gross,
        donation: value - d.gross,
        fee: d.fee,
        net: d.net,
    }
}

/// The miner's whole obligation for `work` under a day's rate and a version.
pub fn day_obligation(work: u128, rate: &DayRate, terms: &Terms, donation_bps: u16) -> Obligation {
    obligation(
        fpps_value(work, rate.bits, rate.reward_sats, terms.pool_fee_bps()),
        donation_bps,
        terms.hub_fee_bps,
    )
}

// ---------------------------------------------------------------- a chain in memory

/// Bitcoin Core's median time past of the block at `height`, from the
/// chain's header times: the median of its own and up to ten predecessors'.
pub fn median_time_past(times: &[u32], height: usize) -> u32 {
    let from = (height + 1).saturating_sub(11);
    let mut w: Vec<u32> = times[from..=height].to_vec();
    w.sort_unstable();
    w[w.len() / 2]
}

/// A chain as a list of blocks, index = height (fixtures and tests).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemChain {
    pub blocks: Vec<DayBlock>,
}

impl MemChain {
    /// Blocks at these `(time, bits, subsidy, totalfee)`, heights from 0, with
    /// their median times past.
    pub fn from_times(blocks: &[(u32, u32, u64, u64)]) -> Self {
        let times: Vec<u32> = blocks.iter().map(|b| b.0).collect();
        Self {
            blocks: blocks
                .iter()
                .enumerate()
                .map(|(h, &(time, bits, subsidy, totalfee))| DayBlock {
                    facts: BlockFacts {
                        height: h as u32,
                        time,
                        mediantime: median_time_past(&times, h),
                        bits,
                    },
                    subsidy,
                    totalfee,
                })
                .collect(),
        }
    }
}

impl BlockSource for MemChain {
    fn tip(&mut self) -> Result<u32, String> {
        match self.blocks.len() {
            0 => Err("an empty chain".into()),
            n => Ok(n as u32 - 1),
        }
    }
    fn header(&mut self, height: u32) -> Result<BlockFacts, String> {
        self.blocks
            .get(height as usize)
            .map(|b| b.facts)
            .ok_or_else(|| format!("no block at {height}"))
    }
    fn reward(&mut self, height: u32) -> Result<(u64, u64), String> {
        self.blocks
            .get(height as usize)
            .map(|b| (b.subsidy, b.totalfee))
            .ok_or_else(|| format!("no block at {height}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::{target_from_difficulty, to_compact};

    const SUB: u64 = 312_500_000;

    #[test]
    fn value_is_expected_blocks_times_reward() {
        // A difficulty-1 share (2^16 weight) at difficulty 1 is one block.
        assert_eq!(fpps_value(65_536, 0x1d00_ffff, SUB, 0), SUB);
        assert_eq!(fpps_value(65_536, 0x1d00_ffff, SUB, 200), SUB / 100 * 98);
        // At difficulty 4 it is a quarter of one.
        let d4 = to_compact(target_from_difficulty(4.0));
        assert_eq!(fpps_value(65_536, d4, SUB, 0), SUB / 4);
        // Work and targets past 256 bits do not overflow; the result saturates.
        assert_eq!(fpps_value(u128::MAX, 0x207f_ffff, u64::MAX, 0), u64::MAX);
        let big = fpps_value(1u128 << 80, 0x1703_4219, 330_000_000, 250);
        let exact = (U512::from(1u128 << 80)
            * U512::from(from_compact(0x1703_4219))
            * U512::from(330_000_000u64)
            * U512::from(9_750u64))
            / ((U512::from(diff1_target()) << 16) * U512::from(10_000u64));
        assert_eq!(U512::from(big), exact);
        assert!(big > 1 << 40 && big < u64::MAX);
        assert_eq!(fpps_value(0, 0x1d00_ffff, SUB, 0), 0);
    }

    #[test]
    fn obligation_splits_like_amendment_5() {
        let o = obligation(1_000_000, 100, 200);
        assert_eq!(
            (o.gross, o.donation, o.fee, o.net),
            (990_000, 10_000, 19_800, 970_200)
        );
        assert_eq!(o.gross + o.donation, o.value);
    }

    const D: u32 = 20_000;
    const EASY: u32 = 0x1d00_ffff;
    const HARD: u32 = 0x1c7f_ffff;

    fn t(day: u32, secs: u32) -> u32 {
        day * DAY_S as u32 + secs
    }

    /// A block every 10 minutes on D-1, none on D (the first day), on D+1, a
    /// retarget on D+2, none on D+3, D+4, and the first 20 of D+5.
    fn chain() -> MemChain {
        let mut b = Vec::new();
        let mut day = |d: u32, n: u32, bits: &dyn Fn(u32) -> u32, fee: &dyn Fn(u32) -> u64| {
            for i in 0..n {
                b.push((t(d, 300 + i * 600), bits(i), SUB, fee(i)));
            }
        };
        day(D - 1, 144, &|_| EASY, &|i| i as u64);
        day(D + 1, 144, &|_| EASY, &|i| 1_000 + i as u64);
        day(D + 2, 144, &|i| if i < 72 { EASY } else { HARD }, &|_| 600);
        day(D + 4, 144, &|_| HARD, &|_| 10);
        day(D + 5, 20, &|_| HARD, &|_| 0);
        MemChain::from_times(&b)
    }

    /// The method's block set, by a linear scan: from the first block whose
    /// median time past is at least `start - 7200` to the first whose is at
    /// least `end`, those with a header time in the day.
    fn by_scan(c: &MemChain, day: u64) -> Vec<u32> {
        let (start, end) = (day * DAY_S, (day + 1) * DAY_S);
        let mtp = |h: &&DayBlock| h.facts.mediantime as u64;
        let hi = c
            .blocks
            .iter()
            .find(|b| mtp(b) >= end)
            .unwrap()
            .facts
            .height;
        let lo = c
            .blocks
            .iter()
            .find(|b| mtp(b) + PAST_SLACK_S >= start)
            .unwrap()
            .facts
            .height;
        (lo..=hi)
            .filter(|h| (start..end).contains(&(c.blocks[*h as usize].facts.time as u64)))
            .collect()
    }

    #[test]
    fn rates_by_day() {
        let mut c = chain();
        let d = |n: u32| D as u64 + n as u64;
        let mut memo = BTreeMap::new();
        // The first day has no blocks: the newest block before its end, the
        // last of D-1.
        let r0 = rate_for(&mut c, d(0), d(0), &mut memo).unwrap().unwrap();
        assert_eq!(r0.source, RateSource::Tip);
        assert_eq!(
            (r0.first_height, r0.reward_sats, r0.bits),
            (Some(143), SUB + 143, EASY)
        );
        // D+1: its blocks, less the first few, whose median time past is
        // still on D-1 after a day without blocks.
        let r1 = rate_for(&mut c, d(1), d(0), &mut memo).unwrap().unwrap();
        let set = by_scan(&c, d(1));
        assert!(set.len() > 130 && set.len() < 144, "{}", set.len());
        assert_eq!(
            (r1.source, r1.blocks as usize),
            (RateSource::Day, set.len())
        );
        let fees: u64 = set.iter().map(|h| c.blocks[*h as usize].totalfee).sum();
        assert_eq!(r1.fees_sats, fees);
        assert_eq!(
            r1.reward_sats,
            (set.len() as u64 * SUB + fees) / set.len() as u64
        );
        // A retarget day takes the harder target, and has all its blocks.
        let r2 = rate_for(&mut c, d(2), d(0), &mut memo).unwrap().unwrap();
        assert_eq!((r2.blocks, r2.bits, r2.fees_sats), (144, HARD, 144 * 600));
        assert_eq!(by_scan(&c, d(2)).len(), 144);
        // A day without blocks takes the previous day's rate.
        let r3 = rate_for(&mut c, d(3), d(0), &mut memo).unwrap().unwrap();
        assert_eq!(r3.source, RateSource::Previous);
        assert_eq!(
            (r3.from_day, r3.reward_sats, r3.bits),
            (d(2), r2.reward_sats, r2.bits)
        );
        // Without the memo: computed back to the day with blocks.
        let mut fresh = BTreeMap::new();
        assert_eq!(
            rate_for(&mut c, d(3), d(0), &mut fresh).unwrap().unwrap(),
            r3
        );
        assert_eq!(fresh.len(), 2);
        let r4 = rate_for(&mut c, d(4), d(0), &mut memo).unwrap().unwrap();
        assert_eq!(r4.blocks as usize, by_scan(&c, d(4)).len());
        // An empty first day is the tip rule however it is reached.
        let mut fresh = BTreeMap::new();
        assert_eq!(
            rate_for(&mut c, d(0), d(0), &mut fresh).unwrap().unwrap(),
            r0
        );
        // D+5 is not final: no block's median time past reached its end.
        assert_eq!(rate_for(&mut c, d(5), d(0), &mut memo).unwrap(), None);
        assert!(rate_for(&mut c, d(0) - 1, d(0), &mut memo).is_err());
        // A first day with blocks uses them.
        let mut fresh = BTreeMap::new();
        let r = rate_for(&mut c, d(2), d(2), &mut fresh).unwrap().unwrap();
        assert_eq!(r, r2);
        // An empty first day after an empty day: still the newest block.
        let mut fresh = BTreeMap::new();
        let r = rate_for(&mut c, d(3), d(3), &mut fresh).unwrap().unwrap();
        assert_eq!(
            (r.source, r.last_height),
            (RateSource::Tip, Some(3 * 144 - 1))
        );
    }

    #[test]
    fn median_time_past_is_bitcoin_cores() {
        let times = [5, 1, 9, 3, 7];
        assert_eq!(median_time_past(&times, 0), 5);
        assert_eq!(median_time_past(&times, 1), 5); // [1, 5] -> index 1
        assert_eq!(median_time_past(&times, 4), 5); // [1,3,5,7,9]
        let long: Vec<u32> = (0..20).collect();
        assert_eq!(median_time_past(&long, 19), 14); // 9..=19
    }

    fn terms(seq: u32, prev: Option<&Event>, effective_from: u64, pool_fee: u16) -> Terms {
        Terms {
            seq,
            prev: prev.map(|e| e.id.clone()),
            effective_from,
            pools: vec![PoolTerms {
                name: "pool.example".into(),
                mining_url: "pool.example:3333".into(),
                jds_url: "pool.example:3334".into(),
                authority_pubkey: "9auq".into(),
                user_identity: "hub1".into(),
                scheme: "fpps".into(),
                pool_fee_bps: pool_fee,
                protocol: None,
            }],
            arrangements: vec![1],
            hub_fee_bps: 100,
            donation_bps: 100,
            settle_days: 1,
            fpps_method: METHOD.into(),
            payout_address: "bcrt1q".into(),
            split: None,
        }
    }

    #[test]
    fn arrangements_are_one_or_one_and_two() {
        assert_eq!(arrangements_problem(&[1]), None);
        assert_eq!(arrangements_problem(&[1, 2]), None);
        for (a, why) in [
            (&[][..], "lists no arrangements"),
            (&[3], "lists unknown arrangement 3"),
            (&[0], "lists unknown arrangement 0"),
            (&[1, 3], "lists unknown arrangement 3"),
            (&[1, 1], "lists arrangements out of order or twice"),
            (&[2, 1], "lists arrangements out of order or twice"),
            (&[2], "does not list arrangement 1"),
        ] {
            assert_eq!(arrangements_problem(a).as_deref(), Some(why), "{a:?}");
        }
        let k = SigningKey::from_seed("terms");
        let t0 = 1_800_000_000u64;
        let v1 = terms(1, None, t0, 200).to_event(&k, t0, "regtest");
        let on = Terms {
            arrangements: vec![1, 2],
            ..terms(2, Some(&v1), t0 + 100 + DAY_S, 200)
        };
        assert!(on.allows_miner_accounts() && !terms(1, None, t0, 200).allows_miner_accounts());
        assert!(!on.same_policy(&terms(2, Some(&v1), t0 + 100 + DAY_S, 200)));
        let v2 = on.to_event(&k, t0 + 100, "regtest");
        let (_, problems) = check_terms_chain(&k.pubkey(), &[v1.clone(), v2]);
        assert!(problems.is_empty(), "{problems:?}");
        let bad = Terms {
            arrangements: vec![2],
            ..terms(1, None, t0, 200)
        }
        .to_event(&k, t0, "regtest");
        let (vs, problems) = check_terms_chain(&k.pubkey(), &[bad]);
        assert_eq!(vs.len(), 1);
        assert_eq!(
            problems,
            vec![(1, "does not list arrangement 1".to_string())]
        );
        // A list the chain check refuses offers no accounts, though it names 2.
        assert!(!vs[0].terms.allows_miner_accounts());
        for a in [vec![1, 2, 3], vec![2, 1], vec![1, 2, 2]] {
            let t = Terms {
                arrangements: a,
                ..terms(1, None, t0, 200)
            };
            assert!(!t.allows_miner_accounts(), "{:?}", t.arrangements);
        }
    }

    #[test]
    fn the_terms_chain_and_its_delay() {
        let k = SigningKey::from_seed("terms");
        let hub = k.pubkey();
        let t0 = 1_800_000_000u64;
        let v1 = terms(1, None, t0, 200).to_event(&k, t0, "regtest");
        let v2 = terms(2, Some(&v1), t0 + 100 + DAY_S, 250).to_event(&k, t0 + 100, "regtest");
        let v3 = terms(3, Some(&v2), t0 + 200 + DAY_S, 300).to_event(&k, t0 + 200, "regtest");
        let (vs, problems) = check_terms_chain(&hub, &[v1.clone(), v2.clone(), v3.clone()]);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(vs.len(), 3);
        assert!(vs[0].terms.same_policy(&terms(9, None, 0, 200)));
        assert!(!vs[0].terms.same_policy(&vs[1].terms));
        // Receipts by time.
        let at = |ms: u64| in_force(&vs, ms).map(|v| v.terms.seq);
        assert_eq!(at(t0 * 1000 - 1), None);
        assert_eq!(at(t0 * 1000), Some(1));
        assert_eq!(at((t0 + 100 + DAY_S) * 1000 - 1), Some(1));
        assert_eq!(at((t0 + 100 + DAY_S) * 1000), Some(2));
        assert_eq!(at(u64::MAX), Some(3));
        let (work, early) = group_work(
            [
                (t0 * 1000 - 5, 0x1d00_ffff),
                (t0 * 1000 + 5, 0x1d00_ffff),
                ((t0 + 100 + DAY_S) * 1000, 0x1d00_ffff),
                ((t0 + 100 + DAY_S) * 1000 + 1, 0x1d00_ffff),
            ],
            &vs,
        );
        assert_eq!(early, 1);
        let day1 = (t0 + 100 + DAY_S) / DAY_S;
        assert_eq!(work[&(t0 / DAY_S, 1)], (65_536, 1));
        assert_eq!(work[&(day1, 2)], (131_072, 2));
        // A change that takes effect an hour after it was published.
        let late = terms(2, Some(&v1), t0 + 3_700, 250).to_event(&k, t0 + 100, "regtest");
        let (_, problems) = check_terms_chain(&hub, &[v1.clone(), late]);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0].1.contains("3600 s after it was published"),
            "{problems:?}"
        );
        // A first version that applies before it was published.
        let back = terms(1, None, t0 - 10, 200).to_event(&k, t0, "regtest");
        assert!(!check_terms_chain(&hub, &[back]).1.is_empty());
        // A rewritten history: version 2 replaced, so 3 names a version the
        // chain does not hold.
        let other = terms(2, Some(&v1), t0 + 150 + DAY_S, 400).to_event(&k, t0 + 150, "regtest");
        let (_, problems) = check_terms_chain(&hub, &[v1.clone(), other, v3.clone()]);
        assert!(
            problems
                .iter()
                .any(|p| p.0 == 3 && p.1.contains("rewritten")),
            "{problems:?}"
        );
        // Another hub's key, or a forged content.
        assert!(
            !check_terms_chain(&SigningKey::from_seed("x").pubkey(), &[v1.clone()])
                .1
                .is_empty()
        );
        let mut forged = v1.clone();
        forged.content = forged.content.replace("200", "100");
        assert!(!check_terms_chain(&hub, &[forged]).1.is_empty());
        // The same key's terms for another chain count on that chain only.
        let chain = [v1.clone(), v2.clone()];
        assert!(check_terms_chain_on(&[hub], &chain, "regtest").1.is_empty());
        let (vs, problems) = check_terms_chain_on(&[hub], &chain, "signet");
        assert_eq!(vs.len(), 2);
        assert_eq!(
            problems.iter().map(|p| p.0).collect::<Vec<_>>(),
            vec![1, 2],
            "{problems:?}"
        );
        assert!(problems[0].1.contains("for chain \"regtest\""));
    }

    #[test]
    fn pool_terms_protocol_validation_and_backward_compat() {
        let k = SigningKey::from_seed("terms-sv1");
        let hub = k.pubkey();
        let t0 = 1_800_000_000u64;

        // Omitting protocol serializes without a "protocol" key and defaults to "sv2".
        let sv2_default = terms(1, None, t0, 200);
        assert_eq!(sv2_default.pools[0].protocol_str(), "sv2");
        assert!(sv2_default.pools[0].problem().is_none());
        let json = serde_json::to_string(&sv2_default).unwrap();
        assert!(!json.contains("\"protocol\""), "{json}");

        // Valid 2-event SV1 chain.
        let mk_sv1 = |seq: u32, prev: Option<&Event>, eff: u64, fee: u16| Terms {
            seq,
            prev: prev.map(|e| e.id.clone()),
            effective_from: eff,
            pools: vec![PoolTerms {
                name: "sv1.example".into(),
                mining_url: "sv1.example:3333".into(),
                jds_url: String::new(),
                authority_pubkey: String::new(),
                user_identity: "hub1".into(),
                scheme: "fpps".into(),
                pool_fee_bps: fee,
                protocol: Some("sv1".into()),
            }],
            arrangements: vec![1],
            hub_fee_bps: 100,
            donation_bps: 100,
            settle_days: 1,
            fpps_method: METHOD.into(),
            payout_address: "bcrt1q".into(),
            split: None,
        };
        let v1 = mk_sv1(1, None, t0, 200).to_event(&k, t0, "signet");
        let v2 = mk_sv1(2, Some(&v1), t0 + 100 + DAY_S, 250).to_event(&k, t0 + 100, "signet");
        let (vs, problems) = check_terms_chain(&hub, &[v1, v2]);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(vs.len(), 2);
        assert_eq!(vs[0].terms.pools[0].protocol_str(), "sv1");

        // Invalid: sv1 with jds_url.
        let mut bad_sv1 = mk_sv1(1, None, t0, 200);
        bad_sv1.pools[0].jds_url = "sv1.example:3334".into();
        let (_, probs) = check_terms_chain(&hub, &[bad_sv1.to_event(&k, t0, "signet")]);
        assert_eq!(probs.len(), 1);
        assert!(probs[0]
            .1
            .contains("is sv1 with jds_url or authority_pubkey"));

        // Invalid: sv2 without authority_pubkey.
        let mut bad_sv2 = terms(1, None, t0, 200);
        bad_sv2.pools[0].protocol = Some("sv2".into());
        bad_sv2.pools[0].authority_pubkey.clear();
        let (_, probs) = check_terms_chain(&hub, &[bad_sv2.to_event(&k, t0, "signet")]);
        assert_eq!(probs.len(), 1);
        assert!(probs[0]
            .1
            .contains("is sv2 without jds_url and authority_pubkey"));

        // Invalid: unknown protocol.
        let mut bad_proto = mk_sv1(1, None, t0, 200);
        bad_proto.pools[0].protocol = Some("sv3".into());
        let (_, probs) = check_terms_chain(&hub, &[bad_proto.to_event(&k, t0, "signet")]);
        assert_eq!(probs.len(), 1);
        assert!(probs[0].1.contains("names unknown protocol \"sv3\""));

        // Host-derived IPv6 literal and 255-byte FQDN pool names are accepted.
        let mut ipv6_terms = mk_sv1(1, None, t0, 200);
        ipv6_terms.pools[0].name = "[2001:db8::1]".into();
        assert!(
            check_terms_chain(&hub, &[ipv6_terms.to_event(&k, t0, "signet")])
                .1
                .is_empty()
        );
        let mut fqdn_terms = mk_sv1(1, None, t0, 200);
        fqdn_terms.pools[0].name = "a".repeat(255);
        assert!(
            check_terms_chain(&hub, &[fqdn_terms.to_event(&k, t0, "signet")])
                .1
                .is_empty()
        );

        // Invalid: non-ASCII pool name and non-ASCII protocol avoid debug-escaping divergence.
        let mut bad_name = mk_sv1(1, None, t0, 200);
        bad_name.pools[0].name = "bad pool/ñ".into();
        let (_, probs) = check_terms_chain(&hub, &[bad_name.to_event(&k, t0, "signet")]);
        assert_eq!(probs, vec![(1, "pool 1 has invalid pool name".into())]);

        let mut bad_proto_utf8 = mk_sv1(1, None, t0, 200);
        bad_proto_utf8.pools[0].protocol = Some("sv1/ñ".into());
        let (_, probs) = check_terms_chain(&hub, &[bad_proto_utf8.to_event(&k, t0, "signet")]);
        assert_eq!(
            probs,
            vec![(1, "pool \"sv1.example\" names unknown protocol".into())]
        );

        // Primary pool with non-fpps scheme reports ONLY "names no FPPS pool" (no duplicate).
        let mut primary_non_fpps = mk_sv1(1, None, t0, 200);
        primary_non_fpps.pools[0].scheme = "pps".into();
        let (_, probs) = check_terms_chain(&hub, &[primary_non_fpps.to_event(&k, t0, "signet")]);
        assert_eq!(probs, vec![(1, "names no FPPS pool".into())]);

        // Backup pool with non-fpps scheme reports its own scheme problem.
        let mut backup_non_fpps = mk_sv1(1, None, t0, 200);
        let mut backup = backup_non_fpps.pools[0].clone();
        backup.name = "backup.example".into();
        backup.scheme = "pps".into();
        backup_non_fpps.pools.push(backup);
        let (_, probs) = check_terms_chain(&hub, &[backup_non_fpps.to_event(&k, t0, "signet")]);
        assert_eq!(
            probs,
            vec![(
                1,
                "pool \"backup.example\" names scheme \"pps\", not fpps".into()
            )]
        );
    }

    #[test]
    fn terms_chain_rejects_out_of_range_hub_fee_and_donation_bps() {
        let k = SigningKey::from_seed("hub-bps-bounds");
        let hub = k.pubkey();
        let t0 = 1_760_000_000u64;
        let base = |hub_fee_bps: u16, donation_bps: u16| Terms {
            seq: 1,
            prev: None,
            effective_from: t0,
            pools: vec![PoolTerms {
                name: "p".into(),
                mining_url: "p:3333".into(),
                jds_url: "p:3334".into(),
                authority_pubkey: "9auq".into(),
                user_identity: "hub".into(),
                scheme: "fpps".into(),
                pool_fee_bps: 200,
                protocol: None,
            }],
            arrangements: vec![1],
            hub_fee_bps,
            donation_bps,
            settle_days: 1,
            fpps_method: METHOD.into(),
            payout_address: "tb1q".into(),
            split: None,
        };
        // Boundary 10_000 bps is valid.
        let (_, probs) =
            check_terms_chain(&hub, &[base(10_000, 10_000).to_event(&k, t0, "signet")]);
        assert!(probs.is_empty(), "{probs:?}");

        // hub_fee_bps > 10_000 (including u16::MAX) is rejected.
        for bad in [10_001u16, u16::MAX] {
            let (_, probs) = check_terms_chain(&hub, &[base(bad, 100).to_event(&k, t0, "signet")]);
            assert_eq!(
                probs,
                vec![(1, format!("has hub_fee_bps {bad} above 10000"))]
            );
        }

        // donation_bps > 10_000 is rejected.
        for bad in [10_001u16, u16::MAX] {
            let (_, probs) = check_terms_chain(&hub, &[base(100, bad).to_event(&k, t0, "signet")]);
            assert_eq!(
                probs,
                vec![(1, format!("has donation_bps {bad} above 10000"))]
            );
        }

        // Both invalid reports both problems.
        let (_, probs) =
            check_terms_chain(&hub, &[base(u16::MAX, 10_001).to_event(&k, t0, "signet")]);
        assert_eq!(
            probs,
            vec![
                (1, "has hub_fee_bps 65535 above 10000".into()),
                (1, "has donation_bps 10001 above 10000".into()),
            ]
        );
    }
}
