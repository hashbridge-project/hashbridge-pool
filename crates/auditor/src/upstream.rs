//! Audit rules 8 and 9, and the upstream part of rule 5 (TDR 06 §5.6 and
//! §5.7; ADR-006 U1 and U2), for a hub with an FPPS upstream (arrangement 1).
//!
//! - **Rule 8, upstream terms.** The hub's kind-1383 chain (`/upstream/terms`)
//!   must be signed by the hub for the miner's chain, numbered from 1 with each
//!   version naming the one before it, version 1 in force no sooner than
//!   published and every later version no sooner than 24 h after it; it must
//!   extend the chain this auditor saw before (`AuditConfig::known_terms`, and
//!   the last read the state file keeps), and a version absent from that read
//!   may not be dated before it: `created_at` is the hub's to choose, and a
//!   version backdated past a read would take effect sooner than 24 h after
//!   anyone could see it. No upstream receipt may predate version 1. Every
//!   credit the hub reports (`/upstream/days`) must be under the version in
//!   force for the receipts it values (by their signed time), and under a
//!   version published in time; a day before the first receipt the hub still
//!   serves is not judged, its receipts gone with the hub's retention.
//! - **Rule 9, the obligation by work.** For every settled UTC day, the
//!   auditor recomputes the miner's due per terms version from its own
//!   receipts and the chain alone (`hubledger::fpps`: the day's blocks'
//!   subsidy and fees, the hardest target, the pool fee, the miner's donation
//!   rate, the hub fee), and fails when the hub's figure, or the ledger entries
//!   it wrote for the day, are lower. The rate is the one the leaf of the
//!   snapshot current at the day's close commits, which must be one the miner's
//!   allows (rule 5).
//! - **Rule 5, upstream dues.** A day's due counts once the chain's median
//!   time past is `1 + settle_days` days past the day's start plus the hub's
//!   distribution interval, and `grace_blocks` more blocks are on top: the
//!   miner's chain receipts must cover it with the federation dues. The settle
//!   days and the interval count for no more than the miner allows
//!   (`max_settle_days`, `max_interval_days`), and a day's due is the most of the
//!   recomputed one, the one an earlier run kept (after the hub has deleted the
//!   day's receipts) and the hub's own figure. Only days settled within the
//!   payments counted count, so that both cover one span.

use crate::sources::{SourceError, Sources};
use crate::state::{KeptDue, KeptDues, TermsRead};
use crate::{dated_terms, load_snapshot, str_u64, verified, AuditConfig, Pages, Rates};
use anyhow::{anyhow, Result};
use hubledger::fpps::{
    self as hf, BlockFacts, BlockSource, DayRate, Obligation, TermsVersion, DAY_MS, DAY_S,
    TERMS_DELAY_S,
};
use hubledger::keyrot::HubKeys;
use hubledger::nostr::Event;
use hubledger::types::{LedgerLeaf, Path, Receipt};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// How much earlier than a read of the terms the hub may date a version that read
/// did not hold: the same clock signs both, so only the moment between writing a
/// version and listing it.
const BACKDATE_SLACK_MS: u64 = 600_000;

/// The chain through the auditor's sources, read once per run.
struct SrcChain<'a> {
    src: &'a dyn Sources,
    tip: Option<u32>,
    headers: HashMap<u32, BlockFacts>,
    rewards: HashMap<u32, (u64, u64)>,
}

impl<'a> SrcChain<'a> {
    fn new(src: &'a dyn Sources) -> Self {
        Self {
            src,
            tip: None,
            headers: HashMap::new(),
            rewards: HashMap::new(),
        }
    }
}

fn err(e: SourceError) -> String {
    e.to_string()
}

impl BlockSource for SrcChain<'_> {
    fn tip(&mut self) -> Result<u32, String> {
        if let Some(t) = self.tip {
            return Ok(t);
        }
        let t = self.src.chain_tip().map_err(err)?;
        self.tip = Some(t);
        Ok(t)
    }

    fn header(&mut self, height: u32) -> Result<BlockFacts, String> {
        if let Some(f) = self.headers.get(&height) {
            return Ok(*f);
        }
        let f = self.src.chain_header(height).map_err(err)?;
        self.headers.insert(height, f);
        Ok(f)
    }

    fn reward(&mut self, height: u32) -> Result<(u64, u64), String> {
        if let Some(r) = self.rewards.get(&height) {
            return Ok(*r);
        }
        let r = self.src.chain_reward(height).map_err(err)?;
        self.rewards.insert(height, r);
        Ok(r)
    }
}

/// The upstream snapshots the hub keeps, and the miner's leaf in the one
/// current at a day's close.
struct Closing<'a> {
    src: &'a dyn Sources,
    keys: HubKeys,
    npub_hex: String,
    /// `(seq, taken_at_ms)`, oldest first.
    list: Vec<(u32, u64)>,
    leaves: HashMap<u32, Option<LedgerLeaf>>,
}

impl<'a> Closing<'a> {
    /// From the list the audit already read (the upstream path's), else read here.
    fn load(
        src: &'a dyn Sources,
        keys: &HubKeys,
        npub_hex: &str,
        listed: Option<&[(u32, u64)]>,
    ) -> Result<Self> {
        let current = keys.current();
        let hub = &current;
        let mut list = listed.map(<[_]>::to_vec).unwrap_or_default();
        let mut after = 0u64;
        let mut pages = Pages::new("/snapshots?path=upstream");
        while listed.is_none() {
            let body = verified(
                src.hub_get(
                    &format!("/snapshots?path=upstream&after={after}&limit=1000"),
                    None,
                )?,
                hub,
            )?;
            let page = body["snapshots"].as_array().cloned().unwrap_or_default();
            for s in &page {
                list.push((
                    s["snapshot_seq"].as_u64().unwrap_or(0) as u32,
                    s["taken_at_ms"].as_u64().unwrap_or(0),
                ));
            }
            match pages.next(page.len(), body["next"].as_u64())? {
                Some(n) => after = n,
                None => break,
            }
        }
        Ok(Self {
            src,
            keys: keys.clone(),
            npub_hex: npub_hex.to_string(),
            list,
            leaves: HashMap::new(),
        })
    }

    /// The snapshot current at `end_ms` and the miner's leaf in it, when it is the
    /// miner's and its Merkle path holds.
    fn at(&mut self, end_ms: u64) -> (Option<u32>, Option<LedgerLeaf>) {
        let Some(seq) = self
            .list
            .iter()
            .filter(|(_, t)| *t < end_ms)
            .map(|(s, _)| *s)
            .max()
        else {
            return (None, None);
        };
        let (src, keys, npub) = (self.src, self.keys.clone(), self.npub_hex.clone());
        let leaf = self
            .leaves
            .entry(seq)
            .or_insert_with(
                || match load_snapshot(src, &keys, Path::Upstream, seq, &npub) {
                    Ok((view, true)) => view.leaf.filter(|l| l.miner_npub.hex() == npub),
                    _ => None,
                },
            )
            .clone();
        (Some(seq), leaf)
    }
}

/// One `(day, terms version)` of the miner's upstream work, recomputed.
#[derive(Debug, Clone)]
pub(crate) struct UpDay {
    pub day: u64,
    pub seq: u32,
    pub work: u128,
    pub receipts: u32,
    /// `None` while the day is not final on the chain the auditor reads.
    pub rate: Option<DayRate>,
    pub snapshot_seq: Option<u32>,
    pub donation_bps: u16,
    pub due: Option<Obligation>,
    /// The hub's figure (net), if it reported the day.
    pub hub_net: Option<u64>,
}

/// What the upstream checks found.
#[derive(Debug, Default)]
pub(crate) struct Upstream {
    /// The terms chain as served, for the auditor to keep between runs.
    pub events: Vec<Event>,
    pub days: Vec<UpDay>,
    pub settled_through: Option<u64>,
    pub rule8: Vec<(Option<u32>, String)>,
    pub rule9: Vec<(Option<u32>, String)>,
    /// Closing leaves that commit another donation rate than the miner's.
    pub rule5: Vec<(Option<u32>, String)>,
    /// Days rule 9 compared.
    pub checked9: usize,
    /// Rule 5: the dues past their date, and how many days they cover.
    pub dues_sats: u64,
    pub days_due: usize,
    /// Each day's due as recomputed, now or by an earlier run, for the next run.
    pub kept: Vec<KeptDue>,
    /// This read of the terms chain, for the next run to hold a backdated version to.
    pub read: Option<TermsRead>,
    /// What these checks could not judge.
    pub notes: Vec<String>,
}

/// One of the pools a hub's terms list, labelled from this auditor's own
/// copy of the vetted list (TDR 06b §4.9): information, never a failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolSeen {
    pub name: String,
    pub mining_url: String,
    /// `vetted` or `custom`, with the entry's date when vetted.
    pub label: String,
    pub verified: Option<String>,
}

/// The pools of `terms`, in order, labelled against `list`.
pub fn pools_seen(terms: &hf::Terms, list: &hub_api::pools::PoolList) -> Vec<PoolSeen> {
    terms
        .pools
        .iter()
        .map(|p| {
            let label = list.label_with_protocol(
                p.protocol_str(),
                &p.mining_url,
                &p.jds_url,
                &p.authority_pubkey,
            );
            PoolSeen {
                name: p.name.clone(),
                mining_url: p.mining_url.clone(),
                label: hub_api::pools::describe(&label),
                verified: match label {
                    hub_api::pools::PoolLabel::Vetted { verified, .. } => Some(verified),
                    _ => None,
                },
            }
        })
        .collect()
}

/// What the upstream checks take from the rest of the audit.
pub(crate) struct Given<'a> {
    pub keys: &'a HubKeys,
    /// The hub's distribution interval as rule 5 holds it, in seconds.
    pub interval_s: u64,
    /// The most days after a day that rule 5 lets a version put its settlement.
    pub max_settle_days: u32,
    /// The donation rates a leaf may commit for the miner.
    pub rates: Rates,
    /// The upstream snapshot list rules 1 to 5 read, on the upstream path.
    pub listed: Option<&'a [(u32, u64)]>,
    /// The terms chain at this auditor's last read, from the state file.
    pub last_read: Option<&'a TermsRead>,
    /// The miner's upstream dues as earlier runs recomputed them.
    pub kept: Option<&'a KeptDues>,
    /// The first height whose payments rule 5 counts.
    pub payments_from: u32,
    /// True if signed `/hub` advertises an FPPS upstream (`upstream` or `upstream_pool` non-null).
    pub hub_has_fpps_pool: bool,
}

fn label(day: u64) -> String {
    crate::day_label(day)
}

/// Rule 8 against the chain this auditor read before: it must extend that read,
/// and every version since must be dated after it.
fn since_last_read(up: &mut Upstream, last: &TermsRead) {
    let ids: Vec<&String> = up.events.iter().map(|e| &e.id).collect();
    let kept = ids.len() >= last.ids.len() && last.ids.iter().zip(&ids).all(|(a, b)| a == *b);
    let when = label(last.signed_at_ms / DAY_MS);
    if !kept {
        up.rule8.push((
            None,
            format!(
                "the hub's terms history differs from the {} versions it served this auditor on {when}",
                last.ids.len()
            ),
        ));
        return;
    }
    for (i, ev) in up.events.iter().enumerate().skip(last.ids.len()) {
        if ev
            .created_at
            .saturating_mul(1000)
            .saturating_add(BACKDATE_SLACK_MS)
            < last.signed_at_ms
        {
            up.rule8.push((
                None,
                format!(
                    "terms version {} is dated {} s before the hub's answer of {when} ({} ms), which did not hold it: backdated",
                    i + 1,
                    last.signed_at_ms / 1000 - ev.created_at.min(last.signed_at_ms / 1000),
                    last.signed_at_ms
                ),
            ));
        }
    }
}

/// Check independent evidence (other than `/upstream/terms`) showing whether the
/// hub operates an FPPS upstream rather than solo-upstream mining:
/// returns `(prior_terms_published, fpps_pool_indicated)`:
/// - `prior_terms_published`: `cfg.known_terms` is non-empty OR Nostr relays hold
///   valid `kind-1383` (`UPSTREAM_TERMS`) events signed by the hub's keys;
/// - `fpps_pool_indicated`: signed `/hub` (`upstream` / `upstream_pool` non-null)
///   OR `/upstream/pools` advertises an upstream pool.
fn fpps_indicators(cfg: &AuditConfig, src: &dyn Sources, given: &Given) -> Result<(bool, bool)> {
    let all_keys = given.keys.all();
    let relay_has_terms = src.relay_terms(&all_keys).iter().any(|ev| {
        ev.kind == hubledger::nostr::kinds::UPSTREAM_TERMS
            && ev.verify()
            && all_keys.iter().any(|k| ev.pubkey == k.hex())
            && hubledger::keyrot::names_chain(ev, &cfg.chain)
    });
    let prior_terms = !cfg.known_terms.is_empty() || relay_has_terms;
    if given.hub_has_fpps_pool {
        return Ok((prior_terms, true));
    }
    let pools_nonempty = match src.hub_get("/upstream/pools", None) {
        Ok(env) => {
            let body = verified(env, &cfg.hub_npub)?;
            body["pools"].as_array().is_some_and(|a| !a.is_empty())
        }
        Err(SourceError::NotFound(_)) => false,
        Err(e) => return Err(e.into()),
    };
    Ok((prior_terms, pools_nonempty))
}

/// Run the upstream checks on `receipts`, the miner's verified upstream
/// receipts. `None` when the hub publishes no terms (`/upstream/terms`
/// answers 404 or empty) and nothing independently shows an FPPS upstream:
/// a solo-upstream hub without `[upstream]` owes nothing by U2. One that has
/// published terms, kept dues, or independent FPPS indicators with receipts
/// cannot omit terms: rule 8 (and rule 9 when receipts exist) fail, and kept
/// dues still count.
pub(crate) fn check(
    cfg: &AuditConfig,
    src: &dyn Sources,
    given: &Given,
    receipts: &[Receipt],
) -> Result<Option<Upstream>> {
    let hub = &cfg.hub_npub;
    let mut up = Upstream::default();
    let had_terms = given.last_read.filter(|r| !r.ids.is_empty());
    let has_kept = given.kept.is_some_and(|k| !k.days.is_empty());
    let env = match src.hub_get("/upstream/terms", None) {
        Ok(env) => env,
        Err(SourceError::NotFound(_)) => {
            let (prior_terms, fpps_pool) = fpps_indicators(cfg, src, given)?;
            let has_history = had_terms.is_some() || has_kept || prior_terms;
            if !has_history && (receipts.is_empty() || !fpps_pool) {
                return Ok(None);
            }
            if let Some(last) = had_terms {
                up.rule8.push((
                    None,
                    format!(
                        "the hub served this auditor {} upstream terms versions on {}, and answers \
                         now that it publishes none",
                        last.ids.len(),
                        label(last.signed_at_ms / DAY_MS)
                    ),
                ));
            }
            if !receipts.is_empty() {
                up.rule8.push((
                    None,
                    format!(
                        "hub issued {} upstream receipts without published /upstream/terms",
                        receipts.len()
                    ),
                ));
                up.rule9.push((
                    None,
                    format!(
                        "cannot verify FPPS obligations for {} upstream receipts without published \
                         /upstream/terms",
                        receipts.len()
                    ),
                ));
            } else {
                if had_terms.is_none() {
                    let why = if !cfg.known_terms.is_empty() {
                        "hub has known upstream terms in config, and answers now that it publishes no \
                         /upstream/terms"
                    } else if prior_terms {
                        "relays hold upstream terms for this hub, and it answers now that it publishes \
                         no /upstream/terms"
                    } else {
                        "hub has kept upstream dues from earlier runs, and answers now that it \
                         publishes no /upstream/terms"
                    };
                    up.rule8.push((None, why.into()));
                }
                up.rule9.push((
                    None,
                    "cannot verify FPPS obligations or settled_through without published \
                     /upstream/terms"
                        .into(),
                ));
            }
            let mut chain = SrcChain::new(src);
            count_dues(
                &mut up,
                cfg,
                given,
                &mut chain,
                &[],
                &BTreeMap::new(),
                &BTreeMap::new(),
            )?;
            return Ok(Some(up));
        }
        Err(e) => return Err(e.into()),
    };
    let signed_at_ms = env.signed_at_ms;
    let body = verified(env, hub)?;
    for t in body["terms"].as_array().into_iter().flatten() {
        match serde_json::from_value::<Event>(t["event"].clone()) {
            Ok(ev) => up.events.push(ev),
            Err(e) => up
                .rule8
                .push((None, format!("a terms version's event does not parse: {e}"))),
        }
    }
    let keys = given.keys;
    // A version dated past any date is no version, and only its predecessors are
    // read as the chain: no number the hub signs may stop the audit.
    let (dated, undated) = dated_terms(&up.events);
    if let Some(why) = undated {
        up.rule8.push((None, why));
    }
    let (versions, problems) = hf::check_terms_chain_on(&keys.all(), dated, &cfg.chain);
    for (seq, why) in problems {
        up.rule8.push((None, format!("terms version {seq} {why}")));
    }
    for v in versions
        .iter()
        .filter(|v| v.terms.settle_days > given.max_settle_days)
    {
        up.notes.push(format!(
            "terms version {} settles a day {} days after it, more than [rules] \
             max_settle_days ({}): rule 5 counts its dues as though it settled after {}",
            v.terms.seq, v.terms.settle_days, given.max_settle_days, given.max_settle_days
        ));
    }
    for (i, k) in cfg.known_terms.iter().enumerate() {
        if up.events.get(i).map(|e| &e.id) != Some(&k.id) {
            up.rule8.push((
                None,
                format!(
                    "the hub's terms history differs from the one this auditor kept, from version {}",
                    i + 1
                ),
            ));
            break;
        }
    }
    match given.last_read {
        Some(last) => since_last_read(&mut up, last),
        None => up.notes.push(
            "a first read of the hub's upstream terms: a version it publishes later, dated \
             before now, can be told only against this read (audit daily, with [rules] \
             state_file)"
                .into(),
        ),
    }
    up.read = Some(TermsRead::of(signed_at_ms, &up.events));
    let Some(first_day) = hf::first_day(&versions) else {
        if up.events.is_empty() && had_terms.is_none() && !has_kept && up.rule8.is_empty() {
            let (prior_terms, fpps_pool) = fpps_indicators(cfg, src, given)?;
            if !prior_terms && (receipts.is_empty() || !fpps_pool) {
                return Ok(None);
            }
        }
        if !receipts.is_empty() {
            up.rule8.push((
                None,
                format!("{} upstream receipts, but no terms", receipts.len()),
            ));
            up.rule9.push((
                None,
                format!(
                    "cannot verify FPPS obligations for {} upstream receipts without published terms",
                    receipts.len()
                ),
            ));
        } else if up.rule8.is_empty() {
            up.rule8.push((
                None,
                "hub has published terms or kept dues, but serves no terms".into(),
            ));
        }
        let mut chain = SrcChain::new(src);
        count_dues(
            &mut up,
            cfg,
            given,
            &mut chain,
            &[],
            &BTreeMap::new(),
            &BTreeMap::new(),
        )?;
        return Ok(Some(up));
    };
    let (groups, early) = hf::group_work(
        receipts.iter().map(|r| (r.unix_ms, r.local_target)),
        &versions,
    );
    if early > 0 {
        up.rule8.push((
            None,
            format!("{early} upstream receipts predate the first terms version"),
        ));
    }

    // The hub's figures for the miner, by day and version, and what its
    // ledger entries credit each day. Private, as the miner's page is: the
    // request is signed by the miner's key (NIP-98), and its query names the
    // hub audited, so the hub takes it whatever address this auditor reaches it
    // at, and no other hub would.
    let days = verified(
        src.hub_get(
            &format!(
                "/upstream/days/{}?from=0&hub={}",
                cfg.miner_npub.hex(),
                cfg.hub_npub.hex()
            ),
            cfg.miner_key.as_ref(),
        )?,
        hub,
    )?;
    up.settled_through = days["settled_through"].as_u64();
    let mut hub_rows: BTreeMap<(u64, u32), u64> = BTreeMap::new();
    let mut credited: BTreeMap<u64, (i64, u64)> = BTreeMap::new();
    for d in days["days"].as_array().into_iter().flatten() {
        let day = d["day"].as_u64().unwrap_or(0);
        let c = credited.entry(day).or_default();
        c.0 = d["credited_sats"].as_i64().unwrap_or(0);
        for o in d["obligations"].as_array().into_iter().flatten() {
            let seq = o["terms_seq"].as_u64().unwrap_or(0) as u32;
            let net = str_u64(o, "net_sats");
            hub_rows.insert((day, seq), net);
            c.1 = c.1.saturating_add(net);
        }
    }
    // Rule 8 on each credit: under a published version, published in time,
    // in force for the receipts it values. The hub's retention deletes receipts
    // oldest first, so a day before the first one it still serves may have had
    // receipts it no longer can: that day is not judged.
    let first_receipt_day = receipts.iter().map(|r| r.unix_ms / DAY_MS).min();
    let mut past_retention = HashSet::new();
    for &(day, seq) in hub_rows.keys() {
        match versions.iter().find(|v| v.terms.seq == seq) {
            None => up.rule8.push((
                None,
                format!(
                    "the hub credits {} under terms version {seq}, which it does not publish",
                    label(day)
                ),
            )),
            Some(v) => {
                let delay = if seq == 1 { 0 } else { TERMS_DELAY_S };
                if v.terms.effective_from < v.event.created_at.saturating_add(delay) {
                    up.rule8.push((
                        None,
                        format!(
                            "the hub credits {} under terms version {seq}, which took effect {} s after it was published ({delay} s needed)",
                            label(day),
                            i128::from(v.terms.effective_from) - i128::from(v.event.created_at)
                        ),
                    ));
                }
                if groups.contains_key(&(day, seq)) {
                    continue;
                }
                if first_receipt_day.is_none_or(|first| day <= first) {
                    past_retention.insert(day);
                    continue;
                }
                up.rule8.push((
                    None,
                    format!(
                        "the hub credits {} under terms version {seq}, in force for none of the miner's receipts that day",
                        label(day)
                    ),
                ));
            }
        }
    }
    if !past_retention.is_empty() {
        up.notes.push(format!(
            "{} days the hub credits come before the first upstream receipt it still serves: \
             their receipts may be gone with its retention, and rules 8 and 9 leave them out",
            past_retention.len()
        ));
    }

    // Recompute each day (rule 9) and count what is past due (rule 5).
    let mut chain = SrcChain::new(src);
    let mut memo = BTreeMap::new();
    let mut closing = Closing::load(src, keys, &cfg.miner_npub.hex(), given.listed)?;
    let mut rate_reported = HashSet::new();
    let mut recomputed: BTreeMap<(u64, u32), (u64, u32)> = BTreeMap::new();
    let mut unrated: Vec<u64> = Vec::new();
    for (&(day, seq), &(work, n)) in &groups {
        let Some(v) = versions.iter().find(|v| v.terms.seq == seq) else {
            continue;
        };
        let rate = hf::rate_for(&mut chain, day, first_day, &mut memo)
            .map_err(|e| anyhow!("the chain's rate for {}: {e}", label(day)))?;
        let end_ms = day.saturating_add(1).saturating_mul(DAY_MS);
        let (snapshot_seq, leaf) = closing.at(end_ms);
        // A leaf that commits a rate must commit one the miner's allows (amendment
        // 15), and the due is at such a rate whatever it commits: a leaf at 10,000
        // bps would owe nothing. Without one the hub takes the terms' rate, and so
        // does this, but no more than the hub's default first seen: the hub could
        // otherwise leave the leaf out and owe nothing.
        let bps = match leaf.as_ref().and_then(|l| l.donation_bps) {
            Some(b) => {
                if !given.rates.allows(b)
                    && cfg.path == Path::Federation
                    && rate_reported.insert(snapshot_seq)
                {
                    up.rule5.push((
                        snapshot_seq,
                        format!(
                            "upstream snapshot {}, which closes {}: {}",
                            snapshot_seq.unwrap_or(0),
                            label(day),
                            given.rates.refusal(b)
                        ),
                    ));
                }
                given.rates.priced(Some(b))
            }
            None => {
                unrated.push(day);
                v.terms.donation_bps.min(given.rates.default)
            }
        };
        let due = rate
            .as_ref()
            .map(|r| hf::day_obligation(work, r, &v.terms, bps));
        let hub_net = hub_rows.get(&(day, seq)).copied();
        if let (Some(o), Some(st)) = (due, up.settled_through) {
            if day <= st {
                up.checked9 += 1;
                match hub_net {
                    Some(h) if h >= o.net => {}
                    Some(h) => up.rule9.push((
                        snapshot_seq,
                        format!(
                            "{} (terms version {seq}): the hub owes {h} sats net; the chain and the miner's {n} receipts give {}",
                            label(day),
                            o.net
                        ),
                    )),
                    None => up.rule9.push((
                        snapshot_seq,
                        format!(
                            "{} (terms version {seq}) is settled, but the hub owes nothing for the miner's {n} receipts; they give {} sats net",
                            label(day),
                            o.net
                        ),
                    )),
                }
            }
        }
        if let Some(o) = due {
            recomputed.insert((day, seq), (o.net, n));
        }
        up.days.push(UpDay {
            day,
            seq,
            work,
            receipts: n,
            rate,
            snapshot_seq,
            donation_bps: bps,
            due,
            hub_net,
        });
    }
    if !unrated.is_empty() {
        unrated.dedup();
        up.notes.push(format!(
            "{} upstream days ({} to {}) close on no snapshot that holds a leaf committing this \
             miner's donation rate: their dues are at the terms' rate, and no more than the \
             hub's default first seen",
            unrated.len(),
            label(unrated[0]),
            label(unrated[unrated.len() - 1])
        ));
    }
    // The ledger entries the hub wrote for a day credit what its rows say.
    for (day, (entries, rows)) in credited {
        if i128::from(entries) < i128::from(rows) {
            up.rule9.push((
                None,
                format!(
                    "{}: the hub's ledger entries credit {entries} sats, its figures {rows}",
                    label(day)
                ),
            ));
        }
    }
    count_dues(
        &mut up,
        cfg,
        given,
        &mut chain,
        &versions,
        &recomputed,
        &hub_rows,
    )?;
    Ok(Some(up))
}

/// Rule 5's upstream dues past their date (TDR 06 §5.7). A `(day, version)` is owed
/// the most of what this run recomputed from the receipts, what an earlier run did
/// from at least as many (`kept`: the hub's retention deletes receipts, and a day
/// whose receipts are gone is still owed), and the hub's own figure. It counts once
/// the chain's median time past is `1 + settle_days` days past the day's start plus
/// the distribution interval, `grace_blocks` deep, and only where its payment can
/// be among those counted: settled no earlier than `payments_from`.
fn count_dues(
    up: &mut Upstream,
    cfg: &AuditConfig,
    given: &Given,
    chain: &mut SrcChain,
    versions: &[TermsVersion],
    recomputed: &BTreeMap<(u64, u32), (u64, u32)>,
    hub_rows: &BTreeMap<(u64, u32), u64>,
) -> Result<()> {
    let mut kept: BTreeMap<(u64, u32), KeptDue> = given
        .kept
        .into_iter()
        .flat_map(|k| &k.days)
        .map(|d| ((d.day, d.terms_seq), *d))
        .collect();
    for (&(day, terms_seq), &(net_sats, receipts)) in recomputed {
        let now = KeptDue {
            day,
            terms_seq,
            net_sats,
            receipts,
        };
        let k = kept.entry((day, terms_seq)).or_insert(now);
        // More receipts than before: this run's figure. As many: the larger, for
        // a chain that moved under the day. Fewer: the hub has deleted some, and
        // the figure from all of them stands.
        if receipts > k.receipts {
            *k = now;
        } else if receipts == k.receipts {
            k.net_sats = k.net_sats.max(net_sats);
        }
    }
    let mut dues: BTreeMap<(u64, u32), u64> =
        kept.iter().map(|(at, k)| (*at, k.net_sats)).collect();
    for (at, &h) in hub_rows {
        let d = dues.entry(*at).or_default();
        *d = (*d).max(h);
    }
    up.kept = kept.into_values().collect();
    let tip = chain.tip().map_err(|e| anyhow!(e))?;
    for ((day, seq), net) in dues {
        if net == 0 {
            continue;
        }
        let end_ms = day.saturating_add(1).saturating_mul(DAY_MS);
        let settle = hf::in_force(versions, end_ms - 1)
            .or_else(|| versions.iter().find(|v| v.terms.seq == seq))
            .map_or(given.max_settle_days, |v| {
                v.terms.settle_days.min(given.max_settle_days)
            });
        let settled_s = day
            .saturating_add(1)
            .saturating_add(u64::from(settle))
            .saturating_mul(DAY_S);
        if given.payments_from > 0 {
            match hf::first_mtp_at_least(chain, settled_s).map_err(|e| anyhow!(e))? {
                Some(h) if h >= given.payments_from => {}
                _ => continue,
            }
        }
        let due_s = settled_s.saturating_add(given.interval_s);
        if let Some(h) = hf::first_mtp_at_least(chain, due_s).map_err(|e| anyhow!(e))? {
            if h.saturating_add(cfg.grace_blocks) <= tip {
                up.dues_sats = up.dues_sats.saturating_add(net);
                up.days_due += 1;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The terms' pools in order, each labelled by the auditor's own list.
    #[test]
    fn the_terms_pools_are_labelled() {
        let key = "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72";
        let pool = |name: &str, host: &str| hf::PoolTerms {
            name: name.into(),
            mining_url: format!("{host}:3333"),
            jds_url: format!("{host}:3334"),
            authority_pubkey: key.into(),
            user_identity: "hub1".into(),
            scheme: "fpps".into(),
            pool_fee_bps: 0,
            protocol: None,
        };
        let terms = hf::Terms {
            seq: 1,
            prev: None,
            effective_from: 0,
            pools: vec![pool("a", "a.example"), pool("mine", "mine.example")],
            arrangements: vec![1],
            hub_fee_bps: 0,
            donation_bps: 0,
            settle_days: 1,
            fpps_method: hf::METHOD.into(),
            payout_address: String::new(),
            split: None,
        };
        let list = hub_api::pools::PoolList::parse(&format!(
            "[[pool]]\nname = \"a\"\nmining_url = \"a.example:3333\"\njds_url = \"a.example:3334\"\n\
             authority_pubkey = \"{key}\"\nscheme = \"fpps\"\npool_fee_bps = 0\n\
             verified = \"2026-12-01\"\nverified_with = \"0.2.0\"\n"
        ))
        .unwrap();
        let seen = pools_seen(&terms, &list);
        assert_eq!(
            seen.iter()
                .map(|p| (p.name.as_str(), p.label.as_str()))
                .collect::<Vec<_>>(),
            [("a", "vetted (a, verified 2026-12-01)"), ("mine", "custom")]
        );
        assert_eq!(seen[0].verified.as_deref(), Some("2026-12-01"));

        // Amendment 50: an SV1 pool in the terms is labelled by its mining
        // endpoint against the list's SV1 entries; at an SV2 entry's endpoint
        // it is a near miss, never vetted.
        let sv1 = |name: &str, host: &str| hf::PoolTerms {
            jds_url: String::new(),
            authority_pubkey: String::new(),
            protocol: Some("sv1".into()),
            ..pool(name, host)
        };
        let list = hub_api::pools::PoolList::parse(&format!(
            "[[pool]]\nname = \"a\"\nmining_url = \"a.example:3333\"\njds_url = \"a.example:3334\"\n\
             authority_pubkey = \"{key}\"\nscheme = \"fpps\"\npool_fee_bps = 0\n\
             verified = \"2026-12-01\"\nverified_with = \"0.2.0\"\n\
             [[pool]]\nname = \"v1\"\nprotocol = \"sv1\"\nmining_url = \"v1.example:3333\"\n\
             scheme = \"fpps\"\npool_fee_bps = 0\nverified = \"2026-12-02\"\nverified_with = \"0.2.0\"\n"
        ))
        .unwrap();
        let terms = hf::Terms {
            pools: vec![sv1("v1", "v1.example"), sv1("a", "a.example")],
            ..terms
        };
        let seen = pools_seen(&terms, &list);
        assert_eq!(seen[0].label, "vetted (v1, verified 2026-12-02)");
        assert!(
            seen[1].label.starts_with("custom (near miss: a"),
            "{}",
            seen[1].label
        );
    }
}
