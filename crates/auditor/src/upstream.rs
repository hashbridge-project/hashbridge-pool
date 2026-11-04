//! Audit rules 8 and 9, and the upstream part of rule 5 (TDR 06 §5.6 and
//! §5.7; ADR-006 U1 and U2), for a hub with an FPPS upstream (arrangement 1).
//!
//! - **Rule 8, upstream terms.** The hub's kind-1383 chain (`/upstream/terms`)
//!   must be signed by the hub, numbered from 1 with each version naming the
//!   one before it, version 1 in force no sooner than published and every later
//!   version no sooner than 24 h after it; it must extend the chain this
//!   auditor saw before (`AuditConfig::known_terms`). No upstream receipt may
//!   predate version 1. Every credit the hub reports (`/upstream/days`) must be
//!   under the version in force for the receipts it values (by their signed
//!   time), and under a version published in time.
//! - **Rule 9, the obligation by work.** For every settled UTC day, the
//!   auditor recomputes the miner's due per terms version from its own
//!   receipts and the chain alone (`hubledger::fpps`: the day's blocks'
//!   subsidy and fees, the hardest target, the pool fee, the donation rate the
//!   miner's leaf commits in the snapshot current at the day's close, the hub
//!   fee), and fails when the hub's figure, or the ledger entries it wrote for
//!   the day, are lower.
//! - **Rule 5, upstream dues.** A day's due counts once the chain's median
//!   time past is `1 + settle_days` days past the day's start plus the hub's
//!   distribution interval, and `grace_blocks` more blocks are on top: the
//!   miner's chain receipts must cover it with the federation dues.

use crate::sources::{SourceError, Sources};
use crate::{load_snapshot, str_u64, verified, AuditConfig};
use anyhow::{anyhow, Result};
use hubledger::fpps::{
    self as hf, BlockFacts, BlockSource, DayRate, Obligation, DAY_MS, DAY_S, TERMS_DELAY_S,
};
use hubledger::keyrot::HubKeys;
use hubledger::nostr::Event;
use hubledger::types::{LedgerLeaf, Path, Receipt};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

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
    fn load(src: &'a dyn Sources, keys: &HubKeys, npub_hex: &str) -> Result<Self> {
        let current = keys.current();
        let hub = &current;
        let mut list = Vec::new();
        let mut after = 0u64;
        loop {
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
            match body["next"].as_u64() {
                Some(n) if !page.is_empty() => after = n,
                _ => break,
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

    /// The snapshot current at `end_ms` and the miner's leaf in it, when its
    /// Merkle path holds.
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
                    Ok((view, true)) => view.leaf,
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
    /// Days rule 9 compared.
    pub checked9: usize,
    /// Rule 5: the dues past their date, and how many days they cover.
    pub dues_sats: u64,
    pub days_due: usize,
}

fn label(day: u64) -> String {
    hub_api::sv2_upstream::day_label(day)
}

/// Run the upstream checks on `receipts`, the miner's verified upstream
/// receipts. `None` when the hub publishes no terms (`/upstream/terms`
/// answers 404): a hub without an FPPS upstream owes nothing by U2.
pub(crate) fn check(
    cfg: &AuditConfig,
    src: &dyn Sources,
    info: &Value,
    receipts: &[Receipt],
) -> Result<Option<Upstream>> {
    let hub = &cfg.hub_npub;
    let body = match src.hub_get("/upstream/terms", None) {
        Ok(env) => verified(env, hub)?,
        Err(SourceError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut up = Upstream::default();
    for t in body["terms"].as_array().into_iter().flatten() {
        match serde_json::from_value::<Event>(t["event"].clone()) {
            Ok(ev) => up.events.push(ev),
            Err(e) => up
                .rule8
                .push((None, format!("a terms version's event does not parse: {e}"))),
        }
    }
    let keys = crate::hub_keys(hub, src)?;
    let (versions, problems) = hf::check_terms_chain_by(&keys.all(), &up.events);
    for (seq, why) in problems {
        up.rule8.push((None, format!("terms version {seq} {why}")));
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
    let Some(first_day) = hf::first_day(&versions) else {
        if !receipts.is_empty() {
            up.rule8.push((
                None,
                format!("{} upstream receipts, but no terms", receipts.len()),
            ));
        }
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
    // ledger entries credit each day.
    let days = verified(
        src.hub_get(
            &format!("/upstream/days/{}?from=0", cfg.miner_npub.hex()),
            None,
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
            c.1 += net;
        }
    }
    // Rule 8 on each credit: under a published version, published in time,
    // in force for the receipts it values.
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
                            v.terms.effective_from as i64 - v.event.created_at as i64
                        ),
                    ));
                }
                if !groups.contains_key(&(day, seq)) {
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
    }

    // Recompute each day (rule 9) and count what is past due (rule 5).
    let mut chain = SrcChain::new(src);
    let mut memo = BTreeMap::new();
    let mut closing = Closing::load(src, &keys, &cfg.miner_npub.hex())?;
    let interval_s = (info["distribution"]["interval_days"]
        .as_f64()
        .unwrap_or(0.0)
        .max(0.0)
        * DAY_S as f64)
        .ceil() as u64;
    let tip = chain.tip().map_err(|e| anyhow!(e))?;
    for (&(day, seq), &(work, n)) in &groups {
        let Some(v) = versions.iter().find(|v| v.terms.seq == seq) else {
            continue;
        };
        let rate = hf::rate_for(&mut chain, day, first_day, &mut memo)
            .map_err(|e| anyhow!("the chain's rate for {}: {e}", label(day)))?;
        let end_ms = (day + 1) * DAY_MS;
        let (snapshot_seq, leaf) = closing.at(end_ms);
        let bps = leaf
            .as_ref()
            .and_then(|l| l.donation_bps)
            .unwrap_or(v.terms.donation_bps);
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
            let settle = hf::in_force(&versions, end_ms - 1)
                .map_or(v.terms.settle_days, |t| t.terms.settle_days);
            let due_s = (day + 1 + settle as u64) * DAY_S + interval_s;
            if let Some(h) = hf::first_mtp_at_least(&mut chain, due_s).map_err(|e| anyhow!(e))? {
                if h.saturating_add(cfg.grace_blocks) <= tip {
                    up.dues_sats += o.net;
                    up.days_due += 1;
                }
            }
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
    // The ledger entries the hub wrote for a day credit what its rows say.
    for (day, (entries, rows)) in credited {
        if entries < rows as i64 {
            up.rule9.push((
                None,
                format!(
                    "{}: the hub's ledger entries credit {entries} sats, its figures {rows}",
                    label(day)
                ),
            ));
        }
    }
    Ok(Some(up))
}
