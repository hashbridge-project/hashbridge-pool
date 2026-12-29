//! The auditor (spec §6 "Audit rules", Phase plan 1.6). Only the receipts and the
//! proofs come from the hub, and every hub response is a signed envelope checked
//! against the hub's key. Committed roots come from the sharechain, payouts from
//! the Bitcoin chain.
//!
//! 1. Share recorded: a later snapshot's leaf >= every earlier receipt's score.
//! 2. Share counted: consecutive receipts differ by exactly `w / D`; signatures
//!    verify; receipt count matches the miner's accepted-share count when known
//!    (counting both paths' receipts: a worker on a split port, TDR 06 §5.3,
//!    is receipted on the path of each share's job).
//! 3. Snapshot is public: `TaggedHash(root, header)` equals the sharechain commitment.
//! 4. Inclusion: the Merkle path from the leaf reaches the header's tree root.
//! 5. Paid as committed: the leaf carries the miner's bound script and, in a
//!    version-2 snapshot, the miner's donation rate, and the chain shows at
//!    least the due amount, net of fee and donation, paid to it. A due a
//!    share's payee list paid in the block's coinbase (TDR 05) is left out, and
//!    so are coinbase outputs.
//! 6. Listed as committed (ADR-006 F1): each hub-share with a payee list lists
//!    the miner at no less than `floor(2^32 · score · (1 − b)(1 − fee) / total)`
//!    of the snapshot it commits, unless a full list's every part is larger.
//! 7. Work conserved (ADR-006 F2): the work the hub credited between the first
//!    and last snapshot its hub-shares commit is matched by hub-shares on the
//!    sharechain, within a Poisson bound. Credits to miners who do not exist
//!    leave too few hub-shares.
//! 8. Upstream terms (ADR-006 U1, TDR 06 §5.6): the hub's kind-1383 terms
//!    chain is signed, unbroken, unchanged since the auditor last saw it, and
//!    each change took effect at least 24 h after it was published, none dated
//!    before the auditor's last read that did not hold it; every upstream
//!    credit is under the version in force for its receipts, and no upstream
//!    receipt predates the first version.
//! 9. Upstream obligation by work (ADR-006 U2, TDR 06 §5.7): for each settled
//!    UTC day, the FPPS due recomputed from the miner's upstream receipts and
//!    the chain alone is no more than the hub's figure and its ledger entries.
//! 10. The split (ADR-006 U3, TDR 06 §5.8): per UTC day the upstream share
//!     of the miner's receipted work is within 2% of its declared split (or
//!     of `split=auto`'s `1 − f_t`, recomputed from the share chain and the
//!     hub's terms) on a day of 500 receipts or more, and within 0.5% over
//!     30 days; the outages the hub lists are left out (`split.rs`).
//!
//! Rule 7 is two-sided: too few hub-shares for the work credited (a phantom
//! miner) fails, and so do too many (federation work receipted upstream).
//!
//! The miner's donation rate is `[miner] donation_bps`, else the hub's
//! published default. Rules 5 and 6 compute with the rate a version-2 leaf
//! commits (amendment 15), and with the miner's for a version-1 leaf.
//!
//! What the hub publishes about itself is held to what the auditor first saw
//! (`state::Memory`, kept in `[rules] state_file`), where a change would cost the
//! miner: a fee raised since fails rule 5, a default donation rate a leaf commits
//! above the one first seen does, and a payout minimum or distribution interval
//! counts for no more than first seen; the longest receipt retention published
//! holds too. A hub's coinbase maturity counts for no more than Bitcoin's, and its
//! payout minimum, distribution interval and settlement delay for no more than the
//! miner allows (`max_unpaid_sats`, `max_interval_days`, `max_settle_days`). An
//! upstream path once served, and each upstream day's due once recomputed, are
//! kept too: neither goes when the hub stops answering for it.
//!
//! An audit covers one path (TDR 06 §5.1): the miner's receipts, rescales and
//! snapshots on it. On the federation path rules 1 to 7 run, and rule 10
//! when the miner declares its split: it reads both paths' receipts. The upstream
//! path has no share chain, so rule 3 is hub-signed there (spec §8): the
//! commitment of each snapshot the hub keeps is its kind-38381 event, signed
//! by the hub and listed at `/snapshots?path=upstream`, and the header the hub
//! serves must hash to the root it signed; a block found on an upstream job
//! also commits its snapshot's root in its coinbase, which the chain shows.
//! Rules 1, 2 and 4 run as on the federation path, and rules 8 and 9 when
//! the hub publishes upstream terms (`upstream`); rules 6 and 7 are the share
//! chain's. Rule 5 runs on both: the leaves must commit the miner's script and
//! rate, and the chain must show the dues paid, the upstream obligations past
//! due included (TDR 06 §5.7). The federation audit counts both paths' dues
//! against the miner's chain receipts, so it checks the whole balance; the
//! upstream audit counts the upstream dues alone, which is all a miner that
//! mines only upstream is owed.

pub mod account;
mod ehash;
pub mod esplora;
#[cfg(test)]
mod mock;
pub mod node;
pub mod sources;
pub mod split;
pub mod state;
mod upstream;
mod work_clock;

use anyhow::{anyhow, bail, Result};
use fed_sidecar::federation::{BlockRecord, ShareBlock};
use hubledger::canon::Envelope;
use hubledger::due::miner_due;
use hubledger::keyrot::{self, HubKeys};
use hubledger::merkle::{self, ProofStep};
use hubledger::nostr::{kinds, tag, Event};
use hubledger::scoring::{apply_rescale, credit_for};
use hubledger::split_auto::U512;
use hubledger::target::{from_compact, meets, share_weight, U256};
use hubledger::types::{LedgerLeaf, Path, Receipt, Rescale, SnapshotHeader};
use hubledger::util::Clock;
use hubledger::{Key32, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub use esplora::EsploraReader;
pub use node::NodeSources;
pub use sources::{HttpSources, Payment, SourceError, Sources};
pub use state::Memory;

/// Bitcoin's coinbase maturity, the same on every chain. A hub that said its blocks
/// take longer would keep them out of rule 5's reach, so rule 5 waits no longer.
pub const COINBASE_MATURITY: u32 = 100;
/// What rule 5 lets a hub hold of a miner's due, unpaid, by default: a hub's
/// distribution minimum, but no more than this (`[rules] max_unpaid_sats`). A
/// minimum is the hub's published policy, and the one it published when this
/// auditor first read it binds it (`state::Memory`); the cap is for one that was
/// never meant to be reached, so it is above any minimum a pool commonly sets.
pub const MAX_UNPAID_SATS: u64 = 10_000_000;
/// The longest distribution interval rule 5 lets a hub wait after an upstream day
/// settles, by default (`[rules] max_interval_days`): the spec's "within 7 days".
pub const MAX_INTERVAL_DAYS: u32 = 7;
/// The most days after an upstream day closes that rule 5 lets a hub's terms put its
/// settlement, by default (`[rules] max_settle_days`): what a hub takes, 0 to 7.
pub const MAX_SETTLE_DAYS: u32 = 7;
/// How far past the hub's own answer, or this auditor's clock, a receipt may be
/// dated: a clock's error, not a date no share could have.
const RECEIPT_CLOCK_SLACK_MS: u64 = split::DAY_MS;
/// The last day a report names by its date (9999-12-31); a later one, which only a
/// hub's number can be, is named by its number.
const LAST_DATED_DAY: u64 = 2_932_896;
/// The latest time, in seconds, that a terms version may be dated or take effect.
const LAST_DATED_S: u64 = (LAST_DATED_DAY + 1) * 86_400 - 1;
/// Pages and items of one list a hub may serve before the audit stops reading it:
/// far beyond any miner's, and short of what would never end.
const MAX_PAGES: usize = 100_000;
const MAX_ITEMS: usize = 50_000_000;

/// What a hub did that leaves the audit unable to go on: an answer not signed by
/// it, a list whose pages do not move on. `auditor` reports it as the hub's doing
/// (exit 2, the webhook), not as its own failure to run.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct HubFault(pub String);

/// An audit that panicked ([`audit_guarded`]). Every number an audit works on is the
/// hub's or the chain's, so it is taken as the hub's doing, as a [`HubFault`] is.
#[derive(Debug, thiserror::Error)]
#[error("the audit stopped on an answer it could not work with ({0})")]
pub struct Panicked(pub String);

/// Whether an audit stopped on something the hub did ([`HubFault`], [`Panicked`], or
/// an answer from its API that no hub meaning to be audited gives,
/// [`SourceError::Hub`]) rather than on the auditor's side: its settings, its
/// sources, a hub that could not be reached.
pub fn hub_fault(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.is::<HubFault>()
            || c.is::<Panicked>()
            || matches!(c.downcast_ref::<SourceError>(), Some(SourceError::Hub(_)))
    })
}

/// [`audit_with`], a panic in it caught and returned as [`Panicked`]: one hub's
/// numbers must not end `auditor watch`, nor leave a cron run with no webhook.
pub fn audit_guarded(cfg: &AuditConfig, src: &dyn Sources, memory: &Memory) -> Result<Report> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        audit_with(cfg, src, memory)
    }))
    .unwrap_or_else(|p| {
        let why = p
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| p.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "a panic".into());
        Err(Panicked(why).into())
    })
}

/// `YYYY-MM-DD` of a day number since the epoch, or the number of a day past
/// 9999 (only a hub's number is), so that no number a hub sends stops a report.
pub fn day_label(day: u64) -> String {
    if day > LAST_DATED_DAY {
        return format!("day {day}");
    }
    hub_api::sv2_upstream::day_label(day)
}

/// The hub's terms chain up to the first version published or taking effect past
/// 9999, and why it ends there. No real version is, and the chain's arithmetic
/// takes no times past it.
pub(crate) fn dated_terms(events: &[Event]) -> (&[Event], Option<String>) {
    for (i, ev) in events.iter().enumerate() {
        let effective = serde_json::from_str::<Value>(&ev.content)
            .ok()
            .and_then(|c| c["effective_from"].as_u64())
            .unwrap_or(0);
        if ev.created_at > LAST_DATED_S || effective > LAST_DATED_S {
            return (
                &events[..i],
                Some(format!(
                    "terms version {} is dated {} and takes effect at {effective}, past any date",
                    i + 1,
                    ev.created_at
                )),
            );
        }
    }
    (events, None)
}

#[derive(Debug, Clone)]
pub struct AuditConfig {
    pub miner_npub: Key32,
    pub miner_key: Option<SigningKey>,
    pub hub_npub: Key32,
    /// The payout script the miner's binding names; enables rule 5.
    pub expected_script: Option<Vec<u8>>,
    /// The miner's donation rate; defaults to the hub's published rate.
    pub donation_bps: Option<u16>,
    /// Shares the miner saw accepted (from its own stratum log), for receipt parity.
    pub accepted_shares: Option<u64>,
    pub accepted_mode: AcceptedMode,
    /// Blocks after maturity before an unpaid balance counts as a violation.
    pub grace_blocks: u32,
    pub credit_tolerance_ppm: u64,
    pub chain: String,
    /// The path whose ledger is audited.
    pub path: Path,
    /// The hub's upstream terms chain as this auditor saw it before (rule 8:
    /// a rewritten history fails). Empty the first time.
    pub known_terms: Vec<Event>,
    /// The federation this miner means to be on, from its copy of the parameter file.
    pub federation_id: Option<String>,
    /// The share chain's limits, from the same file. `None`: those this build starts a
    /// chain with.
    pub limits: Option<fed_sidecar::payee::Limits>,
    /// The split the miner's workers use (rule 10): `split=<n>`, or `auto`.
    /// `None`: rule 10 does not run.
    pub split: Option<hub_api::split::Split>,
    /// Arrangement 2 (B#6): the miner's own pool username (`upstream=<pool_user>`).
    /// Enables rule 11 and Arrangement 2 validation in rules 2 and 10.
    pub account: Option<String>,
    /// Optional pool statement file (`{ "YYYY-MM-DD": <accepted_work_u128>, ... }`,
    /// UTC dates) for rule 11(b).
    pub pool_days_file: Option<std::path::PathBuf>,
    /// Optional Arrangement-2 start timestamp (Unix ms, `L1`): scopes arrangement
    /// mismatch checks to receipts at or after this time (within retention) so a
    /// miner switching between Arrangement 1 and Arrangement 2 does not fail on
    /// historical receipts from before the switch.
    pub account_since_ms: Option<u64>,
    /// `[rules] max_unpaid_sats`: the most of its due a hub may hold back unpaid
    /// before rule 5 fails, whatever distribution minimum it publishes. `None`:
    /// [`MAX_UNPAID_SATS`].
    pub max_unpaid_sats: Option<u64>,
    /// `[rules] max_interval_days`: the longest rule 5 lets a hub's distribution
    /// interval keep an upstream due waiting, whatever it publishes. `None`:
    /// [`MAX_INTERVAL_DAYS`].
    pub max_interval_days: Option<u32>,
    /// `[rules] max_settle_days`: the most days after an upstream day that rule 5
    /// lets the hub's terms put its settlement. `None`: [`MAX_SETTLE_DAYS`].
    pub max_settle_days: Option<u32>,
    /// `[rules] max_outage_secs_per_day`: the most of a UTC day's listed outage
    /// time rule 10 leaves out. `None`: `hubledger::outage::MAX_OUTAGE_SECS_PER_DAY`
    /// (6 h).
    pub max_outage_secs_per_day: Option<u64>,
    /// The share chain's genesis by the miner's own parameter file: the node the
    /// auditor reads must follow it, whatever the hub says.
    pub genesis_share_hash: Option<String>,
    /// What time it is: the system's clock, which tests move across UTC days as
    /// they move the hub's.
    pub clock: Clock,
    /// `[miner] ehash_wallet_file` (`--ehash-wallet`): the miner's mode B wallet as
    /// hb-miner writes it (format 1), whose redemptions rule 12(d) checks.
    pub ehash_wallet_file: Option<std::path::PathBuf>,
    /// `[rules] max_ehash_hold_days`: the longest rule 5 waits a mode B miner's hold,
    /// whatever the hub publishes (0 to 30). `None`: 14.
    pub max_ehash_hold_days: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Fail,
    #[serde(rename = "not_judged")]
    NotJudged,
    #[serde(rename = "n/a")]
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule: u8,
    pub snapshot_seq: Option<u32>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageSeverity {
    Incomplete,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule7_severity: Option<CoverageSeverity>,
    pub hub_npub: Key32,
    pub miner_npub: Key32,
    pub path: Path,
    pub checked_ms: u64,
    pub rules: BTreeMap<u8, Status>,
    pub failures: Vec<Finding>,
    pub receipts: usize,
    pub snapshots_checked: usize,
    /// Upstream snapshots the hub listed, as its retention may delete, and deleted
    /// before this audit read them: left out.
    #[serde(default)]
    pub snapshots_pruned_meanwhile: usize,
    pub blocks_checked: usize,
    pub expected_sats: u64,
    pub received_sats: u64,
    /// Of `expected_sats`, the upstream obligations past due (TDR 06 §5.7).
    #[serde(default)]
    pub upstream_due_sats: u64,
    /// Upstream days the hub settled that rule 9 recomputed.
    #[serde(default)]
    pub upstream_days_checked: usize,
    /// Snapshot headers found on relays and compared with what the hub serves.
    #[serde(default)]
    pub relay_headers_checked: usize,
    /// Blocks paying the hub that nothing here can explain, and what they paid it.
    /// No rule fails on them: see `NodeSources`.
    #[serde(default)]
    pub unexplained_blocks: usize,
    #[serde(default)]
    pub unexplained_sats: u64,
    /// Blocks older than the hub keeps hub-shares for, which this audit left out.
    pub blocks_before_retention: u32,
    /// The stretches the hub says it mined standalone, its node gone, which rule 7
    /// leaves out: work credited then has no share chain to show hub-shares on.
    #[serde(default)]
    pub fallbacks: Vec<Fallback>,
    /// The hub's upstream terms chain as served, to keep for the next run.
    #[serde(default)]
    pub terms: Vec<Event>,
    /// The pools the newest terms list, labelled vetted or custom from this
    /// auditor's own copy of the list (TDR 06b §4.9). No rule reads it.
    #[serde(default)]
    pub upstream_pools: Vec<upstream::PoolSeen>,
    /// What rule 10 checked: each day's work per path and target, the
    /// outages left out, the 30-day check.
    #[serde(default)]
    pub split: Option<split::SplitReport>,
    /// What rule 11 checked for Arrangement 2 account delivery.
    #[serde(default)]
    pub account: Option<account::AccountReport>,
    pub evidence: Vec<Event>,
    /// What this run could not judge, and why: a first run, receipts the hub's
    /// retention has deleted.
    #[serde(default)]
    pub notes: Vec<String>,
    /// What the next run should remember of the hub (`[rules] state_file`).
    #[serde(default)]
    pub memory: Memory,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.failures.is_empty() && !self.has_not_judged()
    }
    pub fn has_not_judged(&self) -> bool {
        self.rules.values().any(|s| *s == Status::NotJudged)
    }
    pub fn failed_rules(&self) -> Vec<u8> {
        let mut r: Vec<u8> = self.failures.iter().map(|f| f.rule).collect();
        r.sort();
        r.dedup();
        r
    }
}

struct Ctx {
    work_terms: Option<work_clock::Terms>,
    report: Report,
    touched: BTreeMap<u8, Status>,
}

impl Ctx {
    fn pass(&mut self, rule: u8) {
        self.touched.entry(rule).or_insert(Status::Pass);
    }
    fn not_judged(&mut self, rule: u8, note: impl Into<String>) {
        let entry = self.touched.entry(rule).or_insert(Status::NotJudged);
        if *entry != Status::Fail {
            *entry = Status::NotJudged;
        }
        self.report.notes.push(note.into());
    }
    fn fail(&mut self, rule: u8, seq: Option<u32>, detail: impl Into<String>) {
        self.touched.insert(rule, Status::Fail);
        let detail = detail.into();
        tracing::warn!(rule, ?seq, "{detail}");
        if self
            .report
            .failures
            .iter()
            .filter(|f| f.rule == rule)
            .count()
            < 20
        {
            self.report.failures.push(Finding {
                rule,
                snapshot_seq: seq,
                detail,
            });
        }
    }
}

/// That the hub is on the federation the miner means, and on the share chain the auditor
/// reads. Every rule below reads that chain, so on another one they would say nothing.
/// `genesis` is the share chain's by the miner's own parameter file: the node read must
/// follow it whether or not the hub names one.
fn check_federation(
    info: &Value,
    want: Option<&str>,
    genesis: Option<&str>,
    src: &dyn Sources,
) -> Result<()> {
    if let Some(want) = want {
        let id = info["federation_id"].as_str().unwrap_or("none");
        if id != want {
            bail!("the hub's federation is {id}, your parameter file's is {want}");
        }
    }
    let seen = src.share_chain_genesis()?;
    if let (Some(want), Some(seen)) = (genesis, seen.as_deref()) {
        if !want.eq_ignore_ascii_case(seen) {
            bail!("your node follows share chain {seen}, your parameter file's is {want}");
        }
    }
    if let (Some(claimed), Some(seen)) = (info["genesis_share_hash"].as_str(), seen) {
        if claimed != seen {
            bail!("the hub mines on share chain {claimed}, your node follows {seen}");
        }
    }
    Ok(())
}

/// Without the miner's own parameter file the share chain is held to the rules this build
/// starts one with. A hub that publishes a file with others is on a chain this audit would
/// judge by the wrong rules, and the miner is told so: nothing the hub says sets what a
/// rule checks.
fn check_ruleset(info: &Value, cfg: &AuditConfig, src: &dyn Sources) -> Result<()> {
    if cfg.limits.is_some() || info["federation_id"].is_null() {
        return Ok(());
    }
    let env = match src.hub_get("/network", None) {
        Err(SourceError::NotFound(_)) => return Ok(()),
        answer => verified(answer?, &cfg.hub_npub)?,
    };
    let theirs: fed_sidecar::network::NetworkParams = serde_json::from_value(env["params"].clone())
        .map_err(|e| HubFault(format!("/network: {e}")))?;
    let ours = fed_sidecar::payee::Limits::for_chain(&cfg.chain);
    let theirs = theirs.limits();
    if theirs != ours {
        bail!(
            "the hub's federation keeps ruleset {} ({} payees, {} uncles) and this audit would \
             judge it by ruleset {} ({} payees, {} uncles): set [rules] network_file to your \
             copy of the federation's parameter file (networks/legacy/testnet4-v1.toml for the \
             legacy ruleset-1 Testnet4 chain)",
            theirs.ruleset_version,
            theirs.max_payees,
            theirs.max_uncles,
            ours.ruleset_version,
            ours.max_payees,
            ours.max_uncles
        );
    }
    Ok(())
}

/// The hub's key chain (kind 1382) from the key the miner knows, each rotation made
/// for `chain`. The chain proves itself, each link signed by the key it replaces and
/// the key it names, so the answer's own signature is checked last, against where
/// the chain ends.
pub(crate) fn hub_keys(known: &Key32, chain: &str, src: &dyn Sources) -> Result<HubKeys> {
    let env = src.hub_get("/key/rotations", None)?;
    let mut pairs = Vec::new();
    for link in env.body["rotations"].as_array().into_iter().flatten() {
        let pair = (
            serde_json::from_value(link["rotation"].clone()),
            serde_json::from_value(link["confirmation"].clone()),
        );
        match pair {
            (Ok(r), Ok(c)) => pairs.push((r, c)),
            _ => {
                return Err(
                    HubFault("/key/rotations: a link that is no pair of events".into()).into(),
                )
            }
        }
    }
    let keys = HubKeys::from_pairs_on(known, &pairs, chain)
        .map_err(|e| anyhow!("hub key rotation: {e}"))?;
    verified(env, &keys.current())?;
    // A rotation the hub does not admit to: its old key may be in someone else's
    // hands, serving this API. Both signatures must hold, so a relay can't invent one;
    // and it must be for this chain, where the same key may serve another too.
    let served: HashSet<String> = pairs.iter().map(|(r, _)| r.id.clone()).collect();
    let on_relays = src.relay_rotations(&keys.all());
    for rotation in on_relays
        .iter()
        .filter(|e| e.tag("new_pubkey").is_some() && keyrot::names_chain(e, chain))
    {
        if served.contains(&rotation.id) {
            continue;
        }
        // Only the events that could confirm it are verified: by the key it names,
        // naming it. Verifying every pair cost a relay's events squared.
        let named = rotation
            .tag("new_pubkey")
            .and_then(|k| hubledger::keys::parse_pubkey(k).ok())
            .map(|k| k.hex());
        let confirmed = on_relays
            .iter()
            .filter(|c| {
                Some(&c.pubkey) == named.as_ref() && c.tag("e") == Some(rotation.id.as_str())
            })
            .any(|c| keyrot::parse_rotation(rotation, c).is_ok());
        if confirmed {
            bail!(
                "relays hold a key rotation the hub does not serve: {} to {}; this may not \
                 be the hub you think it is",
                rotation.pubkey,
                rotation.tag("new_pubkey").unwrap_or("?")
            );
        }
    }
    Ok(keys)
}

fn verified(env: Envelope, hub: &Key32) -> Result<Value> {
    if &env.hub_npub != hub {
        return Err(HubFault(format!(
            "response signed by {}, expected hub {}",
            env.hub_npub, hub
        ))
        .into());
    }
    if !env.verify() {
        return Err(HubFault("response signature does not verify".into()).into());
    }
    Ok(env.body)
}

pub(crate) fn str_u64(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(|x| x.as_u64()).unwrap_or(0)
}

/// A rate as a hub serves it, no more than all of it.
fn bps(v: &Value, k: &str) -> u16 {
    str_u64(v, k).min(10_000) as u16
}

/// Keeps a hub's paging honest: each page must move its cursor on, and a list must
/// end within [`MAX_PAGES`] and [`MAX_ITEMS`]. A hub that paged for ever would leave
/// the audit running, or out of memory, for ever.
pub(crate) struct Pages {
    what: String,
    cursor: u64,
    pages: usize,
    items: usize,
}

impl Pages {
    pub(crate) fn new(what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            cursor: 0,
            pages: 0,
            items: 0,
        }
    }

    /// After a page of `n` items that names `next`: the cursor to ask from next, or
    /// `None` at the end of the list.
    pub(crate) fn next(&mut self, n: usize, next: Option<u64>) -> Result<Option<u64>> {
        self.pages += 1;
        self.items += n;
        if self.pages > MAX_PAGES || self.items > MAX_ITEMS {
            return Err(HubFault(format!(
                "{}: more than {MAX_PAGES} pages or {MAX_ITEMS} items",
                self.what
            ))
            .into());
        }
        match next {
            Some(c) if n > 0 => {
                if c <= self.cursor {
                    return Err(HubFault(format!(
                        "{}: a page after {} names {c} as the next",
                        self.what, self.cursor
                    ))
                    .into());
                }
                self.cursor = c;
                Ok(Some(c))
            }
            _ => Ok(None),
        }
    }
}

/// `/hub`'s `alpha_fp`: the Q64.64 fraction a ledger's scores decay by, a decimal
/// string in (0, 2^64), which the hub's own config holds it to. A hub that serves
/// none has none kept. Anything else is no ledger's: it fails, and none of it is kept.
fn served_alpha_fp(v: &Value) -> std::result::Result<Option<u128>, String> {
    if v.is_null() {
        return Ok(None);
    }
    match v.as_str().and_then(|s| s.parse::<u128>().ok()) {
        Some(alpha) if alpha > 0 && alpha < (1u128 << 64) => Ok(Some(alpha)),
        _ => {
            let shown: String = v.to_string().chars().take(48).collect();
            Err(format!(
                "the hub advertises alpha_fp={shown}, which no ledger can have: it is a \
                 decimal string in (0, 2^64)"
            ))
        }
    }
}

/// The hub's policy as rule 5 takes it: what this auditor first saw (kept in
/// `memory`), so that a hub cannot re-price history by changing what it serves.
/// Only a change against the miner is held against the hub: a fee raised fails rule
/// 5, and one lowered is noted (rule 5 still prices with the fee first seen, which
/// the blocks before the change paid). A lower payout minimum or distribution
/// interval, or a longer receipt retention, counts from when it is seen. A changed
/// default donation rate is noted: version-2 leaves commit the rate, and rule 5
/// fails one above the default first seen. A first run takes what is served, and
/// says so.
fn pinned_policy(cx: &mut Ctx, memory: &mut Memory, served: state::HubPolicy) -> state::HubPolicy {
    let Some(first) = memory.first_seen.clone() else {
        cx.report.notes.push(
            "a first run: the hub's fee, default donation rate and payout minimum are taken as \
             it serves them now, and kept (with [rules] state_file) to hold it to later"
                .into(),
        );
        memory.first_seen = Some(served.clone());
        return served;
    };
    let since = day_label(first.seen_ms / split::DAY_MS);
    if served.fee_bps > first.fee_bps {
        cx.fail(
            5,
            None,
            format!(
                "the hub's fee is {} bps; it was {} bps when this auditor first read it ({since}), \
                 and a rise re-prices every block rule 5 reads. Rule 5 computes with {} bps. If \
                 the operator announced it and you accept it, `auditor forget` starts this \
                 auditor's record of the hub over",
                served.fee_bps, first.fee_bps, first.fee_bps
            ),
        );
    } else if served.fee_bps < first.fee_bps {
        cx.report.notes.push(format!(
            "the hub's fee is {} bps, lower than the {} bps it was when this auditor first read \
             it ({since}); rule 5 still prices with {} bps, the most the hub may take",
            served.fee_bps, first.fee_bps, first.fee_bps
        ));
    }
    if served.donation_bps != first.donation_bps {
        cx.report.notes.push(format!(
            "the hub's default donation rate is {} bps, {} bps when this auditor first read it \
             ({since}): a leaf that commits more than {} bps for a miner without its own rate \
             fails rule 5",
            served.donation_bps, first.donation_bps, first.donation_bps
        ));
    }
    if let (Some(was), Some(now)) = (first.alpha_fp, served.alpha_fp) {
        if now != was {
            cx.fail(
                7,
                None,
                format!("the hub changed alpha_fp from {was} (first seen {since}) to {now}"),
            );
        }
    }
    if let (Some(was), Some(now)) = (first.rescale_log2_threshold, served.rescale_log2_threshold) {
        if now != was {
            cx.fail(
                7,
                None,
                format!(
                    "the hub changed rescale_log2_threshold from {was} (first seen {since}) to {now}"
                ),
            );
        }
    }
    let retention = first
        .receipts_retention_days
        .max(served.receipts_retention_days);
    if first.q_work.is_some() && first.q_work != served.q_work {
        cx.fail(7, None, "work clock quantum changed or was withdrawn");
    }
    let q_work = first.q_work.or(served.q_work);
    let alpha_fp = first.alpha_fp.or(served.alpha_fp);
    let rescale_log2_threshold = first
        .rescale_log2_threshold
        .or(served.rescale_log2_threshold);
    memory.first_seen = Some(state::HubPolicy {
        receipts_retention_days: retention,
        alpha_fp,
        q_work,
        rescale_log2_threshold,
        ..first.clone()
    });
    state::HubPolicy {
        tolerance_sats: first.tolerance_sats.min(served.tolerance_sats),
        receipts_retention_days: retention,
        interval_s: first.interval_s.min(served.interval_s),
        alpha_fp,
        q_work,
        rescale_log2_threshold,
        ..first
    }
}

/// A receipt score lifted from scale generation `from` to `to` by the published
/// factors; `None` when one is missing.
fn lift(factors: &HashMap<u16, u128>, score: u128, from: u16, to: u16) -> Option<u128> {
    let mut s = score;
    for g in u32::from(from) + 1..=u32::from(to) {
        s = apply_rescale(s, *factors.get(&(g as u16))?);
    }
    Some(s)
}

/// The scale generation each snapshot on a path is at, by the rescales the hub
/// published: a rescale applies from its `at_snapshot_seq` on.
#[derive(Default)]
struct Generations(BTreeMap<u32, u16>);

impl Generations {
    fn add(&mut self, r: &Rescale) {
        let g = self.0.entry(r.at_snapshot_seq).or_insert(r.scale_gen_new);
        *g = (*g).max(r.scale_gen_new);
    }

    fn at(&self, seq: u32) -> u16 {
        self.0.range(..=seq).map(|(_, g)| *g).max().unwrap_or(0)
    }
}

#[derive(Clone)]
struct SnapView {
    header: SnapshotHeader,
    header_hex: String,
    leaf: Option<LedgerLeaf>,
}

/// Run the rules once for one path: 1 to 7 and 10 on the federation path; 1
/// to 5, 8 and 9 on the upstream path. A first run's: nothing remembered of the hub.
pub fn audit(cfg: &AuditConfig, src: &dyn Sources) -> Result<Report> {
    audit_with(cfg, src, &Memory::default())
}

/// [`audit`], remembering what earlier runs saw of the hub (`[rules] state_file`):
/// the policy it first served, and its terms chain at the last read. The report's
/// `memory` is what to keep for the next run.
pub fn audit_with(cfg: &AuditConfig, src: &dyn Sources, memory: &Memory) -> Result<Report> {
    let mut memory = memory.of(&cfg.hub_npub);
    // `hub_npub` is the key the miner knows; from here on, the one it signs with.
    let keys = hub_keys(&cfg.hub_npub, &cfg.chain, src)?;
    let cfg = &AuditConfig {
        hub_npub: keys.current(),
        ..cfg.clone()
    };
    let path = cfg.path;
    let fed = path == Path::Federation;
    let pq = format!("path={}", path.as_str());
    // What commits a snapshot: a share chain share, or on the upstream path
    // the hub's signed event (or a block's coinbase).
    let by = if fed { "share" } else { "commitment" };
    let mut cx = Ctx {
        work_terms: None,
        report: Report {
            rule7_severity: None,
            hub_npub: cfg.hub_npub,
            miner_npub: cfg.miner_npub,
            path,
            checked_ms: cfg.clock.now_ms(),
            rules: BTreeMap::new(),
            failures: vec![],
            receipts: 0,
            snapshots_checked: 0,
            snapshots_pruned_meanwhile: 0,
            blocks_checked: 0,
            expected_sats: 0,
            received_sats: 0,
            upstream_due_sats: 0,
            upstream_days_checked: 0,
            relay_headers_checked: 0,
            unexplained_blocks: 0,
            unexplained_sats: 0,
            blocks_before_retention: 0,
            fallbacks: Vec::new(),
            terms: vec![],
            upstream_pools: vec![],
            split: None,
            account: None,
            evidence: vec![],
            notes: vec![],
            memory: Memory::default(),
        },
        touched: BTreeMap::new(),
    };
    let hub = &cfg.hub_npub;
    let npub_hex = cfg.miner_npub.hex();

    let info = verified(src.hub_get("/hub", None)?, hub)?;
    if fed {
        check_federation(
            &info,
            cfg.federation_id.as_deref(),
            cfg.genesis_share_hash.as_deref(),
            src,
        )?;
        check_ruleset(&info, cfg, src)?;
        if !src.reads_share_chain()
            && (info["mode"] == "federated" || !info["federation_id"].is_null())
        {
            cx.report.notes.push(
                "the hub is on a federation, and this auditor reads no share chain (set \
                 p2pool_api to a HashBridge node's read API): blocks that pay it through \
                 share windows are not audited, and rules 5 to 7 judge none of them"
                    .into(),
            );
        }
    }
    // What `/hub` says decides rule 5's numbers and the audit's reach, so it is held
    // to what this auditor first saw, and to what Bitcoin and the miner allow.
    let seen_ms = cx.report.checked_ms;
    let max_interval_days = cfg.max_interval_days.unwrap_or(MAX_INTERVAL_DAYS);
    let served_interval_days = info["distribution"]["interval_days"]
        .as_f64()
        .filter(|d| d.is_finite())
        .unwrap_or(0.0)
        .max(0.0);
    if served_interval_days > f64::from(max_interval_days) {
        cx.report.notes.push(format!(
            "the hub distributes every {served_interval_days} days, more than [rules] \
             max_interval_days ({max_interval_days}): rule 5 counts an upstream due \
             {max_interval_days} days after it settles. Raise it if you accept the hub's \
             interval"
        ));
    }
    // Anything a hub sends is bounded before it is held.
    let served_alpha = match served_alpha_fp(&info["alpha_fp"]) {
        Ok(alpha) => alpha,
        Err(why) => {
            cx.fail(7, None, why);
            None
        }
    };
    let served_rescale_thresh = match &info["rescale_log2_threshold"] {
        Value::Null => None,
        v => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
            Some(t) if t <= MAX_RESCALE_LOG2_THRESHOLD => Some(t),
            Some(t) => {
                cx.fail(
                    7,
                    None,
                    format!(
                        "the hub advertises rescale_log2_threshold={t} above the maximum {MAX_RESCALE_LOG2_THRESHOLD}"
                    ),
                );
                None
            }
            None => {
                cx.fail(
                    7,
                    None,
                    format!("the hub advertises malformed rescale_log2_threshold={v}"),
                );
                None
            }
        },
    };
    let q_work = info["q_work"].as_str().and_then(|q| q.parse::<u128>().ok());
    let policy = pinned_policy(
        &mut cx,
        &mut memory,
        state::HubPolicy {
            seen_ms,
            fee_bps: bps(&info, "fee_bps"),
            donation_bps: bps(&info, "donation_bps"),
            tolerance_sats: str_u64(&info["distribution"], "min_sats")
                .max(str_u64(&info["distribution"], "dust_sats")),
            receipts_retention_days: info["receipts_retention_days"].as_u64().unwrap_or(30),
            // A fraction of a day in the hub's config; whole seconds from here on, and
            // no more than the miner allows.
            interval_s: (served_interval_days.min(f64::from(max_interval_days))
                * split::DAY_MS as f64
                / 1000.0)
                .ceil() as u64,
            alpha_fp: served_alpha,
            q_work,
            rescale_log2_threshold: served_rescale_thresh,
        },
    );
    if info["scoring_version"] == 2 {
        match (
            policy.q_work,
            policy.alpha_fp,
            policy.rescale_log2_threshold,
        ) {
            (Some(q), Some(alpha), Some(threshold))
                if Some(q) == q_work
                    && Some(alpha) == served_alpha
                    && Some(threshold) == served_rescale_thresh
                    && threshold <= MAX_RESCALE_LOG2_THRESHOLD
                    && hubledger::scoring::valid_work_terms(q, alpha) =>
            {
                cx.work_terms = Some(work_clock::Terms {
                    q,
                    alpha,
                    threshold,
                });
            }
            _ => cx.fail(7, None, "malformed or changed work clock terms"),
        }
    } else if policy.q_work.is_some() || !info["q_work"].is_null() {
        cx.fail(7, None, "work clock requires signed v2 scoring terms");
    }
    if let Some(thresh) = policy.rescale_log2_threshold {
        if thresh > MAX_RESCALE_LOG2_THRESHOLD {
            cx.fail(
                7,
                None,
                format!(
                    "the hub advertises rescale_log2_threshold={thresh} above the maximum {MAX_RESCALE_LOG2_THRESHOLD}"
                ),
            );
        }
    }
    let fee_bps = policy.fee_bps;
    // A leaf's committed rate must be the miner's own, or for a miner without one no
    // more than the hub's default first seen; upstream dues are priced at one that is.
    let rates = Rates {
        own: cfg.donation_bps,
        default: policy.donation_bps,
    };
    let my_bps = rates.mine();
    let maturity = str_u64(&info, "coinbase_maturity").min(u64::from(COINBASE_MATURITY)) as u32;
    let max_unpaid = cfg.max_unpaid_sats.unwrap_or(MAX_UNPAID_SATS);
    let tolerance_sats = policy.tolerance_sats.min(max_unpaid);
    if policy.tolerance_sats > max_unpaid && cfg.expected_script.is_some() {
        cx.report.notes.push(format!(
            "the hub pays a balance once it reaches {} sats, more than [rules] max_unpaid_sats \
             ({max_unpaid}): rule 5 fails whenever your unpaid due is between them. Raise it if \
             you accept the hub's minimum",
            policy.tolerance_sats
        ));
    }

    // ---- receipts (rule 2) ----
    let mut receipts: Vec<(u64, Receipt)> = Vec::new();
    let mut since = 0u64;
    let mut pages = Pages::new(format!("/receipts?{pq}"));
    // The hub's time on the last page: every receipt issued before it was served.
    let mut receipts_read_ms: u64;
    loop {
        let env = match src.hub_get(
            &format!("/receipts/{npub_hex}?{pq}&since={since}&limit=1000"),
            None,
        ) {
            Ok(env) => env,
            // A hub with no upstream path says so; one that had one, or says it has,
            // cannot.
            Err(SourceError::NotFound(b)) if !fed && since == 0 => {
                match upstream_path_owed(&info, &memory, hub, src)? {
                    Some(why) => {
                        cx.fail(
                            8,
                            None,
                            format!("{why}, and answers that it has no upstream path"),
                        );
                        cx.report.notes.extend(src.notes());
                        return Ok(finish(cx, memory));
                    }
                    None => return Err(SourceError::NotFound(b).into()),
                }
            }
            Err(e) => return Err(e.into()),
        };
        receipts_read_ms = env.signed_at_ms;
        let body = verified(env, hub)?;
        let page = body["receipts"].as_array().cloned().unwrap_or_default();
        for r in &page {
            let seq = r["seq"].as_u64().unwrap_or(0);
            match served_receipt(cfg, &keys, path, r, receipts_read_ms) {
                Ok(rc) => receipts.push((seq, rc)),
                Err(why) => cx.fail(2, None, format!("receipt seq {seq} {why}")),
            }
        }
        match pages.next(page.len(), body["next"].as_u64())? {
            Some(n) => since = n,
            None => break,
        }
    }
    if !fed {
        memory.upstream_seen_ms.get_or_insert(seen_ms);
    }
    receipts.sort_by_key(|r| r.0);
    cx.report.receipts = receipts.len();

    let rescales_body = verified(src.hub_get(&format!("/rescales?{pq}"), None)?, hub)?;
    let mut factors: HashMap<u16, u128> = HashMap::new(); // scale_gen_new -> factor
    let mut gens = Generations::default();
    for r in rescales_body["rescales"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        let bytes = hex::decode(r["hex"].as_str().unwrap_or("")).unwrap_or_default();
        // A rescale is signed between snapshots `at - 1` and `at`, as a receipt then
        // is, so by the key of the snapshot before: a rotation may take effect at `at`.
        match Rescale::from_bytes(&bytes) {
            Ok(rs)
                if rs.verify()
                    && rs.hub_npub == keys.key_at(path, rs.at_snapshot_seq.saturating_sub(1))
                    && rs.path == path =>
            {
                factors.insert(rs.scale_gen_new, rs.factor_fp);
                gens.add(&rs);
            }
            _ => cx.fail(2, None, "rescale event with a bad signature"),
        }
    }
    let mut prev: Option<&Receipt> = None;
    for (seq, r) in &receipts {
        let before = match prev {
            // The first receipt served may follow ones the hub's retention deleted
            // (receipts_retention_days), so its score need not be one credit: more
            // proves nothing against the hub. Less does, from any start.
            None => r
                .stored_score_after
                .saturating_sub(credit_for(share_weight(r.local_target), r.d_fp_after)),
            Some(p) if p.scale_gen == r.scale_gen => p.stored_score_after,
            Some(p) => match lift(&factors, p.stored_score_after, p.scale_gen, r.scale_gen) {
                Some(v) => v,
                None => {
                    cx.fail(
                        2,
                        Some(r.snapshot_seq),
                        format!(
                            "receipt {seq}: no published rescale to scale_gen {}",
                            r.scale_gen
                        ),
                    );
                    prev = Some(r);
                    continue;
                }
            },
        };
        if let Some(p) = prev {
            if p.scale_gen == r.scale_gen && r.d_fp_after > p.d_fp_after {
                cx.fail(
                    2,
                    Some(r.snapshot_seq),
                    format!("receipt {seq}: D increased without a rescale"),
                );
            }
        }
        let expected = credit_for(share_weight(r.local_target), r.d_fp_after);
        let tol = (expected / 1_000_000)
            .saturating_mul(u128::from(cfg.credit_tolerance_ppm))
            .max(1);
        if r.stored_score_after < before {
            cx.fail(
                2,
                Some(r.snapshot_seq),
                format!(
                    "receipt {seq}: stored score went down ({} -> {})",
                    before, r.stored_score_after
                ),
            );
            let pair: Vec<String> = prev
                .iter()
                .map(|p| hex::encode(p.to_bytes()))
                .chain([hex::encode(r.to_bytes())])
                .collect();
            emit_evidence(
                cfg,
                &mut cx,
                2,
                r.snapshot_seq,
                None,
                json!({ "receipts": pair, "note": "stored score decreased" }),
                src,
            );
        } else {
            let actual = r.stored_score_after - before;
            if actual.abs_diff(expected) > tol {
                let what = if actual > expected {
                    "more than one credit (a receipt is missing)"
                } else {
                    "less than w/D (under-credited)"
                };
                cx.fail(
                    2,
                    Some(r.snapshot_seq),
                    format!("receipt {seq}: credit {actual} vs expected {expected}: {what}"),
                );
                let pair: Vec<String> = prev
                    .iter()
                    .map(|p| hex::encode(p.to_bytes()))
                    .chain([hex::encode(r.to_bytes())])
                    .collect();
                emit_evidence(
                    cfg,
                    &mut cx,
                    2,
                    r.snapshot_seq,
                    None,
                    json!({ "receipts": pair, "expected_credit": expected.to_string(), "actual_credit": actual.to_string() }),
                    src,
                );
            } else {
                cx.pass(2);
            }
        }
        prev = Some(r);
    }
    // ---- Arrangement 2 account receipts (rule 2 + rules 10 & 11) ----
    let acct_fetched = account::fetch_receipts(cfg, &keys, src)?;
    let acct_receipts_err = acct_fetched.failure_message(&format!(
        "/upstream/accounts/{}/receipts",
        cfg.miner_npub.hex()
    ));
    let (mut acct_receipts, acct_read_ms, has_account_endpoint) = match acct_fetched {
        account::EndpointOutcome::Ok(f) => {
            for why in &f.refused {
                cx.fail(2, None, why.clone());
            }
            if !f.receipts.is_empty() && f.refused.is_empty() {
                cx.pass(2);
            }
            (f.receipts, Some(f.read_ms), true)
        }
        _ => (Vec::new(), None, false),
    };
    // H2: reject any AccountReceipt that recycles a share_hash already present
    // in the audited path's receipts (federation or arrangement-1 upstream).
    if !acct_receipts.is_empty() {
        let primary_hashes: HashSet<Key32> = receipts.iter().map(|(_, r)| r.share_hash).collect();
        let mut clean = Vec::with_capacity(acct_receipts.len());
        for (seq, ar) in acct_receipts {
            if primary_hashes.contains(&ar.share_hash) {
                cx.fail(
                    2,
                    None,
                    format!(
                        "account receipt seq {seq} recycles share_hash {} from {} receipts",
                        ar.share_hash.short(),
                        path.as_str()
                    ),
                );
            } else {
                clean.push((seq, ar));
            }
        }
        acct_receipts = clean;
    }
    if !fed {
        cx.report.receipts = cx.report.receipts.saturating_add(acct_receipts.len());
    }

    if let Some(n) = cfg.accepted_shares {
        // The miner's own count covers every path it mined; a split port's
        // worker is receipted on each share's job's path (TDR 06 §5.3), and
        // Arrangement 2 shares receive AccountReceipts (amendment 53).
        let other = match path {
            Path::Federation => Path::Upstream,
            Path::Upstream => Path::Federation,
        };
        let secondary = fetch_receipts(cfg, &keys, src, other)?;
        let mut watermark = receipts_read_ms.min(acct_read_ms.unwrap_or(u64::MAX));
        if let Some(ref rows) = secondary {
            watermark = watermark.min(rows.read_ms);
            for why in &rows.refused {
                cx.fail(2, None, why.clone());
            }
        }
        let mut seen = HashSet::new();
        let mut times = Vec::new();
        for (hash, ms) in receipts
            .iter()
            .map(|(_, r)| (r.share_hash, r.unix_ms))
            .chain(
                secondary
                    .iter()
                    .flat_map(|rows| rows.receipts.iter().map(|r| (r.share_hash, r.unix_ms))),
            )
            .chain(acct_receipts.iter().map(|(_, r)| (r.share_hash, r.unix_ms)))
        {
            if seen.insert(hash) {
                times.push(ms)
            } else {
                cx.fail(2, None, "duplicate receipt share hash across paths");
            }
        }
        let cutoff =
            watermark.saturating_sub(policy.receipts_retention_days.saturating_mul(split::DAY_MS));
        let (from, late, early, slack) = match cfg.accepted_mode {
            AcceptedMode::Live => {
                cx.report.notes.push("Rule 2 live counter checks only the lower bound. Excess receipts are unchecked.".into());
                (None, u64::MAX, None, 0)
            }
            AcceptedMode::Exact => (None, u64::MAX, Some(u64::MAX), 0),
            AcceptedMode::Range { from, to } => (
                from,
                to.saturating_add(60_000),
                to.checked_sub(60_000),
                (4 + n / 200).min(32),
            ),
        };
        let count = |end| {
            times
                .iter()
                .filter(|&&ms| ms >= from.unwrap_or(0) && ms <= end)
                .count() as u64
        };
        let issued = count(late);
        let excess = early.map(count).unwrap_or_default();
        let predates = times.iter().min().is_some_and(|&t| t < cutoff);
        if matches!(cfg.accepted_mode, AcceptedMode::Range { .. }) && watermark <= late {
            cx.not_judged(
                2,
                format!("Rule 2 receipt watermark {watermark} must pass {late}"),
            );
        } else if cfg.accepted_mode != AcceptedMode::Exact
            && (from.is_some_and(|f| f < cutoff) || (from.is_none() && predates && issued < n))
        {
            cx.not_judged(2, "Rule 2 counter predates available receipt retention");
        } else if issued < n {
            cx.fail(2,None,format!("receipt parity: {n} shares accepted, {issued} receipts issued (receipts withheld)"));
        } else if excess > n.saturating_add(slack) {
            cx.fail(2,None,format!("receipt parity: {n} shares accepted, {excess} excess-window receipts issued (exceeds in-flight slack {slack})"));
        } else {
            cx.pass(2);
        }
    }

    // ---- snapshots the hub committed (rules 1, 3, 4): on the federation path
    // what the sharechain shows, on the upstream path what the hub signed ----
    // On the upstream path the snapshot list is read once, here: rule 9's closing
    // snapshots come from the same list rules 1 to 5 checked.
    let (hub_shares, prunable, listed) = if fed {
        (src.fed_hub_shares(hub)?, HashSet::new(), None)
    } else {
        let (shares, prunable, listed) = upstream_commitments(&keys, src, &mut cx)?;
        (shares, prunable, Some(listed))
    };
    // seq -> every (root, share) that committed it; a P2Poolv2 window pays many
    // shares of one snapshot, and each must carry its root.
    let mut committed: BTreeMap<u32, Vec<(Key32, Key32)>> = BTreeMap::new();
    for s in &hub_shares {
        committed
            .entry(s.snapshot_seq)
            .or_default()
            .push((s.hub_ledger_root, s.share_hash));
    }
    let mut snaps: HashMap<u32, SnapView> = HashMap::new();
    let mut prior_clock: Option<SnapshotHeader> = None;
    for (&seq, commits) in &committed {
        let (_, share) = commits[0];
        let view = match load_snapshot(src, &keys, path, seq, &npub_hex) {
            Ok(v) => v,
            Err(_) if seq == node::UNLISTED_SEQ => {
                cx.fail(
                    3,
                    None,
                    format!(
                        "block {} pays the hub and commits a root, but the hub does not account for it",
                        share.short()
                    ),
                );
                continue;
            }
            Err(e) if pruned_since_listed(&prunable, seq, &e) => {
                cx.report.snapshots_pruned_meanwhile += 1;
                continue;
            }
            Err(e) => {
                cx.fail(
                    3,
                    Some(seq),
                    format!(
                        "snapshot {seq} (committed by {by} {}) not served: {e}",
                        share.short()
                    ),
                );
                continue;
            }
        };
        cx.report.snapshots_checked += 1;
        let snap_root = Key32(view.0.header.hub_ledger_root());
        if let Some(&(root, share)) = commits.iter().find(|(r, _)| *r != snap_root) {
            cx.fail(
                3,
                Some(seq),
                format!(
                    "snapshot {seq}: header hash does not match the root committed in {by} {}",
                    share.short()
                ),
            );
            emit_evidence(
                cfg,
                &mut cx,
                3,
                seq,
                Some(share),
                json!({ "header": view.0.header_hex, "committed_root": root }),
                src,
            );
            continue;
        }
        let header = &view.0.header;
        if let Some(terms) = cx.work_terms {
            if let Err(why) = terms.clock(header) {
                cx.fail(7, Some(seq), why);
            } else if let Some(prior) = &prior_clock {
                match terms.checked(prior, header, &factors) {
                    Err(why) => {
                        cx.fail(7, Some(seq), why);
                        emit_evidence(
                            cfg,
                            &mut cx,
                            7,
                            seq,
                            Some(share),
                            json!({
                                "previous_header":hex::encode(prior.to_bytes()),
                                "header":view.0.header_hex, "reason":why
                            }),
                            src,
                        );
                    }
                    Ok(None) => cx.not_judged(7, "work clock missing signed rescale"),
                    Ok(Some(_)) => {}
                }
            }
        } else if header.clock.is_some() {
            cx.fail(7, Some(seq), "work clock without pinned v2 scoring terms");
        }
        prior_clock = Some(header.clone());
        cx.pass(3);
        judge_leaf(
            cfg,
            &mut cx,
            src,
            &view.0,
            view.1,
            &receipts,
            &factors,
            &gens,
            Some(share),
        );
        match &view.0.leaf {
            None => {}
            Some(leaf) => {
                // Rule 5: the leaf pays the bound script (on the upstream
                // path too: mode A pays upstream dues where the leaf says).
                if let Some(exp) = cfg.expected_script.as_ref() {
                    if &leaf.payout_script != exp {
                        cx.fail(
                            5,
                            Some(seq),
                            format!(
                                "snapshot {seq}: leaf pays script {} instead of the bound {}",
                                hex::encode(&leaf.payout_script),
                                hex::encode(exp)
                            ),
                        );
                        emit_evidence(
                            cfg,
                            &mut cx,
                            5,
                            seq,
                            Some(share),
                            json!({ "header": view.0.header_hex, "leaf": hex::encode(leaf.to_bytes()), "bound_script": hex::encode(exp) }),
                            src,
                        );
                    }
                }
                // Amendment 15: a version-2 leaf commits the rate its list and
                // split use, and it must be the miner's (`Rates`). On the upstream
                // path the leaf current at a day's close gives the day's rate.
                if let Some(b) = leaf.donation_bps.filter(|b| !rates.allows(*b)) {
                    cx.fail(
                        5,
                        Some(seq),
                        format!("snapshot {seq}: {}", rates.refusal(b)),
                    );
                    emit_evidence(
                        cfg,
                        &mut cx,
                        5,
                        seq,
                        Some(share),
                        json!({ "header": view.0.header_hex, "leaf": hex::encode(leaf.to_bytes()), "committed_bps": b, "miner_bps": my_bps }),
                        src,
                    );
                }
            }
        }
        snaps.insert(seq, view.0);
    }

    check_receipt_snapshot_bounds(
        path,
        &keys,
        src,
        &receipts,
        &committed,
        &snaps,
        listed.as_deref(),
        &mut cx,
    )?;

    compare_relay_headers(cfg, &keys, src, &snaps, &mut cx);

    if fed {
        let unexplained = src.unexplained_blocks();
        cx.report.unexplained_blocks = unexplained.len();
        cx.report.unexplained_sats = unexplained.iter().fold(0u64, |a, b| a.saturating_add(b.1));
        cx.report.blocks_before_retention = src.blocks_before_retention();
        for (block, sats) in &unexplained {
            tracing::warn!(block = %block.short(), sats, "a block pays the hub, and nothing here explains its coinbase");
        }
        for (block, height, why) in src.malformed_blocks() {
            cx.fail(
                6,
                None,
                format!(
                    "block {} at height {height} failed window attribution: {why}",
                    block.hex()
                ),
            );
            emit_evidence(
                cfg,
                &mut cx,
                6,
                0,
                Some(block),
                json!({
                    "block": block.hex(),
                    "height": height,
                    "error": why,
                    "note": "hub's federated block coinbase violates the sharechain window payout rule",
                }),
                src,
            );
        }
    }

    // ---- rule 6: listed as committed (F1) ----
    // Only the scripts the node takes in a list (`payee::check_list`); the hub
    // pays any other from its ledger.
    let listable = cfg
        .expected_script
        .as_ref()
        .filter(|s| fed && hubledger::btc::is_standard_payout_script(s));
    if let Some(script) = listable {
        let limits = cfg
            .limits
            .unwrap_or_else(|| fed_sidecar::payee::Limits::for_chain(&cfg.chain));
        for s in hub_shares.iter().filter(|s| !s.is_block) {
            let Some(list) = src.share_payees(&s.share_hash) else {
                continue;
            };
            // An empty list leaves every leaf to the ledger, which rule 5 checks.
            let Some(leaf) = snaps.get(&s.snapshot_seq).and_then(|v| v.leaf.as_ref()) else {
                continue;
            };
            if list.is_empty() {
                continue;
            }
            let total = snaps[&s.snapshot_seq].header.total_stored;
            // The rate the leaf commits (version 2, which rule 5 holds to the
            // miner's), else the miner's own.
            let bps = leaf.donation_bps.unwrap_or(my_bps);
            let due = if total == 0 {
                0
            } else {
                let n = (U256::from(leaf.stored_score)
                    * U256::from(10_000 - bps.min(10_000))
                    * U256::from(10_000 - fee_bps.min(10_000)))
                    << 32;
                // A leaf above its snapshot's total is the hub's own contradiction:
                // the most a part can be, not a wrapped number.
                let d = n / (U256::from(total) * U256::from(100_000_000u64));
                if d > U256::from(u128::MAX) {
                    u128::MAX
                } else {
                    d.low_u128()
                }
            };
            let listed = list.iter().find(|p| &p.script == script).map(|p| p.part);
            let cut_off =
                list.len() >= limits.max_payees && list.iter().all(|p| u128::from(p.part) >= due);
            let ok = match listed {
                Some(part) => u128::from(part) >= due,
                None => due == 0 || cut_off,
            };
            if ok {
                cx.pass(6);
                continue;
            }
            cx.fail(
                6,
                Some(s.snapshot_seq),
                format!(
                    "share {} lists this miner at {} of 2^32, the snapshot gives {due}",
                    s.share_hash.short(),
                    listed.map_or("nothing".to_string(), |p| p.to_string())
                ),
            );
            emit_evidence(
                cfg,
                &mut cx,
                6,
                s.snapshot_seq,
                Some(s.share_hash),
                json!({
                    "listed_part": listed,
                    "due_part": due.to_string(),
                    "payees": list.len(),
                    "header": snaps[&s.snapshot_seq].header_hex,
                    "leaf": hex::encode(leaf.to_bytes()),
                }),
                src,
            );
        }
    }

    // ---- rule 7: work conserved (F2) ----
    // Rule 1 freshness: hub-shares mined after a miner receipt must commit a
    // current snapshot (within JOBS_KEPT = 8 job lag), preventing a hub from
    // freezing on an old ledger root to exclude newer miners.
    if fed {
        check_snapshot_freshness(&hub_shares, &receipts, cx.report.checked_ms, &mut cx);
        let fallbacks = fallbacks(hub, src)?;
        work_conserved(
            hub,
            &hub_shares,
            &snaps,
            &fallbacks,
            &factors,
            &receipts,
            src,
            &mut cx,
        );
        cx.report.fallbacks = fallbacks;
    }

    // The miner's upstream receipts, which the federation audit reads for
    // rule 5's upstream dues and rule 10. Whether the hub has an upstream path is
    // what its API answers, not what `/hub` lists: a hub that left it out of
    // `paths` would put its upstream dues and the split out of reach. Nor does an
    // answer that it has none, from a hub that had one, lists one, or publishes
    // upstream terms (`upstream_path_owed`).
    let mut path_gone = false;
    let upstream_read = if fed
        && (cfg.expected_script.is_some()
            || cfg.split.is_some()
            || cfg.account.is_some()
            || !acct_receipts.is_empty())
    {
        let read = fetch_receipts(cfg, &keys, src, Path::Upstream)?;
        match &read {
            Some(f) => {
                memory.upstream_seen_ms.get_or_insert(seen_ms);
                for why in &f.refused {
                    cx.fail(2, None, why.clone());
                }
            }
            None => {
                if let Some(why) = upstream_path_owed(&info, &memory, hub, src)? {
                    path_gone = true;
                    let why = format!("{why}, and answers that it has no upstream path");
                    if cfg.expected_script.is_some() {
                        cx.fail(
                            5,
                            None,
                            format!("{why}: its upstream dues are out of this audit's reach"),
                        );
                    }
                    if cfg.split.is_some() {
                        cx.fail(
                            10,
                            None,
                            format!("{why}: the miner's split cannot be checked"),
                        );
                    }
                }
            }
        }
        read
    } else {
        None
    };
    let has_upstream_receipts_api = upstream_read.is_some();
    let serves_upstream = has_upstream_receipts_api || has_account_endpoint || !fed;
    let Fetched {
        receipts: up_receipts,
        seqs: up_seqs,
        read_ms: up_read_ms,
        ..
    } = upstream_read.unwrap_or_default();
    if fed && !up_receipts.is_empty() {
        let up_pairs: Vec<(u64, Receipt)> = up_seqs
            .into_iter()
            .zip(up_receipts.iter().cloned())
            .collect();
        check_receipt_snapshot_bounds(
            Path::Upstream,
            &keys,
            src,
            &up_pairs,
            &BTreeMap::new(),
            &HashMap::new(),
            None,
            &mut cx,
        )?;
    }

    // H2: cross-path share_hash deduplication against the *other* path's receipts
    // (arrangement-1 upstream receipts on a federation audit, or federation receipts
    // on an upstream audit).
    if !acct_receipts.is_empty() {
        let other_hashes: HashSet<Key32> = if fed {
            up_receipts.iter().map(|r| r.share_hash).collect()
        } else {
            fetch_receipts(cfg, &keys, src, Path::Federation)?
                .map(|f| f.receipts.into_iter().map(|r| r.share_hash).collect())
                .unwrap_or_default()
        };
        if !other_hashes.is_empty() {
            let other_label = if fed { "upstream" } else { "federation" };
            let mut clean = Vec::with_capacity(acct_receipts.len());
            for (seq, ar) in acct_receipts {
                if other_hashes.contains(&ar.share_hash) {
                    cx.fail(
                        2,
                        None,
                        format!(
                            "account receipt seq {seq} recycles share_hash {} from {other_label} receipts",
                            ar.share_hash.short(),
                        ),
                    );
                } else {
                    clean.push((seq, ar));
                }
            }
            acct_receipts = clean;
        }
    }

    // M1: clamp account endpoint queries to the hub's published receipt retention
    // window (`today - retention_days`, aligned on a UTC day boundary).
    let retention_days = policy.receipts_retention_days.max(1);
    let today_day = cfg.clock.now_ms() / split::DAY_MS;
    let retention_from_ms = today_day
        .saturating_sub(retention_days)
        .saturating_mul(split::DAY_MS);

    let need_account_meta = serves_upstream || cfg.account.is_some() || !acct_receipts.is_empty();
    let primary_pools = if need_account_meta {
        account::fetch_primary_pools(cfg, &keys, src, &info)?
    } else {
        account::PrimaryPools::default()
    };
    let acct_summary_outcome =
        if cfg.account.is_some() || (fed && cfg.split.is_some() && !acct_receipts.is_empty()) {
            account::fetch_summary(cfg, src, retention_from_ms)?
        } else {
            account::EndpointOutcome::NotFound("not requested".into())
        };
    let acct_pool_shares_outcome = if cfg.account.is_some() {
        account::fetch_pool_shares(cfg, src, retention_from_ms)?
    } else {
        account::EndpointOutcome::NotFound("not requested".into())
    };

    // ---- Arrangement consistency checks (B#6, M6, L1, L2) ----
    // Run on BOTH federation and standalone/100%-upstream audits, with or without
    // `--split`, scoped to receipts within the active retention window (and optional
    // `[miner] account_since_ms`).
    if need_account_meta {
        let scope_from_ms = retention_from_ms.max(cfg.account_since_ms.unwrap_or(0));
        let arr1_in_scope = if fed {
            up_receipts
                .iter()
                .filter(|r| r.unix_ms >= scope_from_ms)
                .count()
        } else {
            receipts
                .iter()
                .filter(|(_, r)| r.unix_ms >= scope_from_ms)
                .count()
        };
        if let Some(pool_user) = cfg.account.as_deref() {
            if arr1_in_scope > 0 {
                cx.fail(
                    10,
                    None,
                    format!(
                        "miner declared pool account {pool_user:?}, but hub issued {arr1_in_scope} \
                         arrangement-1 upstream receipts (mined its own account)"
                    ),
                );
            }
            for &(seq, ref ar) in &acct_receipts {
                if ar.unix_ms < scope_from_ms {
                    continue;
                }
                match primary_pools.expected_aid_at(ar.unix_ms, pool_user) {
                    Some((exp, pool_name)) => {
                        if ar.account_id != exp {
                            cx.fail(
                                10,
                                None,
                                format!(
                                    "account receipt seq {seq} names account {}, expected {} ({pool_name}/{pool_user})",
                                    ar.account_id.short(),
                                    exp.short(),
                                ),
                            );
                        }
                    }
                    None => {
                        cx.fail(
                            10,
                            None,
                            "hub issued account receipts but /hub and /upstream/terms name no primary upstream pool",
                        );
                    }
                }
            }
        } else {
            let acct_in_scope = acct_receipts
                .iter()
                .filter(|(_, r)| r.unix_ms >= scope_from_ms)
                .count();
            if acct_in_scope > 0 {
                cx.fail(
                    10,
                    None,
                    format!(
                        "miner declared no pool account, but hub issued {acct_in_scope} arrangement-2 account receipts"
                    ),
                );
            }
        }
    }

    // ---- rule 10: the split (U3, TDR 06 §5.8, B#6 amendment 53) ----
    if let (true, Some(declared)) = (fed, cfg.split) {
        if !serves_upstream {
            // A split that sends work upstream, on a hub with nowhere to send it.
            if let (false, hub_api::split::Split::Fixed(b @ 1..)) = (path_gone, declared) {
                cx.fail(
                    10,
                    None,
                    format!(
                        "the miner's split sends {:.2}% of its work upstream, and the hub has no \
                         upstream path",
                        f64::from(b) / 100.0
                    ),
                );
            }
            cx.report.split = Some(split::SplitReport {
                declared: declared.label(),
                notes: vec!["the hub serves no upstream path".into()],
                ..Default::default()
            });
        } else {
            // Both paths up to the earlier read: the rules above can take
            // minutes, and the later read holds work the earlier one could not
            // (lab, 2026-11-01: 89% upstream read for a miner at 70%).
            let mut until = receipts_read_ms;
            if has_upstream_receipts_api {
                until = until.min(up_read_ms);
            }
            if let Some(ar_ms) = acct_read_ms {
                until = until.min(ar_ms);
            }
            let mine: Vec<Receipt> = receipts
                .iter()
                .map(|r| r.1.clone())
                .filter(|r| r.unix_ms < until)
                .collect();
            let mut up_items: Vec<(u64, u32)> = up_receipts
                .iter()
                .filter(|r| r.unix_ms < until)
                .map(|r| (r.unix_ms, r.local_target))
                .collect();
            up_items.extend(
                acct_receipts
                    .iter()
                    .map(|(_, r)| r)
                    .filter(|r| r.unix_ms < until)
                    .map(|r| (r.unix_ms, r.local_target)),
            );
            // M2: for an Arrangement 2 miner, ONLY that account's own
            // `account_outages` apply under the single daily cap (skip hub
            // Arrangement 1 `/upstream/outages` completely).
            let acct_outages: Option<Vec<split::Outage>> = cfg.account.as_deref().map(|pu| {
                let allowed_aids = primary_pools.all_aids(pu);
                acct_summary_outcome
                    .as_ok()
                    .map(|s| {
                        s.outages
                            .iter()
                            .filter(|(aid, _)| {
                                allowed_aids.is_empty() || allowed_aids.contains(aid)
                            })
                            .map(|(_, o)| o.clone())
                            .collect()
                    })
                    .unwrap_or_default()
            });
            let mut c = split::check(
                cfg,
                &keys,
                src,
                policy.receipts_retention_days,
                info["template_refresh_secs"].as_u64().unwrap_or(30),
                declared,
                &mine,
                &up_items,
                acct_outages.as_deref(),
            )?;
            if cfg.account.is_some() && cfg.pool_days_file.is_none() {
                let note = "arrangement 2 split verification rests on the hub's signed \
                            AccountReceipts alone; supply --pool-days-file (rule 11b) to bind \
                            receipted account work to the pool's statement"
                    .to_string();
                c.report.notes.push(note.clone());
                cx.report.notes.push(note);
            }
            for f in &c.failures {
                cx.fail(10, None, f.clone());
            }
            if c.failures.is_empty() && c.uncertain {
                cx.not_judged(
                    10,
                    "Rule 10 unresolved routing quantum or unavailable target",
                );
            } else if c.failures.is_empty() && c.judged > 0 {
                cx.pass(10);
            } else if !c.failures.is_empty() {
                let days: Vec<&split::SplitDay> = c
                    .report
                    .days
                    .iter()
                    .filter(|d| d.fails == Some(true))
                    .collect();
                emit_evidence(
                    cfg,
                    &mut cx,
                    10,
                    0,
                    None,
                    json!({ "declared": c.report.declared, "days": days, "period": c.report.period, "outages": c.report.outages, "note": "the miner's receipted work per path against its split" }),
                    src,
                );
            }
            cx.report.split = Some(c.report);
        }
    }

    // ---- rule 11: account delivery (B#6, amendment 53) ----
    if let Some(pool_user) = cfg.account.as_deref() {
        let c = account::check(
            cfg,
            pool_user,
            &primary_pools,
            &acct_receipts,
            acct_read_ms,
            acct_receipts_err,
            &acct_summary_outcome,
            &acct_pool_shares_outcome,
            retention_from_ms,
        )?;
        for f in &c.failures {
            cx.fail(11, None, f.clone());
        }
        if c.failures.is_empty() && c.judged {
            cx.pass(11);
        } else if !c.failures.is_empty() {
            emit_evidence(
                cfg,
                &mut cx,
                11,
                0,
                None,
                json!({
                    "account_id": c.report.account_id,
                    "pool": c.report.pool,
                    "days_checked": c.report.days_checked,
                    "findings": c.failures,
                    "note": "arrangement-2 account delivery check (rule 11)",
                }),
                src,
            );
        }
        cx.report.notes.extend(c.report.notes.iter().cloned());
        cx.report.account = Some(c.report);
    }

    // ---- rule 12: mode B eHash (amendment 54) ----
    let eh = {
        let g = ehash::Given {
            keys: &keys,
            info: &info,
            kept: memory.ehash.as_ref(),
            interval_ms: policy.interval_s.saturating_mul(1000),
            tip: src.chain_tip()?,
        };
        ehash::check(cfg, src, &g)?
    };
    cx.report.notes.extend(eh.notes.iter().cloned());
    if let Some(s) = &eh.seen {
        memory.ehash = Some(s.clone());
    }
    if eh.ran {
        for f in &eh.findings {
            cx.fail(12, None, f.clone());
        }
        if eh.findings.is_empty() {
            cx.pass(12);
        } else {
            emit_evidence(
                cfg,
                &mut cx,
                12,
                0,
                None,
                json!({
                    "findings": eh.findings,
                    "issuances_checked": eh.issuances_checked,
                    "redemptions_checked": eh.redemptions_checked,
                    "note": "mode B eHash: issuances, signatures, liabilities and redemptions (rule 12)",
                }),
                src,
            );
        }
    }
    // A mode B balance is the miner's to mint for the hub's hold: rule 5 waits it out.
    let hold_ms = if eh.mode_b { eh.hold_ms } else { 0 };

    // ---- rules 8 and 9: upstream terms and obligations (TDR 06 step 5) ----
    // On the upstream path for themselves; on the federation path for the
    // upstream dues rule 5 adds to the federation's.
    let ctx = upstream::Given {
        keys: &keys,
        interval_s: policy.interval_s.saturating_add(hold_ms / 1000),
        max_settle_days: cfg.max_settle_days.unwrap_or(MAX_SETTLE_DAYS),
        rates,
        listed: listed.as_deref(),
        last_read: memory.terms_read.as_ref(),
        kept: memory
            .upstream_dues
            .as_ref()
            .filter(|k| k.miner == cfg.miner_npub),
        // Read once the chain is scanned, as rule 3 above has.
        payments_from: src.payments_from_height(),
        hub_has_fpps_pool: (!info["upstream"]["pool"].is_null()
            && info["upstream"]["pool"].as_str() != Some(""))
            || info["upstream"]["pools"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
            || (!info["upstream_pool"].is_null() && info["upstream_pool"].as_str() != Some("")),
    };
    let up = if !fed {
        let rs: Vec<Receipt> = receipts.iter().map(|r| r.1.clone()).collect();
        upstream::check(cfg, src, &ctx, &rs)?
    } else if has_upstream_receipts_api && cfg.expected_script.is_some() {
        upstream::check(cfg, src, &ctx, &up_receipts)?
    } else {
        None
    };
    if let Some(u) = &up {
        // The chain as read now is what a version backdated before the next read
        // is held to; one with findings is not kept, so they stand again.
        if u.rule8.is_empty() {
            memory.terms_read = u.read.clone();
        }
        memory.upstream_dues = Some(state::KeptDues {
            miner: cfg.miner_npub,
            days: u.kept.clone(),
        });
        for (seq, d) in &u.rule5 {
            cx.fail(5, *seq, d.clone());
        }
        // The federation audit's upstream dues rest on the terms too, so a terms
        // chain rule 8 fails is said there as well.
        if fed {
            for (seq, d) in &u.rule8 {
                cx.fail(8, *seq, d.clone());
            }
        }
        cx.report.notes.extend(u.notes.iter().cloned());
    }
    if let (false, Some(u)) = (fed, &up) {
        for (seq, d) in &u.rule8 {
            cx.fail(8, *seq, d.clone());
        }
        if u.rule8.is_empty() {
            cx.pass(8);
        } else {
            emit_evidence(
                cfg,
                &mut cx,
                8,
                0,
                None,
                json!({ "terms": u.events, "findings": u.rule8.iter().map(|f| &f.1).collect::<Vec<_>>() }),
                src,
            );
        }
        for (seq, d) in &u.rule9 {
            cx.fail(9, *seq, d.clone());
        }
        if u.rule9.is_empty() && u.checked9 > 0 {
            cx.pass(9);
        } else if !u.rule9.is_empty() {
            let days: Vec<Value> = u
                .days
                .iter()
                .filter(|d| d.due.is_some_and(|o| d.hub_net.is_none_or(|h| h < o.net)))
                .map(|d| {
                    json!({
                        "day": d.day,
                        "terms_seq": d.seq,
                        "work": d.work.to_string(),
                        "receipts": d.receipts,
                        "rate": d.rate,
                        "snapshot_seq": d.snapshot_seq,
                        "donation_bps": d.donation_bps,
                        "due": d.due,
                        "hub_net_sats": d.hub_net,
                    })
                })
                .collect();
            emit_evidence(
                cfg,
                &mut cx,
                9,
                0,
                None,
                json!({ "days": days, "note": "upstream due recomputed from receipts and the chain (hb-fpps-1)" }),
                src,
            );
        }
        cx.report.upstream_days_checked = u.checked9;
        cx.report.terms = u.events.clone();
        if let Some(t) = u
            .events
            .iter()
            .rev()
            .find_map(|ev| hubledger::fpps::parse_terms_event_by(&keys.all(), ev).ok())
        {
            cx.report.upstream_pools =
                upstream::pools_seen(&t, &hub_api::pools::PoolList::builtin(&cfg.chain));
        }
    }

    // ---- rule 5: paid as committed ----
    if let Some(script) = cfg.expected_script.as_ref() {
        let tip = src.chain_tip()?;
        let blocks: Vec<BlockRecord> = if fed { src.fed_blocks()? } else { vec![] };
        let mut expected = 0u64;
        let mut first_block: Option<Key32> = None;
        // Snapshots rule 3 did not load are asked for once each: a P2Poolv2 window
        // pays the same shares in block after block (lab, 2026-11-01: a block per
        // share, and a request per paid share ran for hours). Their leaves set dues
        // too, so rules 1 and 4 hold them as they do the others.
        let mut late: HashMap<u32, Option<SnapView>> = HashMap::new();
        let mut unserved: BTreeMap<u32, usize> = BTreeMap::new();
        let mut foreign: BTreeMap<u32, usize> = BTreeMap::new();
        // A mode B miner's due counts once the hold has passed since grace ended: the
        // last height whose block is that old (by its header's time, else by ten
        // minutes a block).
        let held_to: Option<u32> = if hold_ms == 0 {
            Some(tip)
        } else {
            let before = cfg.clock.now_ms().saturating_sub(hold_ms) / 1000;
            match ehash::last_height_by(src, tip, before) {
                Some(h) => h,
                None => tip.checked_sub(u32::try_from(hold_ms / 600_000).unwrap_or(u32::MAX)),
            }
        };
        for b in blocks.iter().filter(|b| {
            let at = b
                .height
                .saturating_add(maturity)
                .saturating_add(cfg.grace_blocks);
            b.matured && at <= tip && held_to.is_some_and(|h| at <= h)
        }) {
            let Some(hp) = b.hubs.iter().find(|h| &h.hub_npub == hub) else {
                continue;
            };
            cx.report.blocks_checked += 1;
            first_block.get_or_insert(b.block_hash);
            // Match Engine::begin_payout (amendment 26): within one block, hub-shares
            // sharing `(snapshot_seq, paid_on_chain)` sum `sats` first and floor once
            // per snapshot rather than per share.
            let mut by_snapshot: BTreeMap<(u32, &[Vec<u8>]), u64> = BTreeMap::new();
            for ps in &hp.shares {
                let view = match snaps.get(&ps.snapshot_seq) {
                    Some(v) => Some(v),
                    None => {
                        if let Entry::Vacant(slot) = late.entry(ps.snapshot_seq) {
                            let loaded =
                                load_snapshot(src, &keys, path, ps.snapshot_seq, &npub_hex).ok();
                            if let Some((view, proven)) = &loaded {
                                judge_leaf(
                                    cfg, &mut cx, src, view, *proven, &receipts, &factors, &gens,
                                    None,
                                );
                            }
                            slot.insert(loaded.map(|v| v.0));
                        }
                        late[&ps.snapshot_seq].as_ref()
                    }
                };
                let Some(view) = view else {
                    *unserved.entry(ps.snapshot_seq).or_default() += 1;
                    continue;
                };
                if view
                    .leaf
                    .as_ref()
                    .is_some_and(|l| l.miner_npub != cfg.miner_npub)
                {
                    *foreign.entry(ps.snapshot_seq).or_default() += 1;
                    continue;
                }
                if view.leaf.is_some() {
                    // TDR 05 §4: the share's payee list paid this in the coinbase,
                    // which rule 6 checks; the hub owes the miner nothing more.
                    if ps.paid_on_chain.contains(script) {
                        continue;
                    }
                    let acc = by_snapshot
                        .entry((ps.snapshot_seq, ps.paid_on_chain.as_slice()))
                        .or_default();
                    *acc = acc.saturating_add(ps.sats);
                }
            }
            for ((seq, _), sats) in by_snapshot {
                let view = snaps
                    .get(&seq)
                    .or_else(|| late.get(&seq).and_then(|v| v.as_ref()))
                    .expect("validated snapshot view");
                if let Some(leaf) = &view.leaf {
                    // ADR-004: the coinbase took no donation; the miner's rate
                    // and the hub fee come off its proportional share. The rate
                    // is the one the leaf commits (version 2, checked above
                    // against the miner's), else the miner's own.
                    expected = expected.saturating_add(
                        miner_due(
                            sats,
                            leaf.stored_score,
                            view.header.total_stored,
                            leaf.donation_bps.unwrap_or(my_bps),
                            0,
                            fee_bps,
                        )
                        .net,
                    );
                }
            }
        }
        for (seq, n) in unserved {
            cx.fail(
                5,
                Some(seq),
                format!("paying snapshot {seq} not served ({n} paid shares unchecked)"),
            );
        }
        for (seq, n) in foreign {
            cx.fail(
                5,
                Some(seq),
                format!(
                    "paying snapshot {seq} is served with another miner's leaf ({n} paid shares unchecked)"
                ),
            );
        }
        // TDR 06 §5.7: the upstream obligations past due count too.
        let (up_due, up_days) = up.as_ref().map_or((0, 0), |u| (u.dues_sats, u.days_due));
        expected = expected.saturating_add(up_due);
        cx.report.upstream_due_sats = up_due;
        // What the chain paid the script (less the outputs rule 12(d) counted as
        // redemptions) and the eHash the miner was verifiably issued.
        // The federation audit counts both paths' dues when the hub has an upstream, so
        // both paths' eHash too: what a mint took from the upstream balance was paid.
        // The parts are pinned across runs in state_file (`EhashSeen::miner_issuances`);
        // the federation audit's combined sum holds the split across both paths.
        if fed && up.is_none() && eh.verified.1 > 0 {
            cx.fail(
                12,
                None,
                format!(
                    "12(a): hub attributed {} sats of eHash to upstream while serving no \
                     upstream terms or receipts",
                    eh.verified.1
                ),
            );
        }
        if !fed
            && eh.verified.1 > 0
            && info["paths"]
                .as_array()
                .is_some_and(|p| p.iter().any(|x| x == "federation"))
        {
            cx.report.notes.push(format!(
                "upstream-only Rule 5 credits {} sats of hub-attributed upstream eHash; run \
                 the federation audit with [rules] state_file to cross-check combined dues \
                 across both paths and pin each issuance's parts",
                eh.verified.1
            ));
        }
        let minted = match (fed, up.is_some()) {
            (true, true) => eh.verified.0.saturating_add(eh.verified.1),
            (true, false) => eh.verified.0,
            (false, _) => eh.verified.1,
        };
        let received = src.chain_payments(script)?.iter().fold(minted, |a, p| {
            let used = eh.used.get(&(p.txid, p.vout)).copied().unwrap_or(0);
            a.saturating_add(p.sats.saturating_sub(used))
        });
        cx.report.expected_sats = expected;
        cx.report.received_sats = received;
        let paid_twice = settled_twice(cfg, &mut cx, src, hub, script)?;
        if !paid_twice.is_empty() {
            for (id, txids) in &paid_twice {
                cx.fail(
                    5,
                    None,
                    format!(
                        "obligation {} was settled {} times, in {}: the hub paid it from a \
                         database older than its wallet, or did not debit it",
                        id.short(),
                        txids.len(),
                        txids.join(" and ")
                    ),
                );
            }
            emit_evidence(
                cfg,
                &mut cx,
                5,
                0,
                None,
                json!({ "settled_twice": paid_twice.iter().map(|(id, txids)| json!({ "obligation": id.hex(), "txids": txids })).collect::<Vec<_>>(), "note": "one obligation settled by more than one transaction on chain" }),
                src,
            );
        }
        // Only the federation audit counts every due the script is paid for.
        if fed && received > expected && (cx.report.blocks_checked > 0 || up_days > 0) {
            let waiting = blocks
                .iter()
                .filter(|b| b.matured && b.hubs.iter().any(|h| &h.hub_npub == hub))
                .count() as u64;
            cx.report.notes.push(format!(
                "paid more than is due: received {received} sats, due {expected}, {} over. {} \
                 matured blocks are still in their grace and not counted as due; what they do not \
                 explain, the hub overpaid, or another paid this script",
                received - expected,
                waiting.saturating_sub(cx.report.blocks_checked as u64),
            ));
        }
        if cx.report.blocks_checked > 0 || up_days > 0 {
            if received.saturating_add(tolerance_sats) < expected {
                cx.fail(
                    5,
                    None,
                    format!(
                        "underpaid: due {expected} sats net of fee and donation ({up_due} of it \
                         upstream), received {received}; the hub may hold {tolerance_sats} sats \
                         unpaid (its payout minimum, {}, and no more than [rules] \
                         max_unpaid_sats, {max_unpaid})",
                        policy.tolerance_sats
                    ),
                );
                emit_evidence(
                    cfg,
                    &mut cx,
                    5,
                    0,
                    None,
                    json!({ "expected_sats": expected, "upstream_due_sats": up_due, "received_sats": received, "block": first_block, "note": "payout below committed due after maturity + grace" }),
                    src,
                );
            } else {
                cx.pass(5);
            }
        }
    }
    cx.report.notes.extend(src.notes());
    Ok(finish(cx, memory))
}

/// The obligations (`GET /miner`, amendment 62) that more than one of the transactions the
/// chain has paying `script` settled, with those transactions as explorers show them. What the
/// hub does not list, or will not show, is noted: it lists its payments itself.
fn settled_twice(
    cfg: &AuditConfig,
    cx: &mut Ctx,
    src: &dyn Sources,
    hub: &Key32,
    script: &[u8],
) -> Result<Vec<(Key32, Vec<String>)>> {
    let on_chain: BTreeSet<String> = src
        .chain_payments(script)?
        .iter()
        .map(|p| hubledger::btc::display_hex(&p.txid.0))
        .collect();
    if on_chain.is_empty() {
        return Ok(vec![]);
    }
    let at = format!(
        "/miner/{}?path={}&hub={}",
        cfg.miner_npub.hex(),
        cfg.path.as_str(),
        hub.hex()
    );
    let body = match src.hub_get(&at, cfg.miner_key.as_ref()) {
        Ok(env) => verified(env, hub)?,
        Err(SourceError::Hub(why)) => return Err(SourceError::Hub(why).into()),
        Err(e) => {
            cx.report.notes.push(format!(
                "what each payment settled was not read, so a payment made twice shows only in \
                 the sums: {e}"
            ));
            return Ok(vec![]);
        }
    };
    let mut by_id: BTreeMap<Key32, BTreeSet<String>> = BTreeMap::new();
    let mut listed = BTreeSet::new();
    for p in body["payouts"].as_array().into_iter().flatten() {
        let Some(txid) = p["txid"].as_str().filter(|t| on_chain.contains(*t)) else {
            continue;
        };
        listed.insert(txid);
        for o in p["obligations"].as_array().into_iter().flatten() {
            if let Some(id) = o["id"].as_str().and_then(|s| Key32::from_hex(s).ok()) {
                by_id.entry(id).or_default().insert(txid.to_string());
            }
        }
    }
    let unlisted = on_chain.len() - listed.len();
    if unlisted > 0 {
        cx.report.notes.push(format!(
            "{unlisted} of the {} transactions paying this script are not payments the hub lists",
            on_chain.len()
        ));
    }
    Ok(by_id
        .into_iter()
        .filter(|(_, txids)| txids.len() > 1)
        .map(|(id, txids)| (id, txids.into_iter().collect()))
        .collect())
}

/// The report of an audit that has run what it could: each rule's status, and what
/// the next run should remember.
fn finish(mut cx: Ctx, memory: Memory) -> Report {
    // Rules 6 and 7 are the share chain's; 8 and 9 the upstream path's; 10
    // the federation audit's, for a miner that declares its split; 11 for a
    // miner that declares an Arrangement 2 pool account; 12 for a hub that mints
    // eHash (mode B).
    for rule in 1..=12u8 {
        let st = cx
            .touched
            .get(&rule)
            .copied()
            .unwrap_or(Status::NotApplicable);
        cx.report.rules.insert(rule, st);
    }
    cx.report.memory = memory;
    cx.report
}

/// The donation rates a leaf may commit for this miner (amendment 15): its own, or
/// for a miner without one, no more than the hub's default when this auditor first
/// read it. A default lowered since is the miner's gain, and a version-2 leaf says
/// which it is under.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Rates {
    /// `[miner] donation_bps`.
    pub own: Option<u16>,
    /// The hub's default first seen.
    pub default: u16,
}

impl Rates {
    /// The miner's rate where a leaf commits none: its own, else the default.
    pub fn mine(&self) -> u16 {
        self.own.unwrap_or(self.default)
    }

    pub fn allows(&self, committed: u16) -> bool {
        match self.own {
            Some(own) => committed == own,
            None => committed <= self.default,
        }
    }

    /// The rate an upstream due is priced at: the committed one where it is
    /// allowed, else the miner's (and rule 5 fails on the leaf).
    pub fn priced(&self, committed: Option<u16>) -> u16 {
        committed.filter(|b| self.allows(*b)).unwrap_or(self.mine())
    }

    /// Why a leaf's committed rate fails rule 5.
    pub fn refusal(&self, committed: u16) -> String {
        match self.own {
            Some(own) => {
                format!("leaf commits a donation rate of {committed} bps, the miner's is {own}")
            }
            None => format!(
                "leaf commits a donation rate of {committed} bps for a miner without its own, \
                 more than the hub's default of {} bps when this auditor first read it",
                self.default
            ),
        }
    }
}

/// Why the hub must have an upstream path though it answers that it has none: this
/// auditor has seen it serve one, `/hub` lists one, or the hub publishes upstream
/// terms, which only a hub that owes for upstream work does. `None` when nothing
/// says it has one.
fn upstream_path_owed(
    info: &Value,
    memory: &Memory,
    hub: &Key32,
    src: &dyn Sources,
) -> Result<Option<String>> {
    if let Some(at) = memory.upstream_seen_ms {
        return Ok(Some(format!(
            "the hub served this auditor an upstream path on {}",
            day_label(at / split::DAY_MS)
        )));
    }
    let listed = info["paths"]
        .as_array()
        .is_some_and(|p| p.iter().any(|p| p == "upstream"));
    if listed {
        return Ok(Some("the hub's /hub lists an upstream path".into()));
    }
    match src.hub_get("/upstream/terms", None) {
        Ok(env) => {
            verified(env, hub)?;
            Ok(Some("the hub publishes upstream terms".into()))
        }
        Err(SourceError::NotFound(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// A receipt the hub served on `path` in an answer it signed at `served_ms`, or why
/// it is none of the miner's: it must decode, be on that path, verify under the key
/// in force for its snapshot, name the miner, carry a `D` above zero (no credit is
/// `w / 0`), and be dated no more than a day past that answer and this auditor's
/// clock. A receipt from the far future would move every day rule 10 and the
/// upstream rules judge.
fn served_receipt(
    cfg: &AuditConfig,
    keys: &HubKeys,
    path: Path,
    row: &Value,
    served_ms: u64,
) -> Result<Receipt, String> {
    let bytes = hex::decode(row["hex"].as_str().unwrap_or("")).unwrap_or_default();
    let rc = Receipt::from_bytes(&bytes).map_err(|e| format!("does not decode: {e}"))?;
    if rc.path != path {
        return Err(format!(
            "is on the {} path, served as {}",
            rc.path.as_str(),
            path.as_str()
        ));
    }
    if !rc.verify()
        || rc.hub_npub != keys.key_at(path, rc.snapshot_seq)
        || rc.miner_npub != cfg.miner_npub
    {
        return Err("has a bad signature or wrong keys".into());
    }
    let Some(target) =
        hubledger::target::from_compact_checked(rc.local_target).filter(|t| !t.is_zero())
    else {
        return Err(format!("has invalid local_target {:08x}", rc.local_target));
    };
    if !hubledger::target::meets(&rc.share_hash.0, target) {
        return Err(format!(
            "share {} does not meet local_target {:08x}",
            rc.share_hash.short(),
            rc.local_target
        ));
    }
    if rc.snapshot_seq == u32::MAX {
        return Err("names impossible snapshot_seq u32::MAX".into());
    }
    if rc.d_fp_after > hubledger::scoring::ONE_FP {
        return Err("D exceeds one".into());
    }
    if rc.d_fp_after == 0 {
        return Err("has a D of zero".into());
    }
    let latest = served_ms
        .min(cfg.clock.now_ms())
        .saturating_add(RECEIPT_CLOCK_SLACK_MS);
    if rc.unix_ms > latest {
        return Err(format!(
            "is dated {} ({} ms), more than a day past the hub's answer serving it or this \
             auditor's clock",
            day_label(rc.unix_ms / split::DAY_MS),
            rc.unix_ms
        ));
    }
    Ok(rc)
}

/// Rules 1 and 4 on one snapshot the hub served for this miner: its header at the
/// scale generation the published rescales put it at; its leaf this miner's, on a
/// Merkle path to the header's root; and no lower than any receipt issued before
/// it, lifted to its generation. A receipt that cannot be lifted (at a later
/// generation than the snapshot after it, or with no published rescale between)
/// fails rule 1 rather than being passed over: a leaf of 1 would otherwise stand.
#[allow(clippy::too_many_arguments)]
fn judge_leaf(
    cfg: &AuditConfig,
    cx: &mut Ctx,
    src: &dyn Sources,
    view: &SnapView,
    proven: bool,
    receipts: &[(u64, Receipt)],
    factors: &HashMap<u16, u128>,
    gens: &Generations,
    share: Option<Key32>,
) {
    let h = &view.header;
    let seq = h.snapshot_seq;
    let published = gens.at(seq);
    if h.scale_gen != published {
        cx.fail(
            1,
            Some(seq),
            format!(
                "snapshot {seq} is at scale generation {}; the rescales the hub published put it at {published}",
                h.scale_gen
            ),
        );
        emit_evidence(
            cfg,
            cx,
            1,
            seq,
            share,
            json!({ "header": view.header_hex, "published_generation": published }),
            src,
        );
    }
    let mut highest = (0u128, None::<&Receipt>);
    let mut unlifted = None::<&Receipt>;
    for (_, r) in receipts.iter().filter(|(_, r)| r.snapshot_seq < seq) {
        let lifted = (r.scale_gen <= h.scale_gen)
            .then(|| lift(factors, r.stored_score_after, r.scale_gen, h.scale_gen))
            .flatten();
        match lifted {
            Some(v) if v > highest.0 => highest = (v, Some(r)),
            Some(_) => {}
            None => {
                unlifted.get_or_insert(r);
            }
        }
    }
    if let Some(r) = unlifted {
        cx.fail(
            1,
            Some(seq),
            format!(
                "snapshot {seq}, at scale generation {}, follows a receipt at generation {} that no published rescale lifts to it",
                h.scale_gen, r.scale_gen
            ),
        );
        emit_evidence(
            cfg,
            cx,
            1,
            seq,
            share,
            json!({ "receipts": [hex::encode(r.to_bytes())], "header": view.header_hex }),
            src,
        );
    }
    let receipt_hex = highest.1.map(|r| hex::encode(r.to_bytes()));
    match &view.leaf {
        None if highest.0 > 0 => {
            cx.fail(
                1,
                Some(seq),
                format!(
                    "snapshot {seq} has no leaf for this miner although its receipts before it credit {}",
                    highest.0
                ),
            );
            emit_evidence(
                cfg,
                cx,
                1,
                seq,
                share,
                json!({ "receipts": [receipt_hex], "header": view.header_hex }),
                src,
            );
        }
        None => cx.pass(1),
        Some(leaf) => {
            let leaf_hex = hex::encode(leaf.to_bytes());
            if leaf.miner_npub != cfg.miner_npub {
                cx.fail(
                    4,
                    Some(seq),
                    format!(
                        "snapshot {seq}: the hub serves the leaf of {} as this miner's",
                        leaf.miner_npub
                    ),
                );
                emit_evidence(
                    cfg,
                    cx,
                    4,
                    seq,
                    share,
                    json!({ "header": view.header_hex, "leaf": leaf_hex, "miner": cfg.miner_npub }),
                    src,
                );
            } else if !proven {
                cx.fail(
                    4,
                    Some(seq),
                    format!("snapshot {seq}: Merkle path does not reach the tree root"),
                );
                emit_evidence(
                    cfg,
                    cx,
                    4,
                    seq,
                    share,
                    json!({ "header": view.header_hex, "leaf": leaf_hex }),
                    src,
                );
            } else {
                cx.pass(4);
            }
            if leaf.stored_score < highest.0 {
                cx.fail(
                    1,
                    Some(seq),
                    format!(
                        "snapshot {seq}: leaf score {} below receipted score {}",
                        leaf.stored_score, highest.0
                    ),
                );
                emit_evidence(
                    cfg,
                    cx,
                    1,
                    seq,
                    share,
                    json!({ "receipts": [receipt_hex], "header": view.header_hex, "leaf": leaf_hex }),
                    src,
                );
            } else {
                cx.pass(1);
            }
        }
    }
}

/// Local miner counters cannot establish third-party fraud.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AcceptedMode {
    #[default]
    Live,
    Exact,
    Range {
        from: Option<u64>,
        to: u64,
    },
}

pub fn parse_counter(s: &str) -> Result<(u64, AcceptedMode)> {
    let Some((n, times)) = s.split_once('@') else {
        return Ok((s.parse()?, AcceptedMode::Live));
    };
    let (from, to) = match times.split_once("..") {
        Some((f, t)) => (Some(f.parse::<u64>()?), t.parse::<u64>()?),
        None => (None, times.parse::<u64>()?),
    };
    anyhow::ensure!(
        from.is_none_or(|f| f <= to) && to.checked_add(60_000).is_some(),
        "invalid accepted counter interval"
    );
    Ok((n.parse()?, AcceptedMode::Range { from, to }))
}

/// The miner's receipts on one path, as [`fetch_receipts`] read them.
#[derive(Default)]
struct Fetched {
    /// Those that are the miner's ([`served_receipt`]), in issue order.
    receipts: Vec<Receipt>,
    /// Receipt sequence numbers matching `receipts`.
    seqs: Vec<u64>,
    /// The hub's time on the last page: every receipt issued before it is among them.
    read_ms: u64,
    /// Why each of the others is not, for rule 2.
    refused: Vec<String>,
}

/// The miner's receipts on `path`, each under the key that signed its snapshot (a
/// hub may have rotated since). `None` when the hub has no such path.
fn fetch_receipts(
    cfg: &AuditConfig,
    keys: &HubKeys,
    src: &dyn Sources,
    path: Path,
) -> Result<Option<Fetched>> {
    let (hub, npub_hex) = (&cfg.hub_npub, cfg.miner_npub.hex());
    let mut out = Fetched::default();
    let mut since = 0u64;
    let mut pages = Pages::new(format!("/receipts?path={}", path.as_str()));
    loop {
        let env = match src.hub_get(
            &format!(
                "/receipts/{npub_hex}?path={}&since={since}&limit=1000",
                path.as_str()
            ),
            None,
        ) {
            Ok(env) => env,
            Err(SourceError::NotFound(_)) if since == 0 => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        out.read_ms = env.signed_at_ms;
        let body = verified(env, hub)?;
        let page = body["receipts"].as_array().cloned().unwrap_or_default();
        for r in &page {
            let seq = r["seq"].as_u64().unwrap_or(0);
            match served_receipt(cfg, keys, path, r, out.read_ms) {
                Ok(rc) => {
                    out.seqs.push(seq);
                    out.receipts.push(rc);
                }
                Err(why) => out
                    .refused
                    .push(format!("{} receipt seq {seq} {why}", path.as_str())),
            }
        }
        match pages.next(page.len(), body["next"].as_u64())? {
            Some(next) => since = next,
            None => return Ok(Some(out)),
        }
    }
}

/// The upstream path's commitments (TDR 06 §5.9): every snapshot the hub keeps
/// there, each committed by its kind-38381 event, and the blocks found on
/// upstream jobs, each committed by its coinbase. An event that does not
/// verify, or names another snapshot, fails rule 3.
/// An upstream snapshot the hub listed with no pool share naming it, which its retention
/// may delete at any time, and which it says it has deleted since: had it been deleted a
/// minute sooner it would not have been listed, so there is nothing to hold against it.
fn pruned_since_listed(prunable: &HashSet<u32>, seq: u32, e: &anyhow::Error) -> bool {
    prunable.contains(&seq)
        && e.downcast_ref::<sources::SourceError>().is_some_and(
            |s| matches!(s, sources::SourceError::NotFound(b) if b.contains("\"gone\"")),
        )
}

/// The upstream snapshots the hub publishes, and of them those no pool share names,
/// and the list as `(seq, taken_at_ms)`.
type UpstreamCommitments = (Vec<ShareBlock>, HashSet<u32>, Vec<(u32, u64)>);

fn upstream_commitments(
    keys: &HubKeys,
    src: &dyn Sources,
    cx: &mut Ctx,
) -> Result<UpstreamCommitments> {
    let current = keys.current();
    let hub = &current;
    let commit = |seq: u32, root: Key32, by: Key32, is_block: bool| ShareBlock {
        index: 0,
        share_hash: by,
        prev_share: Key32::default(),
        hub_npub: *hub,
        payout_script: vec![],
        snapshot_seq: seq,
        hub_ledger_root: root,
        donation_bps: 0,
        weight: 0,
        height: 0,
        is_block,
        received_ms: 0,
    };
    let mut out = Vec::new();
    // (seq, taken at, whether a pool share names it)
    let mut listed: Vec<(u32, u64, bool)> = Vec::new();
    let mut after = 0u64;
    let mut pages = Pages::new("/snapshots?path=upstream");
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
            let seq = s["snapshot_seq"].as_u64().unwrap_or(0) as u32;
            listed.push((
                seq,
                str_u64(s, "taken_at_ms"),
                !s["referenced_by"].is_null(),
            ));
            let checked = serde_json::from_value::<Event>(s["event"].clone())
                .map_err(|e| format!("does not parse: {e}"))
                .and_then(|ev| snapshot_event_root(keys, seq, &ev).map(|root| (ev, root)));
            match checked {
                Ok((ev, root)) => {
                    let id = Key32::from_hex(&ev.id).unwrap_or_default();
                    out.push(commit(seq, root, id, false));
                }
                Err(why) => cx.fail(
                    3,
                    Some(seq),
                    format!("snapshot {seq}: the hub's kind-38381 event {why}"),
                ),
            }
        }
        match pages.next(page.len(), body["next"].as_u64())? {
            Some(n) => after = n,
            None => break,
        }
    }
    for b in src.upstream_blocks(hub)? {
        out.push(commit(
            b.snapshot_seq,
            b.hub_ledger_root,
            b.share_hash,
            true,
        ));
    }
    // What the hub's retention may delete: no pool share names it, no block commits it,
    // and it is not the last of its UTC day.
    let mut last_of_day: HashMap<u64, u32> = HashMap::new();
    for &(seq, at, _) in &listed {
        let last = last_of_day.entry(at / split::DAY_MS).or_insert(seq);
        *last = (*last).max(seq);
    }
    let blocks: HashSet<u32> = out
        .iter()
        .filter(|c| c.is_block)
        .map(|c| c.snapshot_seq)
        .collect();
    let prunable = listed
        .iter()
        .filter(|&&(seq, at, referenced)| {
            !referenced && !blocks.contains(&seq) && last_of_day[&(at / split::DAY_MS)] != seq
        })
        .map(|&(seq, _, _)| seq)
        .collect();
    let list = listed.iter().map(|&(seq, at, _)| (seq, at)).collect();
    Ok((out, prunable, list))
}

/// The root a kind-38381 event commits for upstream snapshot `seq`: signed
/// by the hub, `d = upstream:<seq>`, its content that snapshot's header, and
/// its `root` tag that header's root.
fn snapshot_event_root_on(
    keys: &HubKeys,
    path: Path,
    seq: u32,
    ev: &Event,
) -> std::result::Result<(SnapshotHeader, Key32), String> {
    if !ev.verify() {
        return Err("does not verify".into());
    }
    if !keys.signed(ev) {
        return Err("is signed by another key".into());
    }
    if ev.kind != kinds::SNAPSHOT_HEADER {
        return Err(format!("has kind {}", ev.kind));
    }
    let want_d = format!("{}:{seq}", path.as_str());
    if ev.tag("d") != Some(want_d.as_str()) {
        return Err(format!("names {:?}", ev.tag("d")));
    }
    let header = hex::decode(&ev.content)
        .map_err(|e| e.to_string())
        .and_then(|b| SnapshotHeader::from_bytes(&b).map_err(|e| format!("{e:?}")))
        .map_err(|e| format!("holds no snapshot header: {e}"))?;
    if header.path != path
        || header.snapshot_seq != seq
        || header.hub_npub != keys.key_at(path, seq)
    {
        return Err("holds another snapshot's header".into());
    }
    let root = header.hub_ledger_root();
    if ev.tag("root") != Some(hex::encode(root).as_str()) {
        return Err("has a root tag its header does not hash to".into());
    }
    Ok((header, Key32(root)))
}

fn snapshot_event_root(keys: &HubKeys, seq: u32, ev: &Event) -> std::result::Result<Key32, String> {
    snapshot_event_root_on(keys, Path::Upstream, seq, ev).map(|(_, root)| root)
}

/// Rule 3 against the relays: the hub signed one header per snapshot, so a header
/// it signed for a relay that differs from the one its API serves is a ledger it
/// told two ways. Only the hub's own signature counts, so a relay cannot frame it,
/// and a relay that has nothing proves nothing: relays may drop events.
fn compare_relay_headers(
    cfg: &AuditConfig,
    keys: &HubKeys,
    src: &dyn Sources,
    snaps: &HashMap<u32, SnapView>,
    cx: &mut Ctx,
) {
    let path = cfg.path;
    let authors = keys.all();
    let mut seqs: Vec<u32> = snaps.keys().copied().collect();
    seqs.sort_unstable();
    let mut reported = HashSet::new();
    for chunk in seqs.chunks(100) {
        let tags: Vec<String> = chunk
            .iter()
            .map(|s| format!("{}:{s}", path.as_str()))
            .collect();
        for ev in src.relay_headers(&authors, &tags) {
            if ev.kind != kinds::SNAPSHOT_HEADER || !keys.signed(&ev) || !ev.verify() {
                continue;
            }
            let Ok(header) = hex::decode(&ev.content)
                .map_err(|e| e.to_string())
                .and_then(|b| SnapshotHeader::from_bytes(&b).map_err(|e| format!("{e:?}")))
            else {
                continue;
            };
            let Some(view) = snaps.get(&header.snapshot_seq) else {
                continue;
            };
            if header.path != path || header.hub_npub != keys.key_at(path, header.snapshot_seq) {
                continue;
            }
            cx.report.relay_headers_checked += 1;
            if header.to_bytes() != view.header.to_bytes() {
                let seq = header.snapshot_seq;
                if reported.insert(seq) {
                    cx.fail(
                        3,
                        Some(seq),
                        format!("snapshot {seq}: the hub signed another header for relays"),
                    );
                    emit_evidence(
                        cfg,
                        cx,
                        3,
                        seq,
                        None,
                        json!({ "header": view.header_hex, "relay_event": ev }),
                        src,
                    );
                }
            }
        }
    }
}

/// Per-snapshot on-chain hub-share statistics for Rule 7.
struct SnapProven {
    count: u64,
    work: u128,
    easiest_target: U256,
    min_weight: u64,
    max_weight: u64,
}

/// Target and credited weight for off-chain hub-shares within one consecutive
/// pair `[q_lo, q_hi)` of on-chain committed snapshots.
#[derive(Debug, Clone, Copy)]
struct OffChainBracket {
    q_lo: u32,
    q_hi: u32,
    /// Required target (`max` of the bracket's endpoints) and conservative
    /// credited weight (`min` of the bracket's endpoints) applied uniformly
    /// across `q_lo <= seq < q_hi`.
    target: U256,
    weight: u64,
}

fn bracket_for(brackets: &[OffChainBracket], seq: u32) -> Option<(U256, u64)> {
    let idx = brackets
        .partition_point(|br| br.q_lo <= seq)
        .checked_sub(1)?;
    let br = &brackets[idx];
    (seq < br.q_hi).then_some((br.target, br.weight))
}

/// Rule 7 (ADR-006 F2, Amendment 55). Within one scale generation, `D` only
/// falls, so for each consecutive pair of committed snapshots `(q_k, q_{k+1})`
/// the weight credited between them is bounded from below by
/// `(total_{k+1} - total_k) · d_{k+1} / 2^64` and from above by
/// `(total_{k+1} - total_k) · d_k / 2^64`. Summing pair by pair keeps both
/// bounds tight across multiple decay windows.
///
/// Proven work is judged directly in weight space using exact `U512` integer
/// arithmetic with compound-Poisson variance (`Var(W) <= Σ w_pair_max_k · dW_k`),
/// `2%` systematic margin, and `5.5σ` tail (`0.98 lo - 5.5 √var_lo` below,
/// `1.02 hi + 5.5 √var_hi + 2 w_span_max` above). Off-chain hub-shares count
/// only against their local bracket's easiest target and minimum weight so a
/// difficulty swing cannot be exploited for PoW amplification.
///
/// The snapshots of a fallback the hub declares were taken while it mined
/// standalone, its node gone: the work credited on them had no share chain to
/// show hub-shares on. A span ends before such work and the next begins after
/// it. A hub-share the share chain shows committing one of them contradicts the
/// declaration, and fails the rule.
/// Maximum snapshot lag allowed for a hub-share mined after a receipt (`JOBS_KEPT = 8`).
const MAX_FRESHNESS_JOB_LAG: u32 = 8;
/// Sharechain clock skew tolerance (2 minutes) when ordering hub-shares after receipts.
const FRESHNESS_CLOCK_SKEW_MS: u64 = 120_000;
/// Maximum time lag (10 minutes) before a receipt must be strictly below a newer hub-share's
/// committed snapshot (closes the frozen-snapshot attack where snapshot_seq stops advancing).
const MAX_FRESHNESS_TIME_LAG_MS: u64 = 10 * 60 * 1000;
/// Maximum future clock skew (5 minutes) allowed on federation receipts for the freshness
/// check so a hub cannot post-date receipts to defer the 10-minute lag check.
const MAX_FRESHNESS_FUTURE_SLACK_MS: u64 = 5 * 60 * 1000;
/// Maximum allowed `rescale_log2_threshold` (spec default is 32; prevents high-threshold
/// rescales such as 2^61 from shrinking Rule 7 spans).
const MAX_RESCALE_LOG2_THRESHOLD: u32 = 32;

/// Bound every receipt's `snapshot_seq` against the path's newest snapshot header
/// (which is never pruned by retention) so a hub cannot bypass `judge_leaf`
/// (`r.snapshot_seq < seq`) by stamping an inflated `snapshot_seq` (e.g. `u32::MAX`
/// or ahead of all frozen snapshots), without requiring pruned intermediate
/// snapshots to still be served.
#[allow(clippy::too_many_arguments)]
fn check_receipt_snapshot_bounds(
    path: Path,
    keys: &HubKeys,
    src: &dyn Sources,
    receipts: &[(u64, Receipt)],
    committed: &BTreeMap<u32, Vec<(Key32, Key32)>>,
    snaps: &HashMap<u32, SnapView>,
    listed: Option<&[(u32, u64)]>,
    cx: &mut Ctx,
) -> Result<()> {
    if receipts.is_empty() {
        return Ok(());
    }
    let max_committed = committed
        .keys()
        .copied()
        .filter(|&s| s != node::UNLISTED_SEQ)
        .max();
    let max_listed = listed.and_then(|l| l.iter().map(|(s, _)| *s).max());
    let max_snap_seq = match (max_committed, max_listed) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let latest_snap = snaps.values().max_by_key(|v| v.header.snapshot_seq);
    let mut newest_seq = max_snap_seq;
    let mut newest_header: Option<SnapshotHeader> = latest_snap.map(|v| v.header.clone());

    if (path == Path::Federation || listed.is_none())
        && receipts.iter().any(|(_, r)| {
            r.snapshot_seq > 0
                && r.snapshot_seq != u32::MAX
                && max_committed.is_none_or(|m| r.snapshot_seq > m)
        })
    {
        let hub = keys.current();
        let mut after = u64::from(max_committed.unwrap_or(0));
        let mut pages = Pages::new(format!("/snapshots?path={}", path.as_str()));
        let mut last_snap: Option<Value> = None;
        loop {
            let body = match src.hub_get(
                &format!("/snapshots?path={}&after={after}&limit=1000", path.as_str()),
                None,
            ) {
                Ok(env) => verified(env, &hub)?,
                Err(SourceError::NotFound(_)) => break,
                Err(e) => return Err(e.into()),
            };
            let page = body["snapshots"].as_array().cloned().unwrap_or_default();
            if let Some(last) = page.last() {
                last_snap = Some(last.clone());
            }
            match pages.next(page.len(), body["next"].as_u64())? {
                Some(n) => after = n,
                None => break,
            }
        }
        if let Some(s) = last_snap {
            let seq = s["snapshot_seq"].as_u64().unwrap_or(0) as u32;
            let hdr_res: std::result::Result<SnapshotHeader, String> = if !s["event"].is_null() {
                serde_json::from_value::<Event>(s["event"].clone())
                    .map_err(|e| format!("does not parse: {e}"))
                    .and_then(|ev| snapshot_event_root_on(keys, path, seq, &ev).map(|(h, _)| h))
            } else {
                let env = src.hub_get(&format!("/ledger/{seq}?path={}", path.as_str()), None)?;
                let body = verified(env, &hub)?;
                hex::decode(body["header_hex"].as_str().unwrap_or(""))
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| {
                        SnapshotHeader::from_bytes(&bytes).map_err(|e| format!("{e:?}"))
                    })
            };
            match hdr_res {
                Ok(h)
                    if h.hub_npub == keys.key_at(path, h.snapshot_seq)
                        && h.path == path
                        && h.snapshot_seq == seq =>
                {
                    newest_seq = Some(newest_seq.map_or(h.snapshot_seq, |m| m.max(h.snapshot_seq)));
                    if newest_header
                        .as_ref()
                        .is_none_or(|cur| h.snapshot_seq >= cur.snapshot_seq)
                    {
                        newest_header = Some(h);
                    }
                }
                Ok(_) => {
                    cx.fail(
                        1,
                        Some(seq),
                        format!(
                            "newest {} snapshot {seq} header does not match path/key",
                            path.as_str()
                        ),
                    );
                    return Ok(());
                }
                Err(why) => {
                    cx.fail(
                        1,
                        Some(seq),
                        format!(
                            "newest {} snapshot {seq} header invalid: {why}",
                            path.as_str()
                        ),
                    );
                    return Ok(());
                }
            }
        }
    }

    for &(r_seq, ref r) in receipts {
        if r.snapshot_seq == u32::MAX {
            cx.fail(
                1,
                Some(r.snapshot_seq),
                format!("receipt {r_seq} names impossible snapshot_seq u32::MAX"),
            );
            continue;
        }
        if r.snapshot_seq > 0 && newest_seq.is_none_or(|m| r.snapshot_seq > m) {
            cx.fail(
                1,
                Some(r.snapshot_seq),
                format!(
                    "receipt {r_seq} names snapshot_seq {}, ahead of latest {} snapshot ({})",
                    r.snapshot_seq,
                    path.as_str(),
                    newest_seq.map_or_else(|| "none".into(), |m| m.to_string())
                ),
            );
            continue;
        }
        for snap_hdr in latest_snap.map(|v| &v.header).into_iter().chain(
            newest_header
                .as_ref()
                .filter(|h| latest_snap.is_none_or(|v| v.header.snapshot_seq != h.snapshot_seq)),
        ) {
            if r.unix_ms.saturating_add(MAX_FRESHNESS_TIME_LAG_MS) < snap_hdr.taken_at_ms
                && r.snapshot_seq >= snap_hdr.snapshot_seq
            {
                cx.fail(
                    1,
                    Some(snap_hdr.snapshot_seq),
                    format!(
                        "receipt {r_seq} dated {} ms names snapshot_seq {}, not below later \
                         snapshot {} taken at {} ms",
                        r.unix_ms, r.snapshot_seq, snap_hdr.snapshot_seq, snap_hdr.taken_at_ms
                    ),
                );
                break;
            }
        }
    }
    Ok(())
}

/// Fail Rule 1 if a hub-share mined after a miner receipt commits a stale or frozen snapshot:
/// 0. Sharechain-anchored receipt clock bound: a receipt included in a snapshot committed by
///    a hub-share (`r.snapshot_seq < s.snapshot_seq`) must not be post-dated more than
///    `MAX_FRESHNESS_FUTURE_SLACK_MS` ahead of that share's Bitcoin header time (`s.received_ms`),
///    preventing post-dated receipts from deferring the 10-minute check without relying on the
///    auditor's own local clock.
/// 1. Time-anchored: every receipt older than `MAX_FRESHNESS_TIME_LAG_MS` before the share's
///    time must carry `receipt.snapshot_seq < share.snapshot_seq` (so Rule 1 obliges that
///    snapshot to include it).
/// 2. Sequence-anchored: any receipt older than `FRESHNESS_CLOCK_SKEW_MS` before the share
///    must not be more than `MAX_FRESHNESS_JOB_LAG` snapshots ahead of `share.snapshot_seq`.
fn check_snapshot_freshness(
    hub_shares: &[ShareBlock],
    receipts: &[(u64, Receipt)],
    now_ms: u64,
    cx: &mut Ctx,
) {
    if receipts.is_empty() {
        return;
    }
    // R4: Live-audit post-dated receipt check for receipts not yet included by any
    // committed snapshot. Only runs when the auditor's own clock is not behind the
    // newest hub-share by more than MAX_FRESHNESS_FUTURE_SLACK_MS (avoiding false
    // failures when auditing a live/historical chain with a lagging local clock).
    let max_chain_ms = hub_shares
        .iter()
        .filter(|s| !s.is_block && s.received_ms > 0)
        .map(|s| s.received_ms)
        .max()
        .unwrap_or(0);
    if now_ms > 0 {
        if max_chain_ms > now_ms.saturating_add(MAX_FRESHNESS_FUTURE_SLACK_MS) {
            cx.not_judged(
                1,
                format!(
                    "rule 1 live clock check skipped (not judged): auditor clock ({now_ms} ms) is behind newest hub-share ({max_chain_ms} ms)"
                ),
            );
        } else if let Some((_, future_r)) = receipts
            .iter()
            .find(|(_, r)| r.unix_ms > now_ms.saturating_add(MAX_FRESHNESS_FUTURE_SLACK_MS))
        {
            cx.fail(
                1,
                Some(future_r.snapshot_seq),
                format!(
                    "receipt at snapshot {} is post-dated ({} ms) more than {} ms ahead of auditor clock ({} ms)",
                    future_r.snapshot_seq,
                    future_r.unix_ms,
                    MAX_FRESHNESS_FUTURE_SLACK_MS,
                    now_ms
                ),
            );
            return;
        }
    }
    for s in hub_shares
        .iter()
        .filter(|s| !s.is_block && s.received_ms > 0)
    {
        if let Some((_, future_r)) = receipts.iter().find(|(_, r)| {
            r.snapshot_seq < s.snapshot_seq
                && r.unix_ms > s.received_ms.saturating_add(MAX_FRESHNESS_FUTURE_SLACK_MS)
        }) {
            cx.fail(
                1,
                Some(s.snapshot_seq),
                format!(
                    "receipt at snapshot {} is post-dated ({} ms) more than {} ms ahead of hub-share {} time ({} ms) committing snapshot {}",
                    future_r.snapshot_seq,
                    future_r.unix_ms,
                    MAX_FRESHNESS_FUTURE_SLACK_MS,
                    s.share_hash.short(),
                    s.received_ms,
                    s.snapshot_seq
                ),
            );
            return;
        }
        if let Some((_, stale_r)) = receipts.iter().find(|(_, r)| {
            r.unix_ms.saturating_add(MAX_FRESHNESS_TIME_LAG_MS) < s.received_ms
                && r.snapshot_seq >= s.snapshot_seq
        }) {
            cx.fail(
                1,
                Some(s.snapshot_seq),
                format!(
                    "hub-share {} (time {} ms) commits frozen/stale snapshot {} that does not include older receipt at {} ms (snapshot {})",
                    s.share_hash.short(),
                    s.received_ms,
                    s.snapshot_seq,
                    stale_r.unix_ms,
                    stale_r.snapshot_seq
                ),
            );
            return;
        }
        let max_prior_seq = receipts
            .iter()
            .filter(|(_, r)| r.unix_ms.saturating_add(FRESHNESS_CLOCK_SKEW_MS) < s.received_ms)
            .map(|(_, r)| r.snapshot_seq)
            .max();
        if let Some(prior_seq) = max_prior_seq {
            if s.snapshot_seq.saturating_add(MAX_FRESHNESS_JOB_LAG) < prior_seq {
                cx.fail(
                    1,
                    Some(s.snapshot_seq),
                    format!(
                        "hub-share {} (time {} ms) commits stale snapshot {} after miner receipt at snapshot {} (lag > {})",
                        s.share_hash.short(),
                        s.received_ms,
                        s.snapshot_seq,
                        prior_seq,
                        MAX_FRESHNESS_JOB_LAG
                    ),
                );
                return;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn work_conserved(
    hub: &Key32,
    hub_shares: &[ShareBlock],
    snaps: &HashMap<u32, SnapView>,
    fallbacks: &[Fallback],
    factors: &HashMap<u16, u128>,
    receipts: &[(u64, Receipt)],
    src: &dyn Sources,
    cx: &mut Ctx,
) {
    for s in hub_shares.iter().filter(|s| !s.is_block) {
        if let Some(f) = fallbacks.iter().find(|f| f.holds(s.snapshot_seq)) {
            cx.fail(
                7,
                Some(s.snapshot_seq),
                format!(
                    "the hub says it mined snapshots {} standalone, and its hub-share {} on the \
                     share chain commits snapshot {}",
                    f.seqs(),
                    s.share_hash.short(),
                    s.snapshot_seq
                ),
            );
            return;
        }
    }
    let mut proven: BTreeMap<u32, SnapProven> = BTreeMap::new();
    let on_chain: std::collections::HashSet<Key32> = hub_shares
        .iter()
        .filter(|s| !s.is_block)
        .map(|s| s.share_hash)
        .collect();
    for s in hub_shares.iter().filter(|s| !s.is_block) {
        let Some(bits) = src.share_bits(&s.share_hash) else {
            continue;
        };
        let w = share_weight(bits);
        let t = from_compact(bits);
        proven
            .entry(s.snapshot_seq)
            .and_modify(|e| {
                e.count += 1;
                e.work = e.work.saturating_add(u128::from(w));
                e.easiest_target = e.easiest_target.max(t);
                e.min_weight = e.min_weight.min(w);
                e.max_weight = e.max_weight.max(w);
            })
            .or_insert(SnapProven {
                count: 1,
                work: u128::from(w),
                easiest_target: t,
                min_weight: w,
                max_weight: w,
            });
    }
    let mut seqs: Vec<u32> = proven
        .keys()
        .copied()
        .filter(|q| snaps.contains_key(q))
        .collect();
    seqs.sort();

    // Cross-check each committed snapshot header's `d_at_snapshot` against the
    // miner's own signed receipts in the same scale generation so a hub cannot
    // understate `D` in headers to shrink credited work.
    for &seq in &seqs {
        let h = &snaps[&seq].header;
        for (_, r) in receipts.iter().filter(|(_, r)| r.scale_gen == h.scale_gen) {
            if r.snapshot_seq >= seq && h.d_at_snapshot < r.d_fp_after {
                cx.fail(
                    7,
                    Some(seq),
                    format!(
                        "snapshot {seq} header states d_at_snapshot={} below later/same-snapshot receipt d_fp_after={} (scale_gen {})",
                        h.d_at_snapshot, r.d_fp_after, h.scale_gen
                    ),
                );
                return;
            }
            if r.snapshot_seq < seq && h.d_at_snapshot > r.d_fp_after {
                cx.fail(
                    7,
                    Some(seq),
                    format!(
                        "snapshot {seq} header states d_at_snapshot={} above earlier receipt d_fp_after={} (scale_gen {})",
                        h.d_at_snapshot, r.d_fp_after, h.scale_gen
                    ),
                );
                return;
            }
        }
    }

    if seqs.len() < 2 && fallbacks.is_empty() {
        return;
    }
    // E = fallback, U = undersampled, J = judged passing. Keep both
    // ends in work units and cross-multiply only after aggregation.
    let mut e = [U512::zero(); 2];
    let mut u = e;
    let mut j = e;
    let mut unknown = false;
    let mut skipped_fallback_intervals = 0;
    let interval =
        |cx: &mut Ctx, a: &SnapshotHeader, b: &SnapshotHeader, base: u128| match cx.work_terms {
            None => Some(work_clock::score_bounds(a, b, base, false)),
            Some(terms) => match terms.checked(a, b, factors) {
                Ok(bounds) => bounds,
                Err(why) => {
                    cx.fail(7, Some(b.snapshot_seq), why);
                    None
                }
            },
        };
    let mut judged_spans = 0usize;

    let mut start = 0;
    'spans: while start < seqs.len() {
        let mut end = start;
        while end + 1 < seqs.len() {
            if fallbacks.iter().any(|f| f.within(seqs[end], seqs[end + 1])) {
                skipped_fallback_intervals += 1;
                let (h0, h1) = (&snaps[&seqs[end]].header, &snaps[&seqs[end + 1]].header);
                if h1.scale_gen < h0.scale_gen {
                    cx.fail(7, Some(seqs[end + 1]), "fallback scale_gen regression");
                    return;
                }
                if h1.scale_gen > h0.scale_gen {
                    for g in u32::from(h0.scale_gen) + 1..=u32::from(h1.scale_gen) {
                        if let Some(&fac) = factors.get(&(g as u16)) {
                            if fac == 0 || fac >= (1u128 << MAX_RESCALE_LOG2_THRESHOLD) {
                                cx.fail(
                                    7,
                                    Some(seqs[end + 1]),
                                    format!(
                                        "rescale to scale_gen {g} used factor_fp {fac} >= 2^{MAX_RESCALE_LOG2_THRESHOLD} (excessive rescale threshold)"
                                    ),
                                );
                                return;
                            }
                        }
                    }
                }
                let base = if h1.scale_gen == h0.scale_gen {
                    Some(h0.total_stored)
                } else if h1.scale_gen > h0.scale_gen {
                    lift(factors, h0.total_stored, h0.scale_gen, h1.scale_gen)
                } else {
                    None
                };
                if let Some(base_stored) = base {
                    let Some((lo, hi)) = interval(cx, h0, h1, base_stored) else {
                        return;
                    };
                    e[0] += U512::from(lo);
                    e[1] += U512::from(hi);
                } else {
                    unknown = true;
                }
                break;
            }
            end += 1;
        }
        let span = &seqs[start..=end];
        start = end + 1;
        if span.len() < 2 {
            continue;
        }
        let (a, b) = (&snaps[&span[0]].header, &snaps[span.last().unwrap()].header);
        let (count_on, work_on) = span[..span.len() - 1].iter().fold((0u64, 0u128), |acc, q| {
            let p = &proven[q];
            (acc.0 + p.count, acc.1.saturating_add(p.work))
        });
        if count_on == 0 {
            continue;
        }
        let mut lo_u256 = U256::zero();
        let mut hi_u256 = U256::zero();
        let mut var_lo = U512::zero();
        let mut var_hi = U512::zero();
        let mut brackets = Vec::with_capacity(span.len() - 1);
        for pair in span.windows(2) {
            let (q0, q1) = (pair[0], pair[1]);
            let (h0, h1) = (&snaps[&q0].header, &snaps[&q1].header);
            let base_stored = if h1.scale_gen == h0.scale_gen {
                h0.total_stored
            } else if h1.scale_gen > h0.scale_gen {
                for g in u32::from(h0.scale_gen) + 1..=u32::from(h1.scale_gen) {
                    if let Some(&fac) = factors.get(&(g as u16)) {
                        if fac == 0 || fac >= (1u128 << MAX_RESCALE_LOG2_THRESHOLD) {
                            cx.fail(
                                7,
                                Some(q1),
                                format!(
                                    "rescale to scale_gen {g} used factor_fp {fac} >= 2^{MAX_RESCALE_LOG2_THRESHOLD} (excessive rescale threshold)"
                                ),
                            );
                            return;
                        }
                    }
                }
                let Some(lifted) = lift(factors, h0.total_stored, h0.scale_gen, h1.scale_gen)
                else {
                    unknown = true;
                    continue 'spans;
                };
                lifted
            } else {
                cx.fail(
                    7,
                    Some(q1),
                    format!(
                        "snapshot {q1} scale_gen {} decreased below snapshot {q0} scale_gen {}",
                        h1.scale_gen, h0.scale_gen
                    ),
                );
                return;
            };
            let Some((d_lo, d_hi)) = interval(cx, h0, h1, base_stored) else {
                return;
            };
            lo_u256 = lo_u256.saturating_add(d_lo);
            hi_u256 = hi_u256.saturating_add(d_hi);
            let (p0, p1) = (&proven[&q0], &proven[&q1]);
            let w_pair_max = U512::from(p0.max_weight.max(p1.max_weight).max(1));
            var_lo = var_lo.saturating_add(U512::from(d_lo).saturating_mul(w_pair_max));
            var_hi = var_hi.saturating_add(U512::from(d_hi).saturating_mul(w_pair_max));
            brackets.push(OffChainBracket {
                q_lo: q0,
                q_hi: q1,
                target: p0.easiest_target.max(p1.easiest_target),
                weight: p0.min_weight.min(p1.min_weight),
            });
        }
        let (refused, refused_work) = off_chain_proven(
            hub,
            a.snapshot_seq,
            b.snapshot_seq,
            &brackets,
            &on_chain,
            snaps,
            src,
        );
        let w_prov = U512::from(work_on) + U512::from(refused_work);
        let w_span_max = U512::from(
            span.iter()
                .map(|q| proven[q].max_weight)
                .max()
                .unwrap_or(1)
                .max(1),
        );
        let count = count_on + refused;
        let mean = U256::from((work_on / u128::from(count_on)).max(1));
        let approx = |x: U256| {
            let q = x / mean;
            if q > U256::from(u128::MAX) {
                u128::MAX
            } else {
                q.low_u128()
            }
        };
        let lambda = approx(lo_u256);
        let lambda_hi = approx(hi_u256);
        match judge_work_weighted(
            w_prov,
            U512::from(lo_u256),
            U512::from(hi_u256),
            var_lo,
            var_hi,
            w_span_max,
        ) {
            WorkVerdict::TooFew => cx.fail(
                7,
                Some(b.snapshot_seq),
                format!(
                    "snapshots {}..{}: the hub credited work for about {lambda} hub-shares, the sharechain and its proofs show {count} ({refused} of them off the chain)",
                    a.snapshot_seq, b.snapshot_seq
                ),
            ),
            WorkVerdict::TooMany => cx.fail(
                7,
                Some(b.snapshot_seq),
                format!(
                    "snapshots {}..{}: the sharechain and its proofs show {count} hub-shares ({refused} of them off the chain), the hub credited federation work for at most about {lambda_hi}",
                    a.snapshot_seq, b.snapshot_seq
                ),
            ),
            WorkVerdict::Pass => {
                judged_spans += 1;
                j[0]+=U512::from(lo_u256);
                j[1]+=U512::from(hi_u256);
            }
            WorkVerdict::NotJudged => {
                u[0]+=U512::from(lo_u256);
                u[1]+=U512::from(hi_u256);
            }
        }
    }
    let low = e[0] + u[0];
    let high = e[1] + u[1];
    let note=format!("declared fallbacks excluded {skipped_fallback_intervals} intervals, E=[{},{}], U=[{},{}], J=[{},{}], unverified bounds {low}/{} .. {high}/{}",e[0],e[1],u[0],u[1],j[0],j[1],low+j[1],high+j[0]);
    if !unknown && judged_spans > 0 && high * 50 <= high + j[0] {
        cx.pass(7);
        if !high.is_zero() || skipped_fallback_intervals > 0 {
            cx.report.notes.push(format!("Rule 7 pass: {note}"));
        }
    } else {
        let severity = if (judged_spans == 0 && !e[1].is_zero())
            || (!unknown && !low.is_zero() && low >= j[1])
        {
            CoverageSeverity::Critical
        } else if unknown || high * 10 > high + j[0] {
            CoverageSeverity::Warning
        } else {
            CoverageSeverity::Incomplete
        };
        cx.report.rule7_severity = Some(severity);
        let severity = format!("{severity:?}").to_ascii_lowercase();
        cx.not_judged(
            7,
            format!("Rule 7 {severity}: {note}, unknown rescale bounds={unknown}"),
        );
    }
}

/// Rule 7's verdict on a span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkVerdict {
    /// Fewer hub-shares (or less proven weight) than `0.98 λ − 5.5 √λ`:
    /// credited work no hub-share proves.
    TooFew,
    /// More than `1.02 λ' + 5.5 √λ' + 2`: hub-shares whose work was not
    /// credited to the federation.
    TooMany,
    Pass,
    /// Within the upper bound, but too little work to judge the lower one.
    NotJudged,
}

/// Rule 7 in weight space (`U512`, exact integer arithmetic) with compound-Poisson
/// variance (`var_lo`, `var_hi`), `2%` systematic margin (`49/50`, `51/50`),
/// `5.5σ` tail (`275/50`, squared `75_625`), and `+ 2 * w_span_max` carry.
/// Reduces identically to [`judge_work`] when every share in the span has the
/// same weight `w` (`var_lo = lo * w`, `var_hi = hi * w`, `w_span_max = w`).
fn judge_work_weighted(
    mut w_prov: U512,
    mut lo: U512,
    mut hi: U512,
    mut var_lo: U512,
    mut var_hi: U512,
    mut w_span_max: U512,
) -> WorkVerdict {
    // Keep squared 50x products strictly below 2^512 even on adversarial headers.
    let shift = lo
        .bits()
        .max(hi.bits())
        .max(w_prov.bits())
        .max(w_span_max.bits())
        .saturating_sub(240);
    if shift > 0 {
        w_prov >>= shift;
        lo >>= shift;
        hi >>= shift;
        w_span_max >>= shift;
        var_lo >>= shift * 2;
        var_hi >>= shift * 2;
    }
    let c49 = U512::from(49u64);
    let c50 = U512::from(50u64);
    let c51 = U512::from(51u64);
    let c100 = U512::from(100u64);
    let c2401 = U512::from(2_401u64);
    let c75625 = U512::from(75_625u64);

    // Lower bound is above zero: 49 lo > 275 √var_lo <=> 2_401 lo^2 > 75_625 var_lo.
    let judged = c2401 * lo * lo > c75625 * var_lo;
    let lo_49 = c49 * lo;
    let prov_50 = c50 * w_prov;
    let too_few = judged && lo_49 > prov_50 && {
        let d = lo_49 - prov_50;
        d * d > c75625 * var_lo
    };
    let high = c51 * hi + c100 * w_span_max;
    let too_many = prov_50 > high && {
        let d = prov_50 - high;
        d * d > c75625 * var_hi
    };
    if too_few {
        WorkVerdict::TooFew
    } else if too_many {
        WorkVerdict::TooMany
    } else if judged {
        WorkVerdict::Pass
    } else {
        WorkVerdict::NotJudged
    }
}

/// Rule 7 on `count` hub-shares against `lambda`, the hub-shares the
/// credited work implies (from below), and `lambda_hi` (from above). In
/// integers, as everything on an audit path: `n < 0.98 λ − 5.5 √λ` is
/// `49 λ − 50 n > 275 √λ`, compared squared (`275^2 = 75_625`), and so is the
/// upper bound (`1.02 λ' + 5.5 √λ' + 2`).
pub fn judge_work(count: u64, lambda: u128, lambda_hi: u128) -> WorkVerdict {
    // No span of work comes near 2^64 hub-shares; bounded to u64::MAX so counts
    // and implied shares share the same domain without overflow.
    let cap = |l: u128| U512::from(l.min(u128::from(u64::MAX)));
    let (n, l, lh) = (U512::from(count), cap(lambda), cap(lambda_hi));
    judge_work_weighted(n, l, lh, l, lh, U512::one())
}

/// A stretch the hub mined standalone, its node gone (`/federation/fallbacks`), and the
/// federation snapshots its standalone jobs paid, as inclusive ranges. Only those: a
/// root it sent its node meanwhile is federation work once the node's work names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fallback {
    pub start_ms: u64,
    pub end_ms: Option<u64>,
    pub reason: String,
    pub snapshots: Vec<[u32; 2]>,
}

impl Fallback {
    /// Whether a standalone job paid snapshot `seq`.
    pub fn holds(&self, seq: u32) -> bool {
        self.snapshots.iter().any(|[a, b]| (*a..=*b).contains(&seq))
    }

    /// Whether work credited after committed snapshot `a`, up to `b`, includes some
    /// standalone work.
    pub fn within(&self, a: u32, b: u32) -> bool {
        self.snapshots.iter().any(|[x, y]| *x <= b && *y > a)
    }

    fn seqs(&self) -> String {
        let parts: Vec<String> = self
            .snapshots
            .iter()
            .map(|[a, b]| {
                if a == b {
                    a.to_string()
                } else {
                    format!("{a}..{b}")
                }
            })
            .collect();
        parts.join(", ")
    }
}

/// The fallbacks the hub declares; none from a hub that serves no list.
fn fallbacks(hub: &Key32, src: &dyn Sources) -> Result<Vec<Fallback>> {
    let body = match src.hub_get("/federation/fallbacks", None) {
        Ok(env) => verified(env, hub)?,
        Err(sources::SourceError::NotFound(_)) => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };
    Ok(body["fallbacks"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| Fallback {
            start_ms: str_u64(f, "start_ms"),
            end_ms: f["end_ms"].as_u64(),
            reason: f["reason"].as_str().unwrap_or("").to_string(),
            snapshots: serde_json::from_value(f["snapshots"].clone()).unwrap_or_default(),
        })
        .collect())
}

/// The weight credited between the first and last of `headers` (committed
/// snapshots of one scale generation, oldest first), bounded pair by pair
/// across consecutive snapshots: from below at the later snapshot's `D`, and
/// from above at the earlier snapshot's `D`.
pub fn credited_bounds(headers: &[&SnapshotHeader]) -> (U256, U256) {
    let lo = headers.windows(2).fold(U256::zero(), |acc, w| {
        acc.saturating_add(
            (U256::from(w[1].total_stored.saturating_sub(w[0].total_stored))
                * U256::from(w[1].d_at_snapshot))
                >> 64,
        )
    });
    let hi = headers.windows(2).fold(U256::zero(), |acc, w| {
        acc.saturating_add(
            (U256::from(w[1].total_stored.saturating_sub(w[0].total_stored))
                * U256::from(w[0].d_at_snapshot))
                >> 64,
        )
    });
    (lo, hi)
}

/// The hub's hub-shares committing snapshots in `[a, b)` that the sharechain
/// does not show, whose proof holds: the root of the snapshot it names, and a
/// hash meeting its local bracket's required target, credited at that bracket's
/// conservative weight. Returns `(refused_count, refused_work)`.
fn off_chain_proven(
    hub: &Key32,
    a: u32,
    b: u32,
    brackets: &[OffChainBracket],
    on_chain: &std::collections::HashSet<Key32>,
    snaps: &HashMap<u32, SnapView>,
    src: &dyn Sources,
) -> (u64, u128) {
    let to = b.saturating_sub(1);
    let mut n = 0u64;
    let mut work = 0u128;
    // Each snapshot's root. When hashrate far outruns the share chain most hub-shares
    // are refused, and a snapshot all of whose shares were refused is in no chain
    // record, so `snaps` has not got it: its header is asked for here, once. Skipping
    // those undercounted proven work (lab, 2026-11-03).
    let mut roots: HashMap<u32, Option<Key32>> = HashMap::new();
    // The hub answers a page at a time. Its list only grows at the end, so an offset
    // holds; `seen` is for a hub that serves a share twice, which must count once.
    let mut seen: HashSet<Key32> = HashSet::new();
    let mut offset = 0usize;
    for _ in 0..MAX_PAGES {
        let Ok(env) = src.hub_get(
            &format!("/hubshares?from_seq={a}&to_seq={to}&offset={offset}"),
            None,
        ) else {
            return (n, work);
        };
        let Ok(body) = verified(env, hub) else {
            return (n, work);
        };
        let page = body["hub_shares"].as_array().cloned().unwrap_or_default();
        let mut wanted: Vec<(Key32, u32, u64)> = Vec::new();
        let mut new = 0usize;
        for r in &page {
            let Ok(share) = Key32::from_hex(r["share_hash"].as_str().unwrap_or("")) else {
                continue;
            };
            let Ok(seq) = u32::try_from(r["snapshot_seq"].as_u64().unwrap_or(u64::MAX)) else {
                continue;
            };
            if !seen.insert(share) {
                continue;
            }
            new += 1;
            if let Some((t_check, w_credit)) = bracket_for(brackets, seq) {
                if !on_chain.contains(&share) && meets(&share.0, t_check) {
                    wanted.push((share, seq, w_credit));
                }
            }
        }
        // A page of nothing new does not move the list on: a hub that serves the
        // same page for ever has no more to count.
        if new == 0 || seen.len() > MAX_ITEMS {
            return (n, work);
        }
        let shares: Vec<Key32> = wanted.iter().map(|w| w.0).collect();
        let proven = src.prove_hub_shares(hub, &shares);
        for (share, seq, w_credit) in wanted {
            let root = *roots.entry(seq).or_insert_with(|| match snaps.get(&seq) {
                Some(view) => Some(Key32(view.header.hub_ledger_root())),
                None => served_root(hub, seq, src),
            });
            if root.is_some() && proven.get(&share) == root.map(|r| (seq, r)).as_ref() {
                n += 1;
                work = work.saturating_add(u128::from(w_credit));
            }
        }
        if body["truncated"] != json!(true) {
            return (n, work);
        }
        offset += page.len();
    }
    (n, work)
}

/// The root of the federation snapshot `seq`, by the header the hub serves.
fn served_root(hub: &Key32, seq: u32, src: &dyn Sources) -> Option<Key32> {
    let env = src
        .hub_get(&format!("/ledger/{seq}?path=federation"), None)
        .ok()?;
    let body = verified(env, hub).ok()?;
    let bytes = hex::decode(body["header_hex"].as_str()?).ok()?;
    let header = SnapshotHeader::from_bytes(&bytes).ok()?;
    (header.snapshot_seq == seq && header.path == Path::Federation)
        .then(|| Key32(header.hub_ledger_root()))
}

/// Fetch header + proof of snapshot `seq` on `path`; returns the view and
/// whether the Merkle path verified.
fn load_snapshot(
    src: &dyn Sources,
    keys: &HubKeys,
    path: Path,
    seq: u32,
    npub_hex: &str,
) -> Result<(SnapView, bool)> {
    let current = keys.current();
    let hub = &current;
    let pq = format!("path={}", path.as_str());
    let lb = verified(src.hub_get(&format!("/ledger/{seq}?{pq}"), None)?, hub)?;
    let header_hex = lb["header_hex"].as_str().unwrap_or("").to_string();
    let header = SnapshotHeader::from_bytes(&hex::decode(&header_hex)?)?;
    if header.snapshot_seq != seq
        || header.hub_npub != keys.key_at(path, seq)
        || header.path != path
    {
        return Err(anyhow!("header is for another snapshot, path or hub"));
    }
    match src.hub_get(&format!("/proof/{seq}/{npub_hex}?{pq}"), None) {
        Ok(env) => {
            let pb = verified(env, hub)?;
            // The header's version fixes the leaf's layout (amendment 15).
            let leaf = LedgerLeaf::from_bytes(
                &hex::decode(pb["leaf_hex"].as_str().unwrap_or(""))?,
                header.version,
            )?;
            let path: Vec<ProofStep> = serde_json::from_value(pb["path"].clone())?;
            let proof_header = pb["header_hex"].as_str().unwrap_or("");
            let ok = proof_header == header_hex
                && merkle::verify(&leaf.hash(), &path, &header.tree_root.0);
            Ok((
                SnapView {
                    header,
                    header_hex,
                    leaf: Some(leaf),
                },
                ok,
            ))
        }
        Err(SourceError::NotFound(_)) => Ok((
            SnapView {
                header,
                header_hex,
                leaf: None,
            },
            true,
        )),
        Err(e) => Err(e.into()),
    }
}

fn emit_evidence(
    cfg: &AuditConfig,
    cx: &mut Ctx,
    rule: u8,
    seq: u32,
    share: Option<Key32>,
    content: Value,
    src: &dyn Sources,
) {
    let Some(key) = &cfg.miner_key else { return };
    if cx
        .report
        .evidence
        .iter()
        .any(|e| e.tag("rule") == Some(&rule.to_string()))
    {
        return; // one event per rule per run
    }
    let mut tags = vec![
        tag("p", cfg.hub_npub.hex()),
        tag("rule", rule.to_string()),
        tag("path", cfg.path.as_str()),
        tag("seq", seq.to_string()),
        tag("chain", cfg.chain.clone()),
    ];
    if let Some(s) = share {
        tags.push(tag("share", s.hex()));
    }
    let ev = Event::new_signed(
        key,
        kinds::EVIDENCE,
        tags,
        content.to_string(),
        cfg.clock.now_ms() / 1000,
    );
    if let Err(e) = src.publish_evidence(&ev) {
        tracing::warn!("publishing evidence: {e}");
    }
    cx.report.evidence.push(ev);
}

#[cfg(test)]
mod tests {
    use super::*;
    use hubledger::scoring::{alpha_for_window, ScoreLedger};

    /// A header with only what rule 7 reads.
    fn header(seq: u32, d: u128, total: u128) -> SnapshotHeader {
        SnapshotHeader {
            clock: None,
            hub_npub: Key32([1; 32]),
            path: Path::Federation,
            snapshot_seq: seq,
            scale_gen: 0,
            d_at_snapshot: d,
            total_stored: total,
            leaf_count: 1,
            tree_root: Key32([0; 32]),
            donation_bps_committed: 0,
            taken_at_ms: seq as u64,
            version: hubledger::SNAPSHOT_V2,
        }
    }

    #[test]
    fn rule7_intersects_signed_work_with_scores_and_multi_quantum_decay() {
        use hubledger::scoring::{DEFAULT_ALPHA_V2_FP, ONE_FP, Q_WORK};
        let terms = work_clock::Terms {
            q: Q_WORK,
            alpha: DEFAULT_ALPHA_V2_FP,
            threshold: 32,
        };
        let mut l = ScoreLedger::new(terms.alpha, 32).with_work_clock(terms.q);
        let snap = |l: &ScoreLedger| SnapshotHeader {
            clock: l.clock,
            scale_gen: l.scale_gen,
            ..header(1, l.d_fp, l.total_stored)
        };
        l.d_fp = ONE_FP >> 10;
        let a = snap(&l);
        let mut factors = HashMap::new();
        for steps in [5, 13, 192, 8131] {
            l.credit(Key32([1; 32]), (steps * Q_WORK) as u64);
        }
        let b = snap(&l);
        assert!(terms.checked(&a, &b, &factors).unwrap().is_some());
        let mut lie = b.clone();
        lie.total_stored /= 2;
        assert!(terms.checked(&a, &lie, &factors).is_err());
        lie = b.clone();
        lie.d_at_snapshot -= 1 << 24;
        assert!(terms.checked(&a, &lie, &factors).is_err());
        lie = b;
        lie.version = 1;
        assert!(terms.clock(&lie).is_err());
        l.d_fp = (1 << 32) + 32;
        // The next unit must cross, so no work can disappear before the reset.
        l.clock.as_mut().unwrap().work_carry = Q_WORK - 1;
        let a = snap(&l);
        let r = l
            .credit(Key32([2; 32]), (Q_WORK * 17 + 92) as u64)
            .rescale
            .unwrap();
        factors.insert(r.scale_gen_new, r.factor_fp);
        let mut b = snap(&l);
        assert!(terms.checked(&a, &b, &factors).unwrap().is_some());
        // Inverse-D credits can exceed raw work by about 289 units here.
        // Move beyond that legitimate rounding and decay interval.
        b.clock.as_mut().unwrap().work_carry += 1024;
        assert!(terms.checked(&a, &b, &factors).is_err());
        b.clock = l.clock;
        b.total_stored *= 2;
        assert!(terms.checked(&a, &b, &factors).is_err());
    }

    #[test]
    fn a_hub_on_another_federation_or_share_chain_is_not_audited() {
        struct Node(Option<String>);
        impl Sources for Node {
            fn hub_get(
                &self,
                _: &str,
                _: Option<&SigningKey>,
            ) -> std::result::Result<Envelope, SourceError> {
                unreachable!()
            }
            fn fed_hub_shares(
                &self,
                _: &Key32,
            ) -> std::result::Result<Vec<ShareBlock>, SourceError> {
                unreachable!()
            }
            fn fed_blocks(&self) -> std::result::Result<Vec<BlockRecord>, SourceError> {
                unreachable!()
            }
            fn chain_tip(&self) -> std::result::Result<u32, SourceError> {
                unreachable!()
            }
            fn chain_payments(
                &self,
                _: &[u8],
            ) -> std::result::Result<Vec<sources::Payment>, SourceError> {
                unreachable!()
            }
            fn publish_evidence(&self, _: &Event) -> std::result::Result<(), SourceError> {
                unreachable!()
            }
            fn share_chain_genesis(&self) -> std::result::Result<Option<String>, SourceError> {
                Ok(self.0.clone())
            }
        }
        let info = json!({"federation_id": "aa", "genesis_share_hash": "bb"});
        let node = Node(Some("bb".into()));
        check_federation(&info, Some("aa"), Some("bb"), &node).unwrap();
        check_federation(&info, None, None, &node).unwrap();
        assert!(check_federation(&info, Some("cc"), None, &node)
            .unwrap_err()
            .to_string()
            .contains("your parameter file"));
        assert!(
            check_federation(&info, None, None, &Node(Some("dd".into())))
                .unwrap_err()
                .to_string()
                .contains("your node follows dd")
        );
        // A hub with no parameter file claims nothing about a federation.
        assert!(check_federation(&json!({}), Some("aa"), None, &node).is_err());
        check_federation(&json!({}), None, None, &Node(None)).unwrap();
        // A hub that names no genesis still mines on the one the node follows, which
        // must be the miner's parameter file's.
        let silent = json!({"federation_id": "aa"});
        check_federation(&silent, Some("aa"), Some("bb"), &node).unwrap();
        assert!(check_federation(&silent, Some("aa"), Some("ee"), &node)
            .unwrap_err()
            .to_string()
            .contains("your parameter file's is ee"));
    }

    #[test]
    fn rule_7_reads_every_page_of_hub_shares_once() {
        /// A hub with `rows` hub-shares `(share, seq)`, answering `PAGE` at a time.
        struct PagedHub {
            key: SigningKey,
            rows: Vec<(Key32, u32)>,
        }
        const PAGE: usize = 4;
        impl PagedHub {
            fn header(&self, seq: u32) -> SnapshotHeader {
                let mut h = header(seq, 1 << 64, 1000);
                h.hub_npub = self.key.pubkey();
                h
            }
        }
        impl Sources for PagedHub {
            fn hub_get(
                &self,
                path: &str,
                _auth: Option<&SigningKey>,
            ) -> Result<Envelope, SourceError> {
                let body = if let Some(q) = path.strip_prefix("/hubshares?from_seq=") {
                    let (from, rest) = q.split_once("&to_seq=").unwrap();
                    let (to, offset) = rest.split_once("&offset=").unwrap();
                    let (from, to): (u32, u32) = (from.parse().unwrap(), to.parse().unwrap());
                    let rows: Vec<&(Key32, u32)> = self
                        .rows
                        .iter()
                        .filter(|r| (from..=to).contains(&r.1))
                        .skip(offset.parse().unwrap())
                        .take(PAGE)
                        .collect();
                    json!({
                        "truncated": rows.len() == PAGE,
                        "hub_shares": rows.iter().map(|r| json!({
                            "share_hash": r.0.hex(),
                            "snapshot_seq": r.1,
                        })).collect::<Vec<_>>(),
                    })
                } else {
                    let seq: u32 = path
                        .strip_prefix("/ledger/")
                        .and_then(|p| p.split('?').next())
                        .unwrap()
                        .parse()
                        .unwrap();
                    json!({ "header_hex": hex::encode(self.header(seq).to_bytes()) })
                };
                Ok(Envelope::sign(&self.key, body, 1))
            }
            fn prove_hub_share(&self, _hub: &Key32, share: &Key32) -> Option<(u32, Key32)> {
                let seq = self.rows.iter().find(|r| &r.0 == share)?.1;
                Some((seq, Key32(self.header(seq).hub_ledger_root())))
            }
            fn fed_hub_shares(&self, _hub: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
                Ok(vec![])
            }
            fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError> {
                Ok(vec![])
            }
            fn chain_tip(&self) -> Result<u32, SourceError> {
                Ok(0)
            }
            fn chain_payments(&self, _script: &[u8]) -> Result<Vec<Payment>, SourceError> {
                Ok(vec![])
            }
            fn publish_evidence(&self, _ev: &Event) -> Result<(), SourceError> {
                Ok(())
            }
        }
        // Pages end inside snapshots 2 and 4; snapshot 5 alone fills more than a page.
        let seqs = [1, 1, 2, 2, 2, 3, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 6, 7];
        let key = SigningKey::from_seed("paged hub");
        let rows: Vec<(Key32, u32)> = seqs
            .iter()
            .enumerate()
            .map(|(i, seq)| (Key32([i as u8 + 1; 32]), *seq))
            .collect();
        let hub = PagedHub {
            key: key.clone(),
            rows: rows.clone(),
        };
        let on_chain: HashSet<Key32> = [rows[0].0].into_iter().collect();
        let brackets = [OffChainBracket {
            q_lo: 1,
            q_hi: 8,
            target: U256::MAX,
            weight: 10,
        }];
        let (n, w) = off_chain_proven(
            &key.pubkey(),
            1,
            8,
            &brackets,
            &on_chain,
            &HashMap::new(),
            &hub,
        );
        assert_eq!(
            n,
            seqs.len() as u64 - 1,
            "one is on the chain, the rest proven once"
        );
        assert_eq!(w, u128::from(n) * 10);
    }

    #[test]
    fn only_a_listed_prunable_snapshot_may_be_gone() {
        let prunable: HashSet<u32> = [7].into_iter().collect();
        let gone = |b: &str| anyhow::Error::new(sources::SourceError::NotFound(b.into()));
        let body = r#"{"error":{"code":"gone","message":"upstream snapshot 7 was pruned"}}"#;
        assert!(pruned_since_listed(&prunable, 7, &gone(body)));
        assert!(
            !pruned_since_listed(&prunable, 8, &gone(body)),
            "not listed as prunable"
        );
        assert!(
            !pruned_since_listed(&prunable, 7, &gone(r#"{"error":{"code":"not_found"}}"#)),
            "not found is not gone"
        );
        assert!(!pruned_since_listed(
            &prunable,
            7,
            &anyhow!("header is for another snapshot")
        ));
    }

    #[test]
    fn a_fallback_covers_its_snapshots_and_the_work_up_to_them() {
        // Standalone jobs on 10..=20 and 23..=25; 21 and 22 were roots sent to the node.
        let f = Fallback {
            start_ms: 0,
            end_ms: None,
            reason: String::new(),
            snapshots: vec![[10, 20], [23, 25]],
        };
        assert!(!f.holds(9) && f.holds(10) && f.holds(20) && !f.holds(21) && f.holds(24));
        // Work credited after snapshot a, up to b.
        assert!(!f.within(2, 9), "all before it");
        assert!(f.within(2, 10), "up to its first snapshot");
        assert!(f.within(19, 30), "from inside it");
        assert!(!f.within(20, 22), "between its ranges, on roots");
        assert!(!f.within(25, 30), "all after it");
        assert_eq!(f.seqs(), "10..20, 23..25");
    }

    #[test]
    fn rule_7_bounds_both_ways() {
        // An honest count, too few (a phantom miner), too many.
        assert_eq!(judge_work(100, 100, 100), WorkVerdict::Pass);
        assert_eq!(judge_work(30, 100, 100), WorkVerdict::TooFew);
        assert_eq!(judge_work(170, 100, 100), WorkVerdict::TooMany);
        // A hub that receipts half its federation work as upstream: its
        // hub-shares prove twice the federation work it credited.
        assert_eq!(judge_work(100, 50, 50), WorkVerdict::TooMany);
        // ...or all of it: no federation credit at all, 40 hub-shares.
        assert_eq!(judge_work(40, 0, 0), WorkVerdict::TooMany);
        // Too little work to judge from below, nothing too many above; and
        // the two hub-shares a span's end may carry over.
        assert_eq!(judge_work(3, 4, 4), WorkVerdict::NotJudged);
        assert_eq!(judge_work(2, 0, 0), WorkVerdict::NotJudged);
        assert_eq!(judge_work(3, 0, 0), WorkVerdict::TooMany);
        // The bounds exactly, in integers (2% + 5.5σ): at λ = 100 the low bound
        // is 0.98*100 - 5.5*10 = 43 and the high one 1.02*100 + 5.5*10 + 2 = 159;
        // λ = 32 is the least work judged from below (2401*31 = 74431 <= 75625 < 2401*32).
        assert_eq!(judge_work(43, 100, 100), WorkVerdict::Pass);
        assert_eq!(judge_work(42, 100, 100), WorkVerdict::TooFew);
        assert_eq!(judge_work(159, 100, 100), WorkVerdict::Pass);
        assert_eq!(judge_work(160, 100, 100), WorkVerdict::TooMany);
        assert_eq!(judge_work(0, 31, 31), WorkVerdict::NotJudged);
        assert_eq!(judge_work(0, 32, 32), WorkVerdict::TooFew);
        assert_eq!(
            judge_work(u64::MAX, u128::MAX, u128::MAX),
            WorkVerdict::Pass
        );
    }

    /// Over a span of three decay windows, reading both `lo` and `hi` pair by
    /// pair keeps both within a few percent of the truth (where reading `lo` at
    /// only the last snapshot's `D` decayed to a third of the truth and let
    /// multi-window phantom dilution escape).
    #[test]
    fn rule_7_upper_bound_survives_the_decay() {
        let w = 65_536u64;
        let mut l = ScoreLedger::new(alpha_for_window(1_000), 32);
        let mut headers = vec![header(1, l.d_fp, l.total_stored)];
        for i in 1..=3_000u32 {
            l.credit(Key32([2; 32]), w);
            if i % 50 == 0 {
                headers.push(header(1 + i / 50, l.d_fp, l.total_stored));
            }
        }
        let refs: Vec<&SnapshotHeader> = headers.iter().collect();
        let (lo, hi) = credited_bounds(&refs);
        let truth = U256::from(3_000 * w as u128);
        assert!(lo <= truth && truth <= hi, "{lo} {truth} {hi}");
        assert!(hi < truth * U256::from(104u8) / U256::from(100u8), "{hi}");
        assert!(lo > truth * U256::from(96u8) / U256::from(100u8), "{lo}");
        // Hub-shares ten times a share's weight: 300 for the true work.
        let mean = U256::from(10 * w);
        let (lambda, lambda_hi) = ((lo / mean).low_u128(), (hi / mean).low_u128());
        assert_eq!(judge_work(300, lambda, lambda_hi), WorkVerdict::Pass);
        // Two thirds of the work receipted upstream: the hub credits 100
        // hub-shares' worth, the chain shows 300.
        assert_eq!(
            judge_work(300, lambda / 3, lambda_hi / 3),
            WorkVerdict::TooMany
        );
        // One snapshot pair: still uses the single-pair formula (which decays
        // across 3 windows to a third of truth when intermediate headers are omitted).
        let pair = [&headers[0], &headers[60]];
        let (lo_pair, _) = credited_bounds(&pair);
        assert!(lo_pair < truth / U256::from(3u8) + U256::from(w));
        assert!(lo > lo_pair * U256::from(2u8));
    }

    /// Multi-window phantom dilution (25% phantom work across 3 decay windows):
    /// pairwise `lo` keeps the lower bound tight and catches `TooFew`, whereas
    /// the old single-endpoint `lo` decayed to ~1/3 of truth and missed it.
    #[test]
    fn rule_7_catches_multi_window_phantom_dilution() {
        let w = 65_536u64;
        let mut l = ScoreLedger::new(alpha_for_window(1_000), 32);
        let mut headers = vec![header(1, l.d_fp, l.total_stored)];
        for i in 1..=4_000u32 {
            // 3 real shares + 1 phantom share out of every 4 (25% phantom dilution).
            let miner = if i % 4 == 0 {
                Key32([9; 32])
            } else {
                Key32([2; 32])
            };
            l.credit(miner, w);
            if i % 50 == 0 {
                headers.push(header(1 + i / 50, l.d_fp, l.total_stored));
            }
        }
        let refs: Vec<&SnapshotHeader> = headers.iter().collect();
        let (lo, hi) = credited_bounds(&refs);
        // Hub-shares weigh 2 * w: 3,000 real shares produce 1,500 hub-shares,
        // while 4,000 credited shares imply ~2,000 hub-shares.
        let share_w = U256::from(2 * w);
        let (lambda, lambda_hi) = ((lo / share_w).low_u128(), (hi / share_w).low_u128());
        assert_eq!(judge_work(1_500, lambda, lambda_hi), WorkVerdict::TooFew);
        // Under the old single-endpoint lo, 1,500 hub-shares exceeded the decayed bound.
        let (lo_old, _) = credited_bounds(&[headers.first().unwrap(), headers.last().unwrap()]);
        let lambda_old = (lo_old / share_w).low_u128();
        assert!(lambda_old < 1_500, "old decayed lambda was {lambda_old}");
    }

    /// Helper `Sources` for direct `work_conserved` tests: serves share bits,
    /// optional off-chain `/hubshares`, and proofs.
    struct WorkTestSrc {
        key: SigningKey,
        bits: HashMap<Key32, u32>,
        off_chain: Vec<(Key32, u32)>,
        headers: HashMap<u32, SnapshotHeader>,
    }

    impl Sources for WorkTestSrc {
        fn hub_get(&self, path: &str, _auth: Option<&SigningKey>) -> Result<Envelope, SourceError> {
            let body = if let Some(q) = path.strip_prefix("/hubshares?from_seq=") {
                let (from, rest) = q.split_once("&to_seq=").unwrap();
                let (to, offset) = rest.split_once("&offset=").unwrap();
                let (from, to): (u32, u32) = (from.parse().unwrap(), to.parse().unwrap());
                let off: usize = offset.parse().unwrap();
                let rows: Vec<&(Key32, u32)> = self
                    .off_chain
                    .iter()
                    .filter(|(_, s)| (from..=to).contains(s))
                    .skip(off)
                    .collect();
                json!({
                    "truncated": false,
                    "hub_shares": rows.iter().map(|(h, s)| json!({
                        "share_hash": h.hex(),
                        "snapshot_seq": s,
                    })).collect::<Vec<_>>(),
                })
            } else if let Some(rest) = path.strip_prefix("/ledger/") {
                let seq: u32 = rest.split('?').next().unwrap().parse().unwrap();
                let h = self
                    .headers
                    .get(&seq)
                    .ok_or_else(|| SourceError::NotFound(path.into()))?;
                json!({ "header_hex": hex::encode(h.to_bytes()) })
            } else {
                return Err(SourceError::NotFound(path.into()));
            };
            Ok(Envelope::sign(&self.key, body, 1))
        }
        fn share_bits(&self, share: &Key32) -> Option<u32> {
            self.bits.get(share).copied()
        }
        fn prove_hub_share(&self, _hub: &Key32, share: &Key32) -> Option<(u32, Key32)> {
            let seq = self.off_chain.iter().find(|(h, _)| h == share)?.1;
            let root = self.headers.get(&seq)?.hub_ledger_root();
            Some((seq, Key32(root)))
        }
        fn fed_hub_shares(&self, _: &Key32) -> Result<Vec<ShareBlock>, SourceError> {
            Ok(vec![])
        }
        fn fed_blocks(&self) -> Result<Vec<BlockRecord>, SourceError> {
            Ok(vec![])
        }
        fn chain_tip(&self) -> Result<u32, SourceError> {
            Ok(0)
        }
        fn chain_payments(&self, _: &[u8]) -> Result<Vec<Payment>, SourceError> {
            Ok(vec![])
        }
        fn publish_evidence(&self, _: &Event) -> Result<(), SourceError> {
            Ok(())
        }
    }

    fn test_ctx(hub: Key32) -> Ctx {
        Ctx {
            work_terms: None,
            report: Report {
                rule7_severity: None,
                hub_npub: hub,
                miner_npub: Key32([2; 32]),
                path: Path::Federation,
                checked_ms: 0,
                rules: BTreeMap::new(),
                failures: vec![],
                receipts: 0,
                snapshots_checked: 0,
                snapshots_pruned_meanwhile: 0,
                blocks_checked: 0,
                expected_sats: 0,
                received_sats: 0,
                upstream_due_sats: 0,
                upstream_days_checked: 0,
                relay_headers_checked: 0,
                unexplained_blocks: 0,
                unexplained_sats: 0,
                blocks_before_retention: 0,
                fallbacks: vec![],
                terms: vec![],
                upstream_pools: vec![],
                split: None,
                account: None,
                evidence: vec![],
                notes: vec![],
                memory: Memory::default(),
            },
            touched: BTreeMap::new(),
        }
    }

    fn share_block(hub: Key32, hash: Key32, seq: u32) -> ShareBlock {
        ShareBlock {
            index: 0,
            share_hash: hash,
            prev_share: Key32::default(),
            hub_npub: hub,
            payout_script: vec![],
            snapshot_seq: seq,
            hub_ledger_root: Key32::default(),
            donation_bps: 0,
            weight: 0,
            height: 0,
            is_block: false,
            received_ms: 0,
        }
    }

    #[test]
    fn rule7_intersects_the_score_bracket_across_a_rescale() {
        use hubledger::scoring::{DEFAULT_ALPHA_V2_FP, Q_WORK};
        let terms = work_clock::Terms {
            q: Q_WORK,
            alpha: DEFAULT_ALPHA_V2_FP,
            threshold: 32,
        };
        let mut ledger = ScoreLedger::new(terms.alpha, 32).with_work_clock(Q_WORK);
        ledger.d_fp = (1 << 32) + 32;
        let a = SnapshotHeader {
            clock: ledger.clock,
            ..header(1, ledger.d_fp, 0)
        };
        let event = ledger
            .credit(Key32([1; 32]), Q_WORK as u64)
            .rescale
            .unwrap();
        let factors = HashMap::from([(event.scale_gen_new, event.factor_fp)]);
        let mut b = SnapshotHeader {
            clock: ledger.clock,
            scale_gen: ledger.scale_gen,
            ..header(2, ledger.d_fp, ledger.total_stored)
        };
        assert!(terms.checked(&a, &b, &factors).unwrap().is_some());
        b.total_stored = b.total_stored * 60 / 100;
        assert_eq!(
            terms.checked(&a, &b, &factors),
            Err("work clock outside score-derived bracket")
        );
    }

    #[test]
    fn rule7_rejects_partial_credit_with_full_work_clock() {
        use hubledger::scoring::{DEFAULT_ALPHA_V2_FP, ONE_FP, Q_WORK};
        let key = SigningKey::from_seed("clock bracket");
        let hub = key.pubkey();
        let terms = work_clock::Terms {
            q: Q_WORK,
            alpha: DEFAULT_ALPHA_V2_FP,
            threshold: 32,
        };
        let mut ledger = ScoreLedger::new(terms.alpha, 32).with_work_clock(Q_WORK);
        ledger.d_fp = ONE_FP * 55 / 100;
        let a = SnapshotHeader {
            clock: ledger.clock,
            ..header(1, ledger.d_fp, 0)
        };
        for _ in 0..1000 {
            ledger.credit(hub, (4 * Q_WORK) as u64);
        }
        let mut b = SnapshotHeader {
            clock: ledger.clock,
            ..header(2, ledger.d_fp, ledger.total_stored)
        };
        let work = U256::from(4000 * Q_WORK);
        assert_eq!(
            terms.checked(&a, &b, &HashMap::new()),
            Ok(Some((work, work)))
        );
        b.total_stored = b.total_stored * 60 / 100;
        let snaps = [a, b]
            .into_iter()
            .map(|h| {
                (
                    h.snapshot_seq,
                    SnapView {
                        header_hex: hex::encode(h.to_bytes()),
                        header: h,
                        leaf: None,
                    },
                )
            })
            .collect();
        let hashes = [Key32([1; 32]), Key32([2; 32])];
        let src = WorkTestSrc {
            key,
            bits: hashes.into_iter().map(|k| (k, 0x1d00_ffff)).collect(),
            off_chain: vec![],
            headers: HashMap::new(),
        };
        let shares = [
            share_block(hub, hashes[0], 1),
            share_block(hub, hashes[1], 2),
        ];
        let mut cx = test_ctx(hub);
        cx.work_terms = Some(terms);
        work_conserved(
            &hub,
            &shares,
            &snaps,
            &[],
            &HashMap::new(),
            &[],
            &src,
            &mut cx,
        );
        assert_eq!(cx.touched.get(&7), Some(&Status::Fail));
        assert!(cx
            .report
            .failures
            .iter()
            .any(|f| f.detail.contains("score-derived bracket")));
    }

    /// An honest hub crossing a 16x ASERT difficulty ramp within a single span
    /// passes Rule 7 with compound-Poisson variance, even with an ordinary
    /// -3σ fluctuation in the high-difficulty phase that skewed the old
    /// unweighted mean-weight check.
    #[test]
    fn rule_7_honest_hub_survives_16x_asert_difficulty_ramp() {
        let key = SigningKey::from_seed("ramp hub");
        let hub = key.pubkey();
        let bits_1x: u32 = 0x1d00_ffff; // diff 1, w = 65_536
        let bits_16x: u32 = 0x1d00_1000; // ~16x diff, w = 1_048_576
        let w1 = share_weight(bits_1x);
        let w16 = share_weight(bits_16x);
        assert!(w16 >= 15 * w1 && w16 <= 17 * w1);

        // No decay (D = 2^64 constant) to isolate the difficulty-ramp variance.
        let d = 1u128 << 64;
        // Phase 1 (seq 1 -> 2): 500 expected shares at 1x -> hub finds 520 (+0.9σ).
        // Phase 2 (seq 2 -> 3): 40 expected shares at 16x -> hub finds 20 (-3.16σ).
        let cred_1 = 500u128 * u128::from(w1);
        let cred_2 = 40u128 * u128::from(w16);
        let h1 = header(1, d, 0);
        let h2 = header(2, d, cred_1);
        let h3 = header(3, d, cred_1 + cred_2);
        let mut snaps = HashMap::new();
        for h in [&h1, &h2, &h3] {
            snaps.insert(
                h.snapshot_seq,
                SnapView {
                    header: h.clone(),
                    header_hex: hex::encode(h.to_bytes()),
                    leaf: None,
                },
            );
        }
        let mut hub_shares = Vec::new();
        let mut bits = HashMap::new();
        let mut idx = 1u32;
        let mut add = |seq: u32, b: u32, count: usize| {
            for _ in 0..count {
                let mut raw = [0u8; 32];
                raw[..4].copy_from_slice(&idx.to_le_bytes());
                idx += 1;
                let h = Key32(raw);
                bits.insert(h, b);
                hub_shares.push(share_block(hub, h, seq));
            }
        };
        add(1, bits_1x, 520);
        add(2, bits_16x, 20);
        add(3, bits_16x, 1);

        let src = WorkTestSrc {
            key,
            bits,
            off_chain: vec![],
            headers: HashMap::new(),
        };
        let mut cx = test_ctx(hub);
        work_conserved(
            &hub,
            &hub_shares,
            &snaps,
            &[],
            &HashMap::new(),
            &[],
            &src,
            &mut cx,
        );
        assert!(cx.report.failures.is_empty(), "{:?}", cx.report.failures);
        assert_eq!(cx.touched.get(&7), Some(&Status::Pass));
    }

    /// Off-chain PoW amplification attempt: withholding easy (`w=1x`) shares
    /// next to a hard (`w=128x`) snapshot cannot forge `128x` weight, either at
    /// the hard snapshot itself (rejected by `exact_target`) or at an
    /// intermediate snapshot (credited only at `between_weight = min_weight`).
    #[test]
    fn rule_7_blocks_off_chain_pow_amplification() {
        let key = SigningKey::from_seed("amp hub");
        let hub = key.pubkey();
        let bits_easy: u32 = 0x1d00_ffff; // w = 65_536
        let bits_hard: u32 = 0x1c02_0000; // ~128x harder
        let w_easy = share_weight(bits_easy);
        let w_hard = share_weight(bits_hard);
        assert!(w_hard >= 100 * w_easy);

        let t_easy = from_compact(bits_easy);
        let t_hard = from_compact(bits_hard);
        assert!(t_easy > t_hard);

        let d = 1u128 << 64;
        // Hub credits 100 hard shares' worth of work (100 * w_hard) across seq 1..3,
        // has only 1 real on-chain hard share at seq 1 and 1 easy share at seq 3,
        // and tries to pad with 100 easy off-chain shares (hashes meeting t_easy
        // but NOT t_hard) split across seq 1 and intermediate seq 2.
        let mut h1 = header(1, d, 0);
        let mut h2 = header(2, d, 50 * u128::from(w_hard));
        let mut h3 = header(3, d, 100 * u128::from(w_hard));
        for h in [&mut h1, &mut h2, &mut h3] {
            h.hub_npub = hub;
        }
        let mut snaps = HashMap::new();
        for h in [&h1, &h3] {
            snaps.insert(
                h.snapshot_seq,
                SnapView {
                    header: h.clone(),
                    header_hex: hex::encode(h.to_bytes()),
                    leaf: None,
                },
            );
        }
        let mut headers_map = HashMap::new();
        for h in [&h1, &h2, &h3] {
            headers_map.insert(h.snapshot_seq, h.clone());
        }

        let on1 = Key32([0; 32]);
        let on3 = Key32([1; 32]);
        let mut bits = HashMap::new();
        bits.insert(on1, bits_hard);
        bits.insert(on3, bits_easy);
        let hub_shares = vec![share_block(hub, on1, 1), share_block(hub, on3, 3)];

        // Easy hashes strictly between t_hard and t_easy (meet t_easy, fail t_hard).
        let mut off_chain = Vec::new();
        for i in 1..=100u64 {
            let val = t_hard + U256::from(i);
            assert!(val <= t_easy && val > t_hard);
            let mut raw = [0u8; 32];
            val.to_little_endian(&mut raw);
            let seq = if i <= 50 { 1 } else { 2 };
            off_chain.push((Key32(raw), seq));
        }

        let src = WorkTestSrc {
            key,
            bits,
            off_chain,
            headers: headers_map,
        };
        let on_chain_set: HashSet<Key32> = [on1, on3].into_iter().collect();
        let brackets = [OffChainBracket {
            q_lo: 1,
            q_hi: 3,
            target: t_easy,
            weight: w_easy,
        }];
        let (refused, refused_work) =
            off_chain_proven(&hub, 1, 3, &brackets, &on_chain_set, &snaps, &src);
        // All 100 easy shares across `[q_lo, q_hi)` count only at `w_easy` (NOT `w_hard`),
        // so zero PoW amplification is possible.
        assert_eq!(refused, 100);
        assert_eq!(refused_work, 100 * u128::from(w_easy));

        let mut cx = test_ctx(hub);
        work_conserved(
            &hub,
            &hub_shares,
            &snaps,
            &[],
            &HashMap::new(),
            &[],
            &src,
            &mut cx,
        );
        assert!(
            cx.report.failures.iter().any(|f| f.rule == 7),
            "expected Rule 7 TooFew failure, got {:?}",
            cx.report.failures
        );
    }

    /// LOW-4 regression: if sharechain difficulty falls while snapshot `q_lo` is
    /// still current during a refusal burst, off-chain shares at `seq == q_lo`
    /// meeting the eased target (`max(easiest_target)`) are still counted at
    /// `min(min_weight)`, so an honest hub passes Rule 7.
    #[test]
    fn rule_7_counts_off_chain_shares_at_q_lo_during_falling_difficulty() {
        let key = SigningKey::from_seed("falling-diff hub");
        let hub = key.pubkey();
        let bits_1x: u32 = 0x1d00_ffff; // w = 65_536
        let bits_4x: u32 = 0x1d00_4000; // ~4x harder
        let w1 = share_weight(bits_1x);
        let w4 = share_weight(bits_4x);
        let t1 = from_compact(bits_1x);
        let t4 = from_compact(bits_4x);
        assert!(t1 > t4 && w4 >= 3 * w1 && w4 <= 5 * w1);

        let d = 1u128 << 64;
        let credited = u128::from(w4) + 200 * u128::from(w1);
        let mut h1 = header(1, d, 0);
        let mut h2 = header(2, d, credited);
        h1.hub_npub = hub;
        h2.hub_npub = hub;
        let mut snaps = HashMap::new();
        let mut headers_map = HashMap::new();
        for h in [&h1, &h2] {
            snaps.insert(
                h.snapshot_seq,
                SnapView {
                    header: h.clone(),
                    header_hex: hex::encode(h.to_bytes()),
                    leaf: None,
                },
            );
            headers_map.insert(h.snapshot_seq, h.clone());
        }

        let on1 = Key32([0; 32]);
        let on2 = Key32([1; 32]);
        let mut bits = HashMap::new();
        bits.insert(on1, bits_4x);
        bits.insert(on2, bits_1x);
        let hub_shares = vec![share_block(hub, on1, 1), share_block(hub, on2, 2)];

        // 200 refused shares at `seq == q_lo` (1) meeting `t1` (but NOT `t4`).
        let mut off_chain = Vec::new();
        for i in 1..=200u64 {
            let val = t4 + U256::from(i);
            assert!(val <= t1 && val > t4);
            let mut raw = [0u8; 32];
            val.to_little_endian(&mut raw);
            off_chain.push((Key32(raw), 1));
        }

        let src = WorkTestSrc {
            key,
            bits,
            off_chain,
            headers: headers_map,
        };
        let mut cx = test_ctx(hub);
        work_conserved(
            &hub,
            &hub_shares,
            &snaps,
            &[],
            &HashMap::new(),
            &[],
            &src,
            &mut cx,
        );
        assert!(cx.report.failures.is_empty(), "{:?}", cx.report.failures);
        assert_eq!(cx.touched.get(&7), Some(&Status::Pass));
    }

    #[test]
    fn rule_7_marks_not_judged_on_fallback_exclusion() {
        let key = SigningKey::from_seed("decoy fb hub");
        let hub = key.pubkey();
        let bits = 0x1e00ffffu32;
        let w = share_weight(bits);
        let mut hub_shares = Vec::new();
        let mut snaps = HashMap::new();
        let mut bits_map = HashMap::new();
        let mut headers_map = HashMap::new();
        for (i, seq) in [1u32, 3, 5, 7].into_iter().enumerate() {
            let h = Key32([seq as u8; 32]);
            bits_map.insert(h, bits);
            hub_shares.push(share_block(hub, h, seq));
            let mut hdr = header(
                seq,
                hubledger::scoring::ONE_FP,
                u128::from(w) * (i as u128 + 1) * 10,
            );
            hdr.hub_npub = hub;
            snaps.insert(
                seq,
                SnapView {
                    header: hdr.clone(),
                    header_hex: hex::encode(hdr.to_bytes()),
                    leaf: None,
                },
            );
            headers_map.insert(seq, hdr);
        }
        let src = WorkTestSrc {
            key,
            bits: bits_map,
            off_chain: Vec::new(),
            headers: headers_map,
        };
        // Even a single declared fallback excluding credited work marks Rule 7 `not_judged`
        // (neither `ok` nor a false failure on an honest outage).
        let fbs = vec![Fallback {
            start_ms: 1_000_000,
            end_ms: Some(1_040_000),
            reason: "outage".into(),
            snapshots: vec![[2, 2]],
        }];
        let mut cx = test_ctx(hub);
        work_conserved(
            &hub,
            &hub_shares,
            &snaps,
            &fbs,
            &HashMap::new(),
            &[],
            &src,
            &mut cx,
        );
        assert!(
            cx.report.failures.is_empty(),
            "fallback exclusion must not falsely fail an honest hub: {:?}",
            cx.report.failures
        );
        assert_eq!(cx.touched.get(&7), Some(&Status::NotJudged));
        let report = finish(cx, Memory::default());
        assert_eq!(report.rules.get(&7), Some(&Status::NotJudged));
        assert!(!report.ok(), "not_judged must not report ok=true");
    }

    #[test]
    fn rule_7_catches_excessive_rescale_threshold() {
        let key = SigningKey::from_seed("high thresh hub");
        let hub = key.pubkey();
        let bits = 0x1e00ffffu32;
        let w = share_weight(bits);
        let h1 = Key32([1; 32]);
        let h2 = Key32([2; 32]);
        let mut bits_map = HashMap::new();
        bits_map.insert(h1, bits);
        bits_map.insert(h2, bits);
        let hub_shares = vec![share_block(hub, h1, 1), share_block(hub, h2, 2)];
        let mut hdr1 = header(1, hubledger::scoring::ONE_FP, u128::from(w) * 10);
        hdr1.hub_npub = hub;
        hdr1.scale_gen = 0;
        let mut hdr2 = header(2, hubledger::scoring::ONE_FP, u128::from(w) * 20);
        hdr2.hub_npub = hub;
        hdr2.scale_gen = 1;
        let mut snaps = HashMap::new();
        let mut headers_map = HashMap::new();
        for hdr in [hdr1, hdr2] {
            snaps.insert(
                hdr.snapshot_seq,
                SnapView {
                    header: hdr.clone(),
                    header_hex: hex::encode(hdr.to_bytes()),
                    leaf: None,
                },
            );
            headers_map.insert(hdr.snapshot_seq, hdr);
        }
        let src = WorkTestSrc {
            key,
            bits: bits_map,
            off_chain: Vec::new(),
            headers: headers_map,
        };
        let mut factors = HashMap::new();
        factors.insert(1u16, 1u128 << 61);
        let mut cx = test_ctx(hub);
        work_conserved(&hub, &hub_shares, &snaps, &[], &factors, &[], &src, &mut cx);
        assert!(
            cx.report
                .failures
                .iter()
                .any(|f| f.rule == 7 && f.detail.contains("excessive rescale threshold")),
            "expected Rule 7 excessive-rescale failure, got {:?}",
            cx.report.failures
        );
    }

    /// Z4 / R5: Even when an interval is covered by a declared fallback stretch,
    /// Rule 7 still enforces the `MAX_RESCALE_LOG2_THRESHOLD` factor check on that
    /// interval (covering the fallback branch in `work_conserved`).
    #[test]
    fn rule_7_catches_excessive_rescale_threshold_across_fallback_stretch() {
        let key = SigningKey::from_seed("high thresh fallback hub");
        let hub = key.pubkey();
        let bits = 0x1e00ffffu32;
        let w = share_weight(bits);
        let h1 = Key32([1; 32]);
        let h2 = Key32([2; 32]);
        let mut bits_map = HashMap::new();
        bits_map.insert(h1, bits);
        bits_map.insert(h2, bits);
        let hub_shares = vec![share_block(hub, h1, 1), share_block(hub, h2, 3)];
        let mut hdr1 = header(1, hubledger::scoring::ONE_FP, u128::from(w) * 10);
        hdr1.hub_npub = hub;
        hdr1.scale_gen = 0;
        let mut hdr3 = header(3, hubledger::scoring::ONE_FP, u128::from(w) * 20);
        hdr3.hub_npub = hub;
        hdr3.scale_gen = 1;
        let mut snaps = HashMap::new();
        let mut headers_map = HashMap::new();
        for hdr in [hdr1, hdr3] {
            snaps.insert(
                hdr.snapshot_seq,
                SnapView {
                    header: hdr.clone(),
                    header_hex: hex::encode(hdr.to_bytes()),
                    leaf: None,
                },
            );
            headers_map.insert(hdr.snapshot_seq, hdr);
        }
        let src = WorkTestSrc {
            key,
            bits: bits_map,
            off_chain: Vec::new(),
            headers: headers_map,
        };
        let mut factors = HashMap::new();
        factors.insert(1u16, 1u128 << 61);
        let fallbacks = vec![Fallback {
            start_ms: 0,
            end_ms: Some(1_000),
            reason: "node down".into(),
            snapshots: vec![[2, 2]],
        }];
        let mut cx = test_ctx(hub);
        work_conserved(
            &hub,
            &hub_shares,
            &snaps,
            &fallbacks,
            &factors,
            &[],
            &src,
            &mut cx,
        );
        assert!(
            cx.report
                .failures
                .iter()
                .any(|f| f.rule == 7 && f.detail.contains("excessive rescale threshold")),
            "expected Rule 7 excessive-rescale failure across fallback stretch, got {:?}",
            cx.report.failures
        );
    }

    #[test]
    fn rule_1_catches_frozen_snapshot_over_time() {
        let hub = Key32([1; 32]);
        // 360 receipts over an hour, all frozen at snapshot 5, followed by hub-share at snapshot 5.
        let mut receipts = Vec::new();
        for i in 0..360u64 {
            receipts.push((
                i + 1,
                Receipt {
                    hub_npub: hub,
                    path: Path::Federation,
                    miner_npub: Key32([9; 32]),
                    share_hash: Key32([8; 32]),
                    local_target: 0x1e00ffff,
                    snapshot_seq: 5,
                    scale_gen: 0,
                    d_fp_after: hubledger::scoring::ONE_FP,
                    stored_score_after: 10,
                    total_stored_after: 10,
                    unix_ms: 1_000_000 + i * 10_000,
                    sig: [0; 64],
                },
            ));
        }
        let mut sb = share_block(hub, Key32([2; 32]), 5);
        sb.received_ms = 1_000_000 + 360 * 10_000;
        let received_ms = sb.received_ms;
        let mut cx = test_ctx(hub);
        check_snapshot_freshness(&[sb], &receipts, received_ms, &mut cx);
        assert!(
            cx.report
                .failures
                .iter()
                .any(|f| f.rule == 1 && f.detail.contains("frozen/stale snapshot")),
            "expected Rule 1 frozen-snapshot failure, got {:?}",
            cx.report.failures
        );
    }

    #[test]
    fn rule_7_catches_deflated_header_d() {
        let key = SigningKey::from_seed("deflate d hub");
        let hub = key.pubkey();
        let bits = 0x1e00ffffu32;
        let w = share_weight(bits);
        let h1 = Key32([1; 32]);
        let mut bits_map = HashMap::new();
        bits_map.insert(h1, bits);
        let hub_shares = vec![share_block(hub, h1, 1)];
        // Deflated 10x below receipt d_fp_after!
        let mut hdr = header(1, hubledger::scoring::ONE_FP / 10, u128::from(w) * 100);
        hdr.hub_npub = hub;
        let mut snaps = HashMap::new();
        let mut headers_map = HashMap::new();
        snaps.insert(
            1,
            SnapView {
                header: hdr.clone(),
                header_hex: hex::encode(hdr.to_bytes()),
                leaf: None,
            },
        );
        headers_map.insert(1, hdr);
        let src = WorkTestSrc {
            key,
            bits: bits_map,
            off_chain: Vec::new(),
            headers: headers_map,
        };
        let receipt = Receipt {
            hub_npub: hub,
            path: Path::Federation,
            miner_npub: Key32([9; 32]),
            share_hash: Key32([8; 32]),
            local_target: bits,
            snapshot_seq: 1,
            scale_gen: 0,
            d_fp_after: hubledger::scoring::ONE_FP,
            stored_score_after: 10,
            total_stored_after: 10,
            unix_ms: 1_000_000,
            sig: [0; 64],
        };
        let mut cx = test_ctx(hub);
        work_conserved(
            &hub,
            &hub_shares,
            &snaps,
            &[],
            &HashMap::new(),
            &[(1, receipt)],
            &src,
            &mut cx,
        );
        assert!(
            cx.report
                .failures
                .iter()
                .any(|f| f.rule == 7 && f.detail.contains("d_at_snapshot")),
            "expected Rule 7 deflated-D failure, got {:?}",
            cx.report.failures
        );
    }

    #[test]
    fn rule_1_catches_stale_committed_snapshot() {
        let hub = Key32([1; 32]);
        let mut sb = share_block(hub, Key32([2; 32]), 1);
        sb.received_ms = 2_000_000;
        let hub_shares = vec![sb];
        let receipt = Receipt {
            hub_npub: hub,
            path: Path::Federation,
            miner_npub: Key32([9; 32]),
            share_hash: Key32([8; 32]),
            local_target: 0x1e00ffff,
            snapshot_seq: 25,
            scale_gen: 0,
            d_fp_after: hubledger::scoring::ONE_FP,
            stored_score_after: 10,
            total_stored_after: 10,
            unix_ms: 1_500_000,
            sig: [0; 64],
        };
        let mut cx = test_ctx(hub);
        check_snapshot_freshness(&hub_shares, &[(1, receipt)], 2_000_000, &mut cx);
        assert!(
            cx.report
                .failures
                .iter()
                .any(|f| f.rule == 1 && f.detail.contains("stale snapshot")),
            "expected Rule 1 stale-snapshot failure, got {:?}",
            cx.report.failures
        );
    }

    #[test]
    fn rule_1_catches_post_dated_receipt() {
        let hub = Key32([1; 32]);
        let mut sb = share_block(hub, Key32([2; 32]), 6);
        sb.received_ms = 1_000_000;
        let receipt = Receipt {
            hub_npub: hub,
            path: Path::Federation,
            miner_npub: Key32([9; 32]),
            share_hash: Key32([8; 32]),
            local_target: 0x1e00ffff,
            snapshot_seq: 5,
            scale_gen: 0,
            d_fp_after: hubledger::scoring::ONE_FP,
            stored_score_after: 10,
            total_stored_after: 10,
            // Post-dated 1 hour ahead of the sharechain header committing snapshot 6.
            unix_ms: 1_000_000 + 3_600_000,
            sig: [0; 64],
        };
        let mut cx = test_ctx(hub);
        // Even if the auditor runs 2 hours later, the sharechain timestamp catches it.
        check_snapshot_freshness(&[sb], &[(1, receipt)], 1_000_000 + 7_200_000, &mut cx);
        assert!(
            cx.report
                .failures
                .iter()
                .any(|f| f.rule == 1 && f.detail.contains("post-dated")),
            "expected Rule 1 post-dated receipt failure, got {:?}",
            cx.report.failures
        );
    }

    fn r2_fallback_run(seqs: &[u32], totals: &[u128], fbs: Vec<Fallback>) -> Ctx {
        let key = SigningKey::from_seed("r2 fallback hub");
        let hub = key.pubkey();
        let bits = 0x1e00ffffu32;
        let w = u128::from(share_weight(bits));
        let mut hub_shares = Vec::new();
        let mut snaps = HashMap::new();
        let mut bits_map = HashMap::new();
        let mut headers_map = HashMap::new();
        for (i, &seq) in seqs.iter().enumerate() {
            let mut raw = [0u8; 32];
            raw[..4].copy_from_slice(&seq.to_le_bytes());
            raw[31] = 0xAA;
            let h = Key32(raw);
            bits_map.insert(h, bits);
            hub_shares.push(share_block(hub, h, seq));
            let mut hdr = header(seq, hubledger::scoring::ONE_FP, w * totals[i]);
            hdr.hub_npub = hub;
            snaps.insert(
                seq,
                SnapView {
                    header: hdr.clone(),
                    header_hex: hex::encode(hdr.to_bytes()),
                    leaf: None,
                },
            );
            headers_map.insert(seq, hdr);
        }
        let src = WorkTestSrc {
            key,
            bits: bits_map,
            off_chain: Vec::new(),
            headers: headers_map,
        };
        let mut cx = test_ctx(hub);
        work_conserved(
            &hub,
            &hub_shares,
            &snaps,
            &fbs,
            &HashMap::new(),
            &[],
            &src,
            &mut cx,
        );
        cx
    }

    #[test]
    fn rule_7_r2_honest_small_and_long_outage_are_not_failed_while_total_decoy_fails() {
        let fb = |snapshots: Vec<[u32; 2]>| {
            vec![Fallback {
                start_ms: 1_000_000,
                end_ms: Some(1_040_000),
                reason: "outage".into(),
                snapshots,
            }]
        };
        // 1. Small honest hub with one outage: NotJudged, zero failures.
        let cx = r2_fallback_run(&[1, 3, 5, 7, 9, 11], &[0, 1, 2, 3, 4, 5], fb(vec![[6, 6]]));
        assert!(cx.report.failures.is_empty(), "{:?}", cx.report.failures);
        assert_eq!(cx.touched.get(&7), Some(&Status::NotJudged));

        // 2. Honest hub with one long outage (500 shares): NotJudged, zero failures.
        let mut seqs: Vec<u32> = (1..=41).collect();
        let mut totals: Vec<u128> = (0..=40).collect();
        seqs.extend([43, 45]);
        totals.extend([540, 541]);
        let cx = r2_fallback_run(&seqs, &totals, fb(vec![[42, 42]]));
        assert!(cx.report.failures.is_empty(), "{:?}", cx.report.failures);
        assert_eq!(cx.touched.get(&7), Some(&Status::NotJudged));

        // 3. Fallback in every stretch requires critical review, without fraud evidence.
        let cx = r2_fallback_run(
            &[1, 3, 5, 7, 9],
            &[0, 10, 20, 30, 40],
            fb(vec![[2, 2], [4, 4], [6, 6], [8, 8]]),
        );
        assert!(cx.report.failures.is_empty());
        assert_eq!(cx.touched.get(&7), Some(&Status::NotJudged));
        assert!(cx.report.notes.iter().any(|n| n.contains("critical")));
    }

    #[test]
    fn rule_1_r4_live_audit_catches_post_dated_uncommitted_receipt_and_skips_if_clock_behind() {
        let hub = Key32([1; 32]);
        let t0: u64 = 1_000_000_000;
        let mut first = share_block(hub, Key32([2; 32]), 6);
        first.received_ms = t0;
        let mut second = share_block(hub, Key32([3; 32]), 6);
        second.received_ms = t0 + 1_800_000;
        let receipt = Receipt {
            hub_npub: hub,
            path: Path::Federation,
            miner_npub: Key32([9; 32]),
            share_hash: Key32([8; 32]),
            local_target: 0x1e00ffff,
            snapshot_seq: 9,
            scale_gen: 0,
            d_fp_after: hubledger::scoring::ONE_FP,
            stored_score_after: 10,
            total_stored_after: 10,
            unix_ms: t0 + 1_800_000 + 3_600_000,
            sig: [0; 64],
        };

        // 1. Live audit (auditor clock at newest hub-share): MUST fail Rule 1.
        let mut cx = test_ctx(hub);
        check_snapshot_freshness(
            &[first.clone(), second.clone()],
            &[(1, receipt.clone())],
            t0 + 1_800_000,
            &mut cx,
        );
        assert!(
            cx.report.failures.iter().any(|f| f.rule == 1),
            "live audit must catch post-dated uncommitted receipt: {:?}",
            cx.report.failures
        );

        // 2. Auditor clock behind newest hub-share by > 5 min: must NOT false-fail.
        let mut cx_behind = test_ctx(hub);
        check_snapshot_freshness(&[first, second], &[(1, receipt)], t0, &mut cx_behind);
        assert!(
            cx_behind.report.failures.is_empty(),
            "lagging auditor clock must not false-fail Rule 1: {:?}",
            cx_behind.report.failures
        );
    }
}
