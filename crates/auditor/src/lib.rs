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
//!    each change took effect at least 24 h after it was published; every
//!    upstream credit is under the version in force for its receipts, and no
//!    upstream receipt predates the first version.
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

pub mod esplora;
pub mod node;
pub mod sources;
pub mod split;
mod upstream;

use anyhow::{anyhow, bail, Result};
use fed_sidecar::federation::{BlockRecord, ShareBlock};
use hubledger::canon::Envelope;
use hubledger::due::miner_due;
use hubledger::keyrot::{self, HubKeys};
use hubledger::merkle::{self, ProofStep};
use hubledger::nostr::{kinds, tag, Event};
use hubledger::scoring::{apply_rescale, credit_for};
use hubledger::target::{from_compact, meets, share_weight, U256};
use hubledger::types::{LedgerLeaf, Path, Receipt, Rescale, SnapshotHeader};
use hubledger::util::now_ms;
use hubledger::{Key32, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

pub use esplora::EsploraReader;
pub use node::NodeSources;
pub use sources::{HttpSources, Payment, SourceError, Sources};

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
    /// The split the miner's workers use (rule 10): `split=<n>`, or `auto`.
    /// `None`: rule 10 does not run.
    pub split: Option<hub_api::split::Split>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Fail,
    #[serde(rename = "n/a")]
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule: u8,
    pub snapshot_seq: Option<u32>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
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
    /// What rule 10 checked: each day's work per path and target, the
    /// outages left out, the 30-day check.
    #[serde(default)]
    pub split: Option<split::SplitReport>,
    pub evidence: Vec<Event>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.failures.is_empty()
    }
    pub fn failed_rules(&self) -> Vec<u8> {
        let mut r: Vec<u8> = self.failures.iter().map(|f| f.rule).collect();
        r.sort();
        r.dedup();
        r
    }
}

struct Ctx {
    report: Report,
    touched: BTreeMap<u8, bool>,
}

impl Ctx {
    fn pass(&mut self, rule: u8) {
        self.touched.entry(rule).or_insert(true);
    }
    fn fail(&mut self, rule: u8, seq: Option<u32>, detail: impl Into<String>) {
        self.touched.insert(rule, false);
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

/// The hub's key chain (kind 1382) from the key the miner knows. The chain proves
/// itself, each link signed by the key it replaces and the key it names, so the
/// answer's own signature is checked last, against where the chain ends.
/// That the hub is on the federation the miner means, and on the share chain the auditor
/// reads. Every rule below reads that chain, so on another one they would say nothing.
fn check_federation(info: &Value, want: Option<&str>, src: &dyn Sources) -> Result<()> {
    if let Some(want) = want {
        let id = info["federation_id"].as_str().unwrap_or("none");
        if id != want {
            bail!("the hub's federation is {id}, your parameter file's is {want}");
        }
    }
    if let (Some(claimed), Some(seen)) = (
        info["genesis_share_hash"].as_str(),
        src.share_chain_genesis()?,
    ) {
        if claimed != seen {
            bail!("the hub mines on share chain {claimed}, your node follows {seen}");
        }
    }
    Ok(())
}

pub(crate) fn hub_keys(known: &Key32, src: &dyn Sources) -> Result<HubKeys> {
    let env = src.hub_get("/key/rotations", None)?;
    let mut pairs = Vec::new();
    for link in env.body["rotations"].as_array().into_iter().flatten() {
        pairs.push((
            serde_json::from_value(link["rotation"].clone())?,
            serde_json::from_value(link["confirmation"].clone())?,
        ));
    }
    let keys = HubKeys::from_pairs(known, &pairs).map_err(|e| anyhow!("hub key rotation: {e}"))?;
    verified(env, &keys.current())?;
    // A rotation the hub does not admit to: its old key may be in someone else's
    // hands, serving this API. Both signatures must hold, so a relay can't invent one.
    let served: HashSet<String> = pairs.iter().map(|(r, _)| r.id.clone()).collect();
    let on_relays = src.relay_rotations(&keys.all());
    for rotation in on_relays.iter().filter(|e| e.tag("new_pubkey").is_some()) {
        if served.contains(&rotation.id) {
            continue;
        }
        let confirmed = on_relays
            .iter()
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
        return Err(anyhow!(
            "response signed by {}, expected hub {}",
            env.hub_npub,
            hub
        ));
    }
    if !env.verify() {
        return Err(anyhow!("response signature does not verify"));
    }
    Ok(env.body)
}

pub(crate) fn str_u64(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(|x| x.as_u64()).unwrap_or(0)
}

#[derive(Clone)]
struct SnapView {
    header: SnapshotHeader,
    header_hex: String,
    leaf: Option<LedgerLeaf>,
}

/// Run the rules once for one path: 1 to 7 and 10 on the federation path; 1
/// to 5, 8 and 9 on the upstream path.
pub fn audit(cfg: &AuditConfig, src: &dyn Sources) -> Result<Report> {
    // `hub_npub` is the key the miner knows; from here on, the one it signs with.
    let keys = hub_keys(&cfg.hub_npub, src)?;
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
        report: Report {
            hub_npub: cfg.hub_npub,
            miner_npub: cfg.miner_npub,
            path,
            checked_ms: now_ms(),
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
            split: None,
            evidence: vec![],
        },
        touched: BTreeMap::new(),
    };
    let hub = &cfg.hub_npub;
    let npub_hex = cfg.miner_npub.hex();

    let info = verified(src.hub_get("/hub", None)?, hub)?;
    if fed {
        check_federation(&info, cfg.federation_id.as_deref(), src)?;
    }
    let fee_bps = str_u64(&info, "fee_bps") as u16;
    let hub_donation = str_u64(&info, "donation_bps") as u16;
    let my_bps = cfg.donation_bps.unwrap_or(hub_donation);
    let maturity = str_u64(&info, "coinbase_maturity") as u32;
    let tolerance_sats =
        str_u64(&info["distribution"], "min_sats").max(str_u64(&info["distribution"], "dust_sats"));

    // ---- receipts (rule 2) ----
    let mut receipts: Vec<(u64, Receipt)> = Vec::new();
    let mut since = 0u64;
    // The hub's time on the last page: every receipt issued before it was served.
    let mut receipts_read_ms: u64;
    loop {
        let env = src.hub_get(
            &format!("/receipts/{npub_hex}?{pq}&since={since}&limit=1000"),
            None,
        )?;
        receipts_read_ms = env.signed_at_ms;
        let body = verified(env, hub)?;
        let page = body["receipts"].as_array().cloned().unwrap_or_default();
        for r in &page {
            let seq = r["seq"].as_u64().unwrap_or(0);
            let bytes = hex::decode(r["hex"].as_str().unwrap_or("")).unwrap_or_default();
            match Receipt::from_bytes(&bytes) {
                Ok(rc) if rc.path != path => cx.fail(
                    2,
                    None,
                    format!(
                        "receipt seq {seq} is on the {} path, served as {}",
                        rc.path.as_str(),
                        path.as_str()
                    ),
                ),
                Ok(rc)
                    if rc.verify()
                        && rc.hub_npub == keys.key_at(path, rc.snapshot_seq)
                        && rc.miner_npub == cfg.miner_npub =>
                {
                    receipts.push((seq, rc))
                }
                Ok(_) => cx.fail(
                    2,
                    None,
                    format!("receipt seq {seq} has a bad signature or wrong keys"),
                ),
                Err(e) => cx.fail(2, None, format!("receipt seq {seq} does not decode: {e}")),
            }
        }
        match body["next"].as_u64() {
            Some(n) if !page.is_empty() => since = n,
            _ => break,
        }
    }
    receipts.sort_by_key(|r| r.0);
    cx.report.receipts = receipts.len();

    let rescales_body = verified(src.hub_get(&format!("/rescales?{pq}"), None)?, hub)?;
    let mut factors: HashMap<u16, u128> = HashMap::new(); // scale_gen_new -> factor
    for r in rescales_body["rescales"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        let bytes = hex::decode(r["hex"].as_str().unwrap_or("")).unwrap_or_default();
        match Rescale::from_bytes(&bytes) {
            Ok(rs)
                if rs.verify()
                    && rs.hub_npub == keys.key_at(path, rs.at_snapshot_seq)
                    && rs.path == path =>
            {
                factors.insert(rs.scale_gen_new, rs.factor_fp);
            }
            _ => cx.fail(2, None, "rescale event with a bad signature"),
        }
    }
    let lift = |score: u128, from: u16, to: u16| -> Option<u128> {
        let mut s = score;
        for g in from + 1..=to {
            s = apply_rescale(s, *factors.get(&g)?);
        }
        Some(s)
    };

    let mut prev: Option<&Receipt> = None;
    for (seq, r) in &receipts {
        let before = match prev {
            None => 0,
            Some(p) if p.scale_gen == r.scale_gen => p.stored_score_after,
            Some(p) => match lift(p.stored_score_after, p.scale_gen, r.scale_gen) {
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
        let tol = (expected / 1_000_000 * cfg.credit_tolerance_ppm as u128).max(1);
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
    if let Some(n) = cfg.accepted_shares {
        // The miner's own count covers every path it mined; a split port's
        // worker is receipted on each share's job's path (TDR 06 §5.3).
        let other = match path {
            Path::Federation => Path::Upstream,
            Path::Upstream => Path::Federation,
        };
        let served = info["paths"]
            .as_array()
            .is_some_and(|a| a.iter().any(|p| p == other.as_str()));
        let elsewhere = if served {
            count_receipts(cfg, src, other)?
        } else {
            0
        };
        let issued = receipts.len() + elsewhere;
        if (issued as u64) < n {
            cx.fail(
                2,
                None,
                format!(
                    "receipt parity: {n} shares accepted, {issued} receipts issued \
                     ({} {}, {elsewhere} {})",
                    receipts.len(),
                    path.as_str(),
                    other.as_str()
                ),
            );
            emit_evidence(
                cfg,
                &mut cx,
                2,
                0,
                None,
                json!({ "accepted_shares": n, "receipts_issued": issued, "note": "receipts withheld" }),
                src,
            );
        } else {
            cx.pass(2);
        }
    }

    // ---- snapshots the hub committed (rules 1, 3, 4): on the federation path
    // what the sharechain shows, on the upstream path what the hub signed ----
    let (hub_shares, prunable): (Vec<ShareBlock>, HashSet<u32>) = if fed {
        (src.fed_hub_shares(hub)?, HashSet::new())
    } else {
        upstream_commitments(&keys, src, &mut cx)?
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
        cx.pass(3);
        let preceding: Vec<&Receipt> = receipts
            .iter()
            .map(|r| &r.1)
            .filter(|r| r.snapshot_seq < seq)
            .collect();
        match &view.0.leaf {
            None => {
                if preceding
                    .iter()
                    .any(|r| r.scale_gen <= view.0.header.scale_gen)
                {
                    cx.fail(1, Some(seq), format!("snapshot {seq} has no leaf for this miner although {} receipts precede it", preceding.len()));
                    let rs: Vec<String> = preceding
                        .iter()
                        .rev()
                        .take(5)
                        .map(|r| hex::encode(r.to_bytes()))
                        .collect();
                    emit_evidence(
                        cfg,
                        &mut cx,
                        1,
                        seq,
                        Some(share),
                        json!({ "receipts": rs, "header": view.0.header_hex }),
                        src,
                    );
                } else {
                    cx.pass(1);
                }
            }
            Some(leaf) => {
                if !view.1 {
                    cx.fail(
                        4,
                        Some(seq),
                        format!("snapshot {seq}: Merkle path does not reach the tree root"),
                    );
                    emit_evidence(
                        cfg,
                        &mut cx,
                        4,
                        seq,
                        Some(share),
                        json!({ "header": view.0.header_hex, "leaf": hex::encode(leaf.to_bytes()) }),
                        src,
                    );
                } else {
                    cx.pass(4);
                }
                let mut max_receipt = (0u128, None::<&Receipt>);
                for r in &preceding {
                    if r.scale_gen > view.0.header.scale_gen {
                        continue;
                    }
                    if let Some(v) =
                        lift(r.stored_score_after, r.scale_gen, view.0.header.scale_gen)
                    {
                        if v > max_receipt.0 {
                            max_receipt = (v, Some(r));
                        }
                    }
                }
                if leaf.stored_score < max_receipt.0 {
                    cx.fail(
                        1,
                        Some(seq),
                        format!(
                            "snapshot {seq}: leaf score {} below receipted score {}",
                            leaf.stored_score, max_receipt.0
                        ),
                    );
                    let r = max_receipt.1.map(|r| hex::encode(r.to_bytes()));
                    emit_evidence(
                        cfg,
                        &mut cx,
                        1,
                        seq,
                        Some(share),
                        json!({ "receipts": [r], "header": view.0.header_hex, "leaf": hex::encode(leaf.to_bytes()) }),
                        src,
                    );
                } else {
                    cx.pass(1);
                }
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
                // split use, and it must be the miner's. On the upstream path
                // the leaf current at a day's close gives the day's rate.
                if let Some(b) = leaf.donation_bps.filter(|b| *b != my_bps) {
                    cx.fail(
                        5,
                        Some(seq),
                        format!(
                            "snapshot {seq}: leaf commits a donation rate of {b} bps, the miner's is {my_bps}"
                        ),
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

    compare_relay_headers(cfg, &keys, src, &snaps, &mut cx);

    if fed {
        let unexplained = src.unexplained_blocks();
        cx.report.unexplained_blocks = unexplained.len();
        cx.report.unexplained_sats = unexplained.iter().map(|b| b.1).sum();
        cx.report.blocks_before_retention = src.blocks_before_retention();
        for (block, sats) in &unexplained {
            tracing::warn!(block = %block.short(), sats, "a block pays the hub, and nothing here explains its coinbase");
        }
    }

    // ---- rule 6: listed as committed (F1) ----
    let listable = cfg.expected_script.as_ref().filter(|s| {
        fed && s.len() <= fed_sidecar::payee::MAX_SCRIPT_LEN
            && hubledger::btc::script_to_address(s, &cfg.chain).is_ok()
    });
    if let Some(script) = listable {
        let max_payees = fed_sidecar::payee::Limits::for_chain(&cfg.chain).max_payees;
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
            // The rate the leaf commits (version 2), else the miner's own.
            let bps = leaf.donation_bps.unwrap_or(my_bps);
            let due = if total == 0 {
                0
            } else {
                let n = (U256::from(leaf.stored_score)
                    * U256::from(10_000 - bps.min(10_000))
                    * U256::from(10_000 - fee_bps.min(10_000)))
                    << 32;
                (n / (U256::from(total) * U256::from(100_000_000u64))).low_u128()
            };
            let listed = list.iter().find(|p| &p.script == script).map(|p| p.part);
            let cut_off =
                list.len() >= max_payees && list.iter().all(|p| u128::from(p.part) >= due);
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
    if fed {
        let fallbacks = fallbacks(hub, src)?;
        work_conserved(hub, &hub_shares, &snaps, &fallbacks, src, &mut cx);
        cx.report.fallbacks = fallbacks;
    }

    // The miner's upstream receipts, which the federation audit reads for
    // rule 5's upstream dues and rule 10.
    let serves_upstream = info["paths"]
        .as_array()
        .is_some_and(|a| a.iter().any(|p| p == Path::Upstream.as_str()));
    let (up_receipts, up_read_ms) =
        if fed && serves_upstream && (cfg.expected_script.is_some() || cfg.split.is_some()) {
            fetch_receipts(cfg, src, Path::Upstream)?
        } else {
            (vec![], 0)
        };

    // ---- rule 10: the split (U3, TDR 06 §5.8) ----
    if let (true, Some(declared)) = (fed, cfg.split) {
        if serves_upstream {
            // Both paths up to the earlier read: the rules above can take
            // minutes, and the later read holds work the earlier one could not
            // (lab, 2026-11-01: 89% upstream read for a miner at 70%).
            let until = receipts_read_ms.min(up_read_ms);
            let mine: Vec<Receipt> = receipts
                .iter()
                .map(|r| r.1.clone())
                .filter(|r| r.unix_ms < until)
                .collect();
            let ups: Vec<Receipt> = up_receipts
                .iter()
                .filter(|r| r.unix_ms < until)
                .cloned()
                .collect();
            let c = split::check(cfg, src, &info, declared, &mine, &ups)?;
            for f in &c.failures {
                cx.fail(10, None, f.clone());
            }
            if c.failures.is_empty() && c.judged > 0 {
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
        } else {
            cx.report.split = Some(split::SplitReport {
                declared: declared.label(),
                notes: vec!["the hub serves no upstream path".into()],
                ..Default::default()
            });
        }
    }

    // ---- rules 8 and 9: upstream terms and obligations (TDR 06 step 5) ----
    // On the upstream path for themselves; on the federation path for the
    // upstream dues rule 5 adds to the federation's.
    let up = if !fed {
        let rs: Vec<Receipt> = receipts.iter().map(|r| r.1.clone()).collect();
        upstream::check(cfg, src, &info, &rs)?
    } else if serves_upstream && cfg.expected_script.is_some() {
        upstream::check(cfg, src, &info, &up_receipts)?
    } else {
        None
    };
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
    }

    // ---- rule 5: paid as committed ----
    if let Some(script) = cfg.expected_script.as_ref() {
        let tip = src.chain_tip()?;
        let blocks: Vec<BlockRecord> = if fed { src.fed_blocks()? } else { vec![] };
        let mut expected = 0u64;
        let mut first_block: Option<Key32> = None;
        // Snapshots rule 3 did not load are asked for once each: a P2Poolv2 window
        // pays the same shares in block after block (lab, 2026-11-01: a block per
        // share, and a request per paid share ran for hours).
        let mut late: HashMap<u32, Option<SnapView>> = HashMap::new();
        let mut unserved: BTreeMap<u32, usize> = BTreeMap::new();
        for b in blocks
            .iter()
            .filter(|b| b.matured && b.height + maturity + cfg.grace_blocks <= tip)
        {
            let Some(hp) = b.hubs.iter().find(|h| &h.hub_npub == hub) else {
                continue;
            };
            cx.report.blocks_checked += 1;
            first_block.get_or_insert(b.block_hash);
            for ps in &hp.shares {
                let view = match snaps.get(&ps.snapshot_seq) {
                    Some(v) => Some(v),
                    None => late
                        .entry(ps.snapshot_seq)
                        .or_insert_with(|| {
                            load_snapshot(src, &keys, path, ps.snapshot_seq, &npub_hex)
                                .ok()
                                .map(|v| v.0)
                        })
                        .as_ref(),
                };
                let Some(view) = view else {
                    *unserved.entry(ps.snapshot_seq).or_default() += 1;
                    continue;
                };
                if let Some(leaf) = &view.leaf {
                    // TDR 05 §4: the share's payee list paid this in the coinbase,
                    // which rule 6 checks; the hub owes the miner nothing more.
                    if ps.paid_on_chain.contains(script) {
                        continue;
                    }
                    // ADR-004: the coinbase took no donation; the miner's rate
                    // and the hub fee come off its proportional share. The rate
                    // is the one the leaf commits (version 2, checked above
                    // against the miner's), else the miner's own.
                    expected += miner_due(
                        ps.sats,
                        leaf.stored_score,
                        view.header.total_stored,
                        leaf.donation_bps.unwrap_or(my_bps),
                        0,
                        fee_bps,
                    )
                    .net;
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
        // TDR 06 §5.7: the upstream obligations past due count too.
        let (up_due, up_days) = up.as_ref().map_or((0, 0), |u| (u.dues_sats, u.days_due));
        expected += up_due;
        cx.report.upstream_due_sats = up_due;
        let received: u64 = src.chain_payments(script)?.iter().map(|p| p.sats).sum();
        cx.report.expected_sats = expected;
        cx.report.received_sats = received;
        if cx.report.blocks_checked > 0 || up_days > 0 {
            if received + tolerance_sats < expected {
                cx.fail(5, None, format!("underpaid: due {expected} sats net of fee and donation ({up_due} of it upstream), received {received}"));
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

    // Rules 6 and 7 are the share chain's; 8 and 9 the upstream path's; 10
    // the federation audit's, for a miner that declares its split.
    for rule in 1..=10u8 {
        let st = match cx.touched.get(&rule) {
            Some(true) => Status::Pass,
            Some(false) => Status::Fail,
            None => Status::NotApplicable,
        };
        cx.report.rules.insert(rule, st);
    }
    Ok(cx.report)
}

/// The miner's receipts on `path` that verify, for receipt parity across
/// paths. That path's own audit checks them.
fn count_receipts(cfg: &AuditConfig, src: &dyn Sources, path: Path) -> Result<usize> {
    Ok(fetch_receipts(cfg, src, path)?.0.len())
}

/// The miner's receipts on `path` that verify, in issue order, and the hub's
/// time on the last page: every receipt issued before it is among them.
fn fetch_receipts(cfg: &AuditConfig, src: &dyn Sources, path: Path) -> Result<(Vec<Receipt>, u64)> {
    let (hub, npub_hex) = (&cfg.hub_npub, cfg.miner_npub.hex());
    let (mut since, mut out) = (0u64, Vec::new());
    loop {
        let env = src.hub_get(
            &format!(
                "/receipts/{npub_hex}?path={}&since={since}&limit=1000",
                path.as_str()
            ),
            None,
        )?;
        let read_ms = env.signed_at_ms;
        let body = verified(env, hub)?;
        let page = body["receipts"].as_array().cloned().unwrap_or_default();
        out.extend(
            page.iter()
                .filter_map(|r| hex::decode(r["hex"].as_str()?).ok())
                .filter_map(|b| Receipt::from_bytes(&b).ok())
                .filter(|r| {
                    r.path == path
                        && r.verify()
                        && &r.hub_npub == hub
                        && r.miner_npub == cfg.miner_npub
                }),
        );
        match body["next"].as_u64() {
            Some(next) if !page.is_empty() => since = next,
            _ => return Ok((out, read_ms)),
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

/// The upstream snapshots the hub publishes, and of them those no pool share names.
fn upstream_commitments(
    keys: &HubKeys,
    src: &dyn Sources,
    cx: &mut Ctx,
) -> Result<(Vec<ShareBlock>, HashSet<u32>)> {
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
        match body["next"].as_u64() {
            Some(n) if !page.is_empty() => after = n,
            _ => break,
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
    Ok((out, prunable))
}

/// The root a kind-38381 event commits for upstream snapshot `seq`: signed
/// by the hub, `d = upstream:<seq>`, its content that snapshot's header, and
/// its `root` tag that header's root.
fn snapshot_event_root(keys: &HubKeys, seq: u32, ev: &Event) -> Result<Key32, String> {
    if !ev.verify() {
        return Err("does not verify".into());
    }
    if !keys.signed(ev) {
        return Err("is signed by another key".into());
    }
    if ev.kind != kinds::SNAPSHOT_HEADER {
        return Err(format!("has kind {}", ev.kind));
    }
    if ev.tag("d") != Some(format!("upstream:{seq}").as_str()) {
        return Err(format!("names {:?}", ev.tag("d")));
    }
    let header = hex::decode(&ev.content)
        .map_err(|e| e.to_string())
        .and_then(|b| SnapshotHeader::from_bytes(&b).map_err(|e| format!("{e:?}")))
        .map_err(|e| format!("holds no snapshot header: {e}"))?;
    if header.path != Path::Upstream
        || header.snapshot_seq != seq
        || header.hub_npub != keys.key_at(Path::Upstream, seq)
    {
        return Err("holds another snapshot's header".into());
    }
    let root = header.hub_ledger_root();
    if ev.tag("root") != Some(hex::encode(root).as_str()) {
        return Err("has a root tag its header does not hash to".into());
    }
    Ok(Key32(root))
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

/// Rule 7 (ADR-006 F2). Within one scale generation, `D` only falls, so the
/// weight credited between snapshots `a < b` is at least
/// `(total_b - total_a) · d_b / 2^64`. A hub-share proves `share_weight` of its
/// share chain target, so the hub-shares committing snapshots in `[a, b)`
/// should number about that weight over their mean weight. Hub-shares the
/// sharechain does not show count too (in a burst, many fall past median time
/// or are orphaned): the hub lists all its hub-shares, and one counts when its
/// proof holds, it commits the root of the snapshot it names, and its hash
/// meets the easiest share chain target among the span's hub-shares, so it is
/// real work for this hub. The rule fails when they number fewer than
/// `0.9 λ - 5 √λ`, far out in the tail for an honest hub; a bound at or below
/// zero is not enough work to judge.
///
/// It also fails when they number more than `1.1 λ' + 5 √λ' + 2` (TDR 06
/// §5.8): a hub that receipts federation work as upstream credits too little
/// federation work for its hub-shares. `λ'` bounds the credited weight from
/// above, pair by pair of consecutive committed snapshots at the earlier one's
/// `D` (no credit between them was at a higher `D`), so the decay within a
/// span cannot make an honest hub's count look high; the `+ 2` is for
/// hub-shares found on the span's last jobs and credited after its closing
/// snapshot.
///
/// The snapshots of a fallback the hub declares were taken while it mined
/// standalone, its node gone: the work credited on them had no share chain to
/// show hub-shares on. A span ends before such work and the next begins after
/// it. A hub-share the share chain shows committing one of them contradicts the
/// declaration, and fails the rule.
fn work_conserved(
    hub: &Key32,
    hub_shares: &[ShareBlock],
    snaps: &HashMap<u32, SnapView>,
    fallbacks: &[Fallback],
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
    // seq -> (count, work, easiest target)
    let mut proven: BTreeMap<u32, (u64, u128, U256)> = BTreeMap::new();
    let on_chain: std::collections::HashSet<Key32> = hub_shares
        .iter()
        .filter(|s| !s.is_block)
        .map(|s| s.share_hash)
        .collect();
    for s in hub_shares.iter().filter(|s| !s.is_block) {
        let Some(bits) = src.share_bits(&s.share_hash) else {
            continue;
        };
        let e = proven.entry(s.snapshot_seq).or_default();
        e.0 += 1;
        e.1 = e.1.saturating_add(u128::from(share_weight(bits)));
        e.2 = e.2.max(from_compact(bits));
    }
    // Spans of committed snapshots within one scale generation.
    let mut seqs: Vec<u32> = proven
        .keys()
        .copied()
        .filter(|q| snaps.contains_key(q))
        .collect();
    seqs.sort();
    let mut start = 0;
    while start < seqs.len() {
        let gen = snaps[&seqs[start]].header.scale_gen;
        let mut end = start;
        while end + 1 < seqs.len()
            && snaps[&seqs[end + 1]].header.scale_gen == gen
            && !fallbacks.iter().any(|f| f.within(seqs[end], seqs[end + 1]))
        {
            end += 1;
        }
        let (a, b) = (&snaps[&seqs[start]].header, &snaps[&seqs[end]].header);
        let (count, work, easiest) =
            seqs[start..end]
                .iter()
                .fold((0u64, 0u128, U256::zero()), |acc, q| {
                    (
                        acc.0 + proven[q].0,
                        acc.1.saturating_add(proven[q].1),
                        acc.2.max(proven[q].2),
                    )
                });
        let headers: Vec<&SnapshotHeader> =
            seqs[start..=end].iter().map(|q| &snaps[q].header).collect();
        start = end + 1;
        if count == 0 {
            continue;
        }
        let refused = off_chain_proven(
            hub,
            a.snapshot_seq,
            b.snapshot_seq,
            easiest,
            &on_chain,
            snaps,
            src,
        );
        // The mean weight comes from the shares whose target the chain shows;
        // off-chain ones add to the count only.
        let mean = U256::from((work / u128::from(count)).max(1));
        let count = count + refused;
        let (lo, hi) = credited_bounds(&headers);
        let lambda = (lo / mean).low_u128() as f64;
        let lambda_hi = (hi / mean).low_u128() as f64;
        match judge_work(count, lambda, lambda_hi) {
            WorkVerdict::TooFew => cx.fail(
                7,
                Some(b.snapshot_seq),
                format!(
                    "snapshots {}..{}: the hub credited work for about {lambda:.0} hub-shares, the sharechain and its proofs show {count} ({refused} of them off the chain)",
                    a.snapshot_seq, b.snapshot_seq
                ),
            ),
            WorkVerdict::TooMany => cx.fail(
                7,
                Some(b.snapshot_seq),
                format!(
                    "snapshots {}..{}: the sharechain and its proofs show {count} hub-shares ({refused} of them off the chain), the hub credited federation work for at most about {lambda_hi:.0}",
                    a.snapshot_seq, b.snapshot_seq
                ),
            ),
            WorkVerdict::Pass => cx.pass(7),
            WorkVerdict::NotJudged => {}
        }
    }
}

/// Rule 7's verdict on a span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkVerdict {
    /// Fewer hub-shares than `0.9 λ − 5 √λ`: credited work no hub-share proves.
    TooFew,
    /// More than `1.1 λ' + 5 √λ' + 2`: hub-shares whose work was not credited
    /// to the federation.
    TooMany,
    Pass,
    /// Within the upper bound, but too little work to judge the lower one.
    NotJudged,
}

/// Rule 7 on `count` hub-shares against `lambda`, the hub-shares the
/// credited work implies (from below), and `lambda_hi` (from above).
pub fn judge_work(count: u64, lambda: f64, lambda_hi: f64) -> WorkVerdict {
    let low = 0.9 * lambda - 5.0 * lambda.sqrt();
    let high = 1.1 * lambda_hi + 5.0 * lambda_hi.sqrt() + 2.0;
    if low > 0.0 && (count as f64) < low {
        WorkVerdict::TooFew
    } else if (count as f64) > high {
        WorkVerdict::TooMany
    } else if low > 0.0 {
        WorkVerdict::Pass
    } else {
        WorkVerdict::NotJudged
    }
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
/// snapshots of one scale generation, oldest first), bounded from below by
/// `(total_last − total_first) · d_last / 2^64`, as rule 7 always read it,
/// and from above by the sum over consecutive pairs of the total's rise at
/// the earlier snapshot's `D`.
pub fn credited_bounds(headers: &[&SnapshotHeader]) -> (U256, U256) {
    let (Some(a), Some(b)) = (headers.first(), headers.last()) else {
        return (U256::zero(), U256::zero());
    };
    let lo = (U256::from(b.total_stored.saturating_sub(a.total_stored))
        * U256::from(b.d_at_snapshot))
        >> 64;
    let hi = headers.windows(2).fold(U256::zero(), |acc, w| {
        acc + ((U256::from(w[1].total_stored.saturating_sub(w[0].total_stored))
            * U256::from(w[0].d_at_snapshot))
            >> 64)
    });
    (lo, hi)
}

/// The hub's hub-shares committing snapshots in `[a, b)` that the sharechain
/// does not show, whose proof holds: the root of the snapshot it names, and a
/// hash meeting `easiest`.
fn off_chain_proven(
    hub: &Key32,
    a: u32,
    b: u32,
    easiest: U256,
    on_chain: &std::collections::HashSet<Key32>,
    snaps: &HashMap<u32, SnapView>,
    src: &dyn Sources,
) -> u64 {
    let to = b.saturating_sub(1);
    let mut n = 0;
    // Each snapshot's root. When hashrate far outruns the share chain most hub-shares
    // are refused, and a snapshot all of whose shares were refused is in no chain
    // record, so `snaps` has not got it: its header is asked for here, once. Skipping
    // those undercounted proven work (lab, 2026-11-03).
    let mut roots: HashMap<u32, Option<Key32>> = HashMap::new();
    // The hub answers a page at a time. Its list only grows at the end, so an offset
    // holds; `seen` is for a hub that serves a share twice, which must count once.
    let mut seen: HashSet<Key32> = HashSet::new();
    let mut offset = 0usize;
    loop {
        let Ok(env) = src.hub_get(
            &format!("/hubshares?from_seq={a}&to_seq={to}&offset={offset}"),
            None,
        ) else {
            return n;
        };
        let Ok(body) = verified(env, hub) else {
            return n;
        };
        let page = body["hub_shares"].as_array().cloned().unwrap_or_default();
        let mut wanted: Vec<(Key32, u32)> = Vec::new();
        for r in &page {
            let Ok(share) = Key32::from_hex(r["share_hash"].as_str().unwrap_or("")) else {
                continue;
            };
            let Ok(seq) = u32::try_from(r["snapshot_seq"].as_u64().unwrap_or(u64::MAX)) else {
                continue;
            };
            if seen.insert(share) && !on_chain.contains(&share) && meets(&share.0, easiest) {
                wanted.push((share, seq));
            }
        }
        let shares: Vec<Key32> = wanted.iter().map(|w| w.0).collect();
        let proven = src.prove_hub_shares(hub, &shares);
        for (share, seq) in wanted {
            let root = *roots.entry(seq).or_insert_with(|| match snaps.get(&seq) {
                Some(view) => Some(Key32(view.header.hub_ledger_root())),
                None => served_root(hub, seq, src),
            });
            if root.is_some() && proven.get(&share) == root.map(|r| (seq, r)).as_ref() {
                n += 1;
            }
        }
        if body["truncated"] != json!(true) || page.is_empty() {
            return n;
        }
        offset += page.len();
    }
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
        now_ms() / 1000,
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
        check_federation(&info, Some("aa"), &node).unwrap();
        check_federation(&info, None, &node).unwrap();
        assert!(check_federation(&info, Some("cc"), &node)
            .unwrap_err()
            .to_string()
            .contains("your parameter file"));
        assert!(check_federation(&info, None, &Node(Some("dd".into())))
            .unwrap_err()
            .to_string()
            .contains("your node follows dd"));
        // A hub with no parameter file claims nothing about a federation.
        assert!(check_federation(&json!({}), Some("aa"), &node).is_err());
        check_federation(&json!({}), None, &Node(None)).unwrap();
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
        let n = off_chain_proven(
            &key.pubkey(),
            1,
            8,
            U256::MAX,
            &on_chain,
            &HashMap::new(),
            &hub,
        );
        assert_eq!(
            n,
            seqs.len() as u64 - 1,
            "one is on the chain, the rest proven once"
        );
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
        assert_eq!(judge_work(100, 100.0, 100.0), WorkVerdict::Pass);
        assert_eq!(judge_work(30, 100.0, 100.0), WorkVerdict::TooFew);
        assert_eq!(judge_work(170, 100.0, 100.0), WorkVerdict::TooMany);
        // A hub that receipts half its federation work as upstream: its
        // hub-shares prove twice the federation work it credited.
        assert_eq!(judge_work(100, 50.0, 50.0), WorkVerdict::TooMany);
        // ...or all of it: no federation credit at all, 40 hub-shares.
        assert_eq!(judge_work(40, 0.0, 0.0), WorkVerdict::TooMany);
        // Too little work to judge from below, nothing too many above; and
        // the two hub-shares a span's end may carry over.
        assert_eq!(judge_work(3, 4.0, 4.0), WorkVerdict::NotJudged);
        assert_eq!(judge_work(2, 0.0, 0.0), WorkVerdict::NotJudged);
    }

    /// Over a span of three decay windows, the credited weight read at the
    /// last snapshot's `D` is a third of the truth: the lower bound holds,
    /// but an upper bound from it would fail an honest hub. Read pair by pair
    /// at each earlier snapshot's `D` it is within a few percent above.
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
        assert!(lo < truth && truth <= hi, "{lo} {truth} {hi}");
        assert!(hi < truth * U256::from(104u8) / U256::from(100u8), "{hi}");
        assert!(lo < truth / U256::from(3u8) + U256::from(w));
        // Hub-shares ten times a share's weight: 300 for the true work.
        let mean = U256::from(10 * w);
        let (lambda, lambda_hi) = ((lo / mean).low_u128() as f64, (hi / mean).low_u128() as f64);
        assert_eq!(judge_work(300, lambda, lambda_hi), WorkVerdict::Pass);
        assert_eq!(judge_work(300, lambda, lambda), WorkVerdict::TooMany);
        // Two thirds of the work receipted upstream: the hub credits 100
        // hub-shares' worth, the chain shows 300.
        assert_eq!(
            judge_work(300, lambda / 3.0, lambda_hi / 3.0),
            WorkVerdict::TooMany
        );
        // One snapshot pair: the same bounds as rule 7 always used below.
        let pair = [&headers[0], &headers[60]];
        let (lo1, _) = credited_bounds(&pair);
        assert_eq!(lo1, lo);
    }
}
