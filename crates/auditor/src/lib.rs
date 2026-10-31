//! The auditor (spec §6 "Audit rules", Phase plan 1.6). Only the receipts and the
//! proofs come from the hub, and every hub response is a signed envelope checked
//! against the hub's key. Committed roots come from the sharechain, payouts from
//! the Bitcoin chain.
//!
//! 1. Share recorded: a later snapshot's leaf >= every earlier receipt's score.
//! 2. Share counted: consecutive receipts differ by exactly `w / D`; signatures
//!    verify; receipt count matches the miner's accepted-share count when known.
//! 3. Snapshot is public: `TaggedHash(root, header)` equals the sharechain commitment.
//! 4. Inclusion: the Merkle path from the leaf reaches the header's tree root.
//! 5. Paid as committed: the leaf carries the miner's bound script and the chain
//!    shows at least the due amount, net of fee and donation, paid to it. A due
//!    a share's payee list paid in the block's coinbase (TDR 05) is left out,
//!    and so are coinbase outputs.
//! 6. Listed as committed (ADR-006 F1): each hub-share with a payee list lists
//!    the miner at no less than `floor(2^32 · score · (1 − b)(1 − fee) / total)`
//!    of the snapshot it commits, unless a full list's every part is larger.
//! 7. Work conserved (ADR-006 F2): the work the hub credited between the first
//!    and last snapshot its hub-shares commit is matched by hub-shares on the
//!    sharechain, within a Poisson bound. Credits to miners who do not exist
//!    leave too few hub-shares.

pub mod node;
pub mod sources;

use anyhow::{anyhow, Result};
use fed_sidecar::federation::{BlockRecord, ShareBlock};
use hubledger::canon::Envelope;
use hubledger::due::miner_due;
use hubledger::merkle::{self, ProofStep};
use hubledger::nostr::{kinds, tag, Event};
use hubledger::scoring::{apply_rescale, credit_for};
use hubledger::target::{from_compact, meets, share_weight, U256};
use hubledger::types::{LedgerLeaf, Receipt, Rescale, SnapshotHeader};
use hubledger::util::now_ms;
use hubledger::{Key32, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};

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
    pub checked_ms: u64,
    pub rules: BTreeMap<u8, Status>,
    pub failures: Vec<Finding>,
    pub receipts: usize,
    pub snapshots_checked: usize,
    pub blocks_checked: usize,
    pub expected_sats: u64,
    pub received_sats: u64,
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

fn str_u64(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(|x| x.as_u64()).unwrap_or(0)
}

#[derive(Clone)]
struct SnapView {
    header: SnapshotHeader,
    header_hex: String,
    leaf: Option<LedgerLeaf>,
}

/// Run all five rules once.
pub fn audit(cfg: &AuditConfig, src: &dyn Sources) -> Result<Report> {
    let mut cx = Ctx {
        report: Report {
            hub_npub: cfg.hub_npub,
            miner_npub: cfg.miner_npub,
            checked_ms: now_ms(),
            rules: BTreeMap::new(),
            failures: vec![],
            receipts: 0,
            snapshots_checked: 0,
            blocks_checked: 0,
            expected_sats: 0,
            received_sats: 0,
            evidence: vec![],
        },
        touched: BTreeMap::new(),
    };
    let hub = &cfg.hub_npub;
    let npub_hex = cfg.miner_npub.hex();

    let info = verified(src.hub_get("/hub", None)?, hub)?;
    let fee_bps = str_u64(&info, "fee_bps") as u16;
    let hub_donation = str_u64(&info, "donation_bps") as u16;
    let my_bps = cfg.donation_bps.unwrap_or(hub_donation);
    let maturity = str_u64(&info, "coinbase_maturity") as u32;
    let tolerance_sats =
        str_u64(&info["distribution"], "min_sats").max(str_u64(&info["distribution"], "dust_sats"));

    // ---- receipts (rule 2) ----
    let mut receipts: Vec<(u64, Receipt)> = Vec::new();
    let mut since = 0u64;
    loop {
        let body = verified(
            src.hub_get(
                &format!("/receipts/{npub_hex}?since={since}&limit=1000"),
                None,
            )?,
            hub,
        )?;
        let page = body["receipts"].as_array().cloned().unwrap_or_default();
        for r in &page {
            let seq = r["seq"].as_u64().unwrap_or(0);
            let bytes = hex::decode(r["hex"].as_str().unwrap_or("")).unwrap_or_default();
            match Receipt::from_bytes(&bytes) {
                Ok(rc) if rc.verify() && &rc.hub_npub == hub && rc.miner_npub == cfg.miner_npub => {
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

    let rescales_body = verified(src.hub_get("/rescales", None)?, hub)?;
    let mut factors: HashMap<u16, u128> = HashMap::new(); // scale_gen_new -> factor
    for r in rescales_body["rescales"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        let bytes = hex::decode(r["hex"].as_str().unwrap_or("")).unwrap_or_default();
        match Rescale::from_bytes(&bytes) {
            Ok(rs) if rs.verify() && &rs.hub_npub == hub => {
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
        if (receipts.len() as u64) < n {
            cx.fail(
                2,
                None,
                format!(
                    "receipt parity: {n} shares accepted, {} receipts issued",
                    receipts.len()
                ),
            );
            emit_evidence(
                cfg,
                &mut cx,
                2,
                0,
                None,
                json!({ "accepted_shares": n, "receipts_issued": receipts.len(), "note": "receipts withheld" }),
                src,
            );
        } else {
            cx.pass(2);
        }
    }

    // ---- snapshots the sharechain says this hub committed (rules 1, 3, 4) ----
    let hub_shares: Vec<ShareBlock> = src.fed_hub_shares(hub)?;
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
        let view = match load_snapshot(src, hub, seq, &npub_hex) {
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
            Err(e) => {
                cx.fail(
                    3,
                    Some(seq),
                    format!(
                        "snapshot {seq} (committed by share {}) not served: {e}",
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
                    "snapshot {seq}: header hash does not match the root committed in share {}",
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
                if let Some(exp) = &cfg.expected_script {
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
            }
        }
        snaps.insert(seq, view.0);
    }

    // ---- rule 6: listed as committed (F1) ----
    let listable = cfg.expected_script.as_ref().filter(|s| {
        s.len() <= fed_sidecar::payee::MAX_SCRIPT_LEN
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
            let due = if total == 0 {
                0
            } else {
                let n = (U256::from(leaf.stored_score)
                    * U256::from(10_000 - my_bps.min(10_000))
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
    work_conserved(hub, &hub_shares, &snaps, src, &mut cx);

    // ---- rule 5: paid as committed ----
    if let Some(script) = &cfg.expected_script {
        let tip = src.chain_tip()?;
        let blocks: Vec<BlockRecord> = src.fed_blocks()?;
        let mut expected = 0u64;
        let mut first_block: Option<Key32> = None;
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
                    Some(v) => Some(v.clone()),
                    None => load_snapshot(src, hub, ps.snapshot_seq, &npub_hex)
                        .ok()
                        .map(|v| v.0),
                };
                let Some(view) = view else {
                    cx.fail(
                        5,
                        Some(ps.snapshot_seq),
                        format!("paying snapshot {} not served", ps.snapshot_seq),
                    );
                    continue;
                };
                if let Some(leaf) = &view.leaf {
                    // TDR 05 §4: the share's payee list paid this in the coinbase,
                    // which rule 6 checks; the hub owes the miner nothing more.
                    if ps.paid_on_chain.contains(script) {
                        continue;
                    }
                    // ADR-004: the coinbase took no donation; the miner's own rate
                    // and the hub fee come off its proportional share.
                    expected += miner_due(
                        ps.sats,
                        leaf.stored_score,
                        view.header.total_stored,
                        my_bps,
                        0,
                        fee_bps,
                    )
                    .net;
                }
            }
        }
        let received: u64 = src.chain_payments(script)?.iter().map(|p| p.sats).sum();
        cx.report.expected_sats = expected;
        cx.report.received_sats = received;
        if cx.report.blocks_checked > 0 {
            if received + tolerance_sats < expected {
                cx.fail(5, None, format!("underpaid: due {expected} sats net of fee and donation, received {received}"));
                emit_evidence(
                    cfg,
                    &mut cx,
                    5,
                    0,
                    None,
                    json!({ "expected_sats": expected, "received_sats": received, "block": first_block, "note": "payout below committed due after maturity + grace" }),
                    src,
                );
            } else {
                cx.pass(5);
            }
        }
    }

    for rule in 1..=7u8 {
        let st = match cx.touched.get(&rule) {
            Some(true) => Status::Pass,
            Some(false) => Status::Fail,
            None => Status::NotApplicable,
        };
        cx.report.rules.insert(rule, st);
    }
    Ok(cx.report)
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
fn work_conserved(
    hub: &Key32,
    hub_shares: &[ShareBlock],
    snaps: &HashMap<u32, SnapView>,
    src: &dyn Sources,
    cx: &mut Ctx,
) {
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
        while end + 1 < seqs.len() && snaps[&seqs[end + 1]].header.scale_gen == gen {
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
        start = end + 1;
        if count == 0 || b.total_stored <= a.total_stored {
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
        let mean = work / u128::from(count);
        let count = count + refused;
        let credited =
            (U256::from(b.total_stored - a.total_stored) * U256::from(b.d_at_snapshot)) >> 64;
        let lambda = (credited / U256::from(mean.max(1))).low_u128() as f64;
        let bound = 0.9 * lambda - 5.0 * lambda.sqrt();
        if bound <= 0.0 {
            continue;
        }
        if (count as f64) < bound {
            cx.fail(
                7,
                Some(b.snapshot_seq),
                format!(
                    "snapshots {}..{}: the hub credited work for about {lambda:.0} hub-shares, the sharechain and its proofs show {count} ({refused} of them off the chain)",
                    a.snapshot_seq, b.snapshot_seq
                ),
            );
        } else {
            cx.pass(7);
        }
    }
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
    let Ok(env) = src.hub_get(
        &format!("/hubshares?from_seq={a}&to_seq={}", b.saturating_sub(1)),
        None,
    ) else {
        return 0;
    };
    let Ok(body) = verified(env, hub) else {
        return 0;
    };
    let mut n = 0;
    for r in body["hub_shares"].as_array().into_iter().flatten() {
        let Ok(share) = Key32::from_hex(r["share_hash"].as_str().unwrap_or("")) else {
            continue;
        };
        if on_chain.contains(&share) {
            continue;
        }
        let seq = r["snapshot_seq"].as_u64().unwrap_or(u64::MAX);
        let Some(view) = u32::try_from(seq).ok().and_then(|s| snaps.get(&s)) else {
            continue;
        };
        let holds = src.prove_hub_share(hub, &share).is_some_and(|(s, root)| {
            u64::from(s) == seq && root == Key32(view.header.hub_ledger_root())
        });
        if holds && meets(&share.0, easiest) {
            n += 1;
        }
    }
    n
}

/// Fetch header + proof; returns the view and whether the Merkle path verified.
fn load_snapshot(
    src: &dyn Sources,
    hub: &Key32,
    seq: u32,
    npub_hex: &str,
) -> Result<(SnapView, bool)> {
    let lb = verified(src.hub_get(&format!("/ledger/{seq}"), None)?, hub)?;
    let header_hex = lb["header_hex"].as_str().unwrap_or("").to_string();
    let header = SnapshotHeader::from_bytes(&hex::decode(&header_hex)?)?;
    if header.snapshot_seq != seq || &header.hub_npub != hub {
        return Err(anyhow!("header is for another snapshot or hub"));
    }
    match src.hub_get(&format!("/proof/{seq}/{npub_hex}"), None) {
        Ok(env) => {
            let pb = verified(env, hub)?;
            let leaf =
                LedgerLeaf::from_bytes(&hex::decode(pb["leaf_hex"].as_str().unwrap_or(""))?)?;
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
        tag("path", "federation"),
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
