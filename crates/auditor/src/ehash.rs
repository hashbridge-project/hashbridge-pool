//! Rule 12 (amendment 54): a mode B miner's eHash, from the hub's signed answers, its
//! mint's own NUT endpoints, the chain and the miner's wallet file.
//!
//! - **(a)** Every issuance `GET /ehash/:npub` lists carries the miner's own NIP-98
//!   event (kind 27235): signed by the miner, `POST` to `/ehash/blind?hub=` naming this
//!   hub, its `payload` tag the SHA-256 of the body it lists, that body naming exactly the
//!   issuance's keyset and outputs (so its id is theirs), and the sats the ledger debited
//!   the sum of them. No issuance, event or output is listed twice.
//! - **(b)** Each issued signature carries a NUT-12 DLEQ proof that holds against the
//!   key `/ehash/v1/keys/:id` publishes for the amount the miner asked for (the id
//!   recomputed from the keys, NUT-02 v2), as `/ehash/v1/restore` serves it.
//! - **(c)** Every output of the miner's is in its keyset's public `issued` list, for the
//!   amount and signature it was issued; each list (each key a point listed once) sums,
//!   up to the `seq` it names, to the counters `/ehash/liabilities` signs, none burned past
//!   what it issued; the eHash account holds issued less burned, the outstanding stays
//!   under the hub's cap, and nothing this auditor saw before ran backwards or changed its
//!   keys (`[rules] state_file`). It runs without the miner's key too.
//! - **(d)** Every redemption in the miner's wallet (`[miner] ehash_wallet_file`) has
//!   a receipt the hub signed for its own inputs and script, and once the hub's
//!   distribution cadence and `grace_blocks` have passed, a confirmed output of at least
//!   its sats to its script, confirmed after the redemption was asked for; an output pays
//!   at most its own sats across them. A receipt dated in the future, or before the
//!   miner asked, fails, as does one in `pending_redeems` the hub signed wrong.
//!
//! Rule 5 counts a mode B miner's verified issuances as received, and waits the hub's
//! hold (no longer than `[rules] max_ehash_hold_days`) before it counts a block.

use crate::sources::{Payment, Sources};
use crate::state::{EhashSeen, KeysetSeen};
use crate::{verified, AuditConfig};
use anyhow::Result;
use hub_api::nip98::{self, Named};
use hubledger::canon::Envelope;
use hubledger::ehash::{self as cashu, BlindedMessage, DleqProof};
use hubledger::keyrot::HubKeys;
use hubledger::nostr::{kinds, Event, PayoutMode};
use hubledger::Key32;
use secp256k1::PublicKey;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The most `[rules] max_ehash_hold_days` may be.
pub const MAX_EHASH_HOLD_DAYS: f64 = 30.0;
/// The default.
pub const DEFAULT_EHASH_HOLD_DAYS: f64 = 14.0;
/// Pages of one keyset's list read at most (500 each).
const MAX_PAGES: usize = 400;
const PAGE: usize = 500;
/// Pages of the miner's issuances read at most (500 each).
const MAX_ISSUANCE_PAGES: usize = 200;
/// How far a block's header time may run ahead of the clock (consensus allows two
/// hours): the chain is read by median time past, less this.
const TIME_MARGIN_S: u64 = 7_200;
/// How far a redemption's `queued_ms` may be from the miner's clock.
const MAX_RECEIPT_SKEW_MS: u64 = hb_miner::ehash::MAX_RECEIPT_SKEW_MS;

/// What rule 12 found, and what rule 5 takes from it.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    /// Rule 12 judged something.
    pub ran: bool,
    /// The miner is (or was) mode B: rule 5 waits the hold.
    pub mode_b: bool,
    pub hold_ms: u64,
    /// Sats of the issuances that passed (a) and (b), by path: `(federation, upstream)`.
    pub verified: (u64, u64),
    /// The sats of each output (d) counted as redemptions' payments: rule 5 counts the
    /// rest of it, and no more.
    pub used: HashMap<(Key32, u32), u64>,
    pub findings: Vec<String>,
    pub notes: Vec<String>,
    /// What to keep for the next run.
    pub seen: Option<EhashSeen>,
    pub issuances_checked: usize,
    pub redemptions_checked: usize,
}

pub(crate) struct Given<'a> {
    pub keys: &'a HubKeys,
    pub info: &'a Value,
    pub kept: Option<&'a EhashSeen>,
    /// The hub's distribution cadence.
    pub interval_ms: u64,
    pub tip: u32,
}

fn hexb<const N: usize>(v: &Value) -> Option<[u8; N]> {
    let mut b = [0u8; N];
    hex::decode_to_slice(v.as_str()?, &mut b).ok()?;
    Some(b)
}

/// A compressed point, as 66 hex characters.
fn point33(v: &Value) -> Option<[u8; 33]> {
    v.as_str()
        .and_then(|s| cashu::parse_point_hex(s).ok())
        .map(|p| p.serialize())
}

/// The keys of keyset `id` as the mint publishes them, its id recomputed from them: no
/// input fee, one key per power of two.
fn keyset_keys(src: &dyn Sources, id: &str) -> Result<Vec<(u64, PublicKey)>, String> {
    cashu::check_keyset_id(id).map_err(|e| format!("keyset id {id:?}: {e}"))?;
    let v = src
        .mint_get(&format!("/ehash/v1/keys/{id}"))
        .map_err(|e| format!("GET /ehash/v1/keys/{id}: {e}"))?;
    let sets = v["keysets"].as_array().cloned().unwrap_or_default();
    let ks = sets
        .iter()
        .find(|k| k["id"] == id)
        .ok_or_else(|| format!("/ehash/v1/keys/{id} does not serve keyset {id}"))?;
    if ks["unit"] != cashu::UNIT {
        return Err(format!("keyset {id} is not in sats"));
    }
    if !ks["input_fee_ppk"].is_null() && ks["input_fee_ppk"].as_u64() != Some(0) {
        return Err(format!(
            "keyset {id} charges an input fee, which no hub's does"
        ));
    }
    let mut keys: Vec<(u64, PublicKey)> = Vec::new();
    for (a, p) in ks["keys"].as_object().into_iter().flatten() {
        let amount: u64 = a
            .parse()
            .map_err(|_| format!("keyset {id}: amount {a:?} is not a number"))?;
        if cashu::check_amount(amount).is_err()
            || amount >> cashu::KEYSET_SIZE != 0
            || keys.iter().any(|(x, _)| *x == amount)
        {
            return Err(format!(
                "keyset {id}: amount {a:?} is not a power of two from 2^0 to 2^{}, once",
                cashu::KEYSET_SIZE - 1
            ));
        }
        let pk = p
            .as_str()
            .and_then(|s| cashu::parse_point_hex(s).ok())
            .ok_or_else(|| format!("keyset {id}: the key for {amount} is not a point"))?;
        keys.push((amount, pk));
    }
    let got = cashu::keyset_id_v2(&keys, cashu::UNIT, None, None);
    if got != id {
        return Err(format!(
            "keyset {id}'s published keys hash to id {got}: the keys are not the keyset's"
        ));
    }
    Ok(keys)
}

/// Median times past by height, read once per audit.
#[derive(Default)]
struct Mtp(HashMap<u32, u64>);

impl Mtp {
    fn at(&mut self, src: &dyn Sources, h: u32) -> Option<u64> {
        if let Some(t) = self.0.get(&h) {
            return Some(*t);
        }
        let t = src.chain_header(h).ok()?.mediantime as u64;
        self.0.insert(h, t);
        Some(t)
    }

    /// The first height at or after `lo` (to `tip + 1`, none yet) whose median time past
    /// is at or after `at_s`: median times past never go back, so a binary search holds.
    fn first_at(&mut self, src: &dyn Sources, lo: u32, tip: u32, at_s: u64) -> Option<u32> {
        let (mut lo, mut hi) = (lo, tip.saturating_add(1));
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.at(src, mid)? < at_s {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Some(lo)
    }

    /// [`Mtp::first_at`] from `hint` (the first height a source reads payments from)
    /// when the answer is no lower, else from 0.
    fn first_from(&mut self, src: &dyn Sources, hint: u32, tip: u32, at_s: u64) -> Option<u32> {
        let lo = if hint > 0 && hint <= tip && self.at(src, hint)? < at_s {
            hint
        } else {
            0
        };
        self.first_at(src, lo, tip, at_s)
    }
}

/// The highest height mined by `at_s` by the chain's own account, `None` if none is:
/// its median time past at or before `at_s` less two hours (median time past runs some
/// an hour behind the blocks, and their header times up to two hours ahead).
pub(crate) fn last_height_by(src: &dyn Sources, tip: u32, at_s: u64) -> Option<Option<u32>> {
    let first_after = Mtp::default().first_from(
        src,
        src.payments_from_height(),
        tip,
        at_s.saturating_sub(TIME_MARGIN_S).saturating_add(1),
    )?;
    Some(first_after.checked_sub(1))
}

/// A redemption (d) judges once it is due.
struct Due {
    short: String,
    sats: u64,
    address: String,
    script: Vec<u8>,
    script_hex: String,
    from: u32,
}

fn redemption_failures(
    cfg: &AuditConfig,
    src: &dyn Sources,
    g: &Given<'_>,
    out: &mut Outcome,
    wallet: &hb_miner::ehash::Wallet,
) -> Result<()> {
    let now = cfg.clock.now_ms();
    let hint = src.payments_from_height();
    let mut mtp = Mtp::default();
    let mut due = Vec::new();
    for r in &wallet.redemptions {
        out.redemptions_checked += 1;
        let short = r.redeem_id[..r.redeem_id.len().min(16)].to_string();
        let env = &r.envelope;
        if !env.verify() || !g.keys.contains(&env.hub_npub) {
            out.findings.push(format!(
                "12(d): redemption {short}: its receipt is not signed by this hub"
            ));
            continue;
        }
        let b = &env.body;
        let ys: Option<Vec<[u8; 33]>> = r.ys.iter().map(|y| hexb::<33>(&json!(y))).collect();
        let script = hex::decode(&r.script).ok();
        let own_id = ys
            .zip(script.as_ref())
            .map(|(ys, s)| cashu::redeem_id(&ys, s).hex());
        if own_id.as_deref() != Some(r.redeem_id.as_str())
            || b["redeem_id"] != r.redeem_id.as_str()
            || b["script"] != r.script.as_str()
            || b["sats"].as_u64() != Some(r.sats)
            || b["queued_ms"].as_u64() != Some(r.queued_ms)
        {
            out.findings.push(format!(
                "12(d): redemption {short}: the hub's receipt is not for its inputs, script and \
                 {} sats",
                r.sats
            ));
            continue;
        }
        // A receipt dated ahead would never be due; one dated before the miner asked
        // would let an older payment count for it.
        if r.queued_ms > now.saturating_add(MAX_RECEIPT_SKEW_MS) {
            out.findings.push(format!(
                "12(d): redemption {short}: the hub dated its receipt {} ms, in the future",
                r.queued_ms
            ));
            continue;
        }
        if r.created_ms
            .is_some_and(|c| r.queued_ms.saturating_add(MAX_RECEIPT_SKEW_MS) < c)
        {
            out.findings.push(format!(
                "12(d): redemption {short}: the hub dated its receipt {} ms, before the miner \
                 asked for it",
                r.queued_ms
            ));
            continue;
        }
        let start_ms = r.queued_ms.max(r.created_ms.unwrap_or(0));
        // Due once the hub's next distribution and grace_blocks have passed.
        let paid_by = start_ms.saturating_add(g.interval_ms);
        if now < paid_by {
            continue;
        }
        let from = mtp.first_from(
            src,
            hint,
            g.tip,
            (start_ms / 1000).saturating_sub(TIME_MARGIN_S),
        );
        let due_at = mtp.first_from(src, hint, g.tip, paid_by / 1000);
        let is_due = match due_at {
            Some(h) => h <= g.tip && g.tip >= h.saturating_add(cfg.grace_blocks),
            None => now >= paid_by.saturating_add(cfg.grace_blocks as u64 * 600_000),
        };
        if !is_due {
            continue;
        }
        due.push(Due {
            short,
            sats: r.sats,
            address: r.address.clone(),
            script: script.unwrap_or_default(),
            script_hex: r.script.clone(),
            from: from.unwrap_or(0),
        });
    }
    // The latest first: each takes the least that pays it, so an earlier one, which
    // more outputs can pay, is not left without.
    due.sort_by(|a, b| b.from.cmp(&a.from));
    // Each script's payments, read once from the oldest due redemption's height that the
    // source can read: one too old for it (a source reads so many blocks) leaves a note,
    // and the newer ones to that script are still judged.
    let mut by_script: HashMap<String, (u32, Vec<Payment>)> = HashMap::new();
    let mut lowest: HashMap<String, u32> = due.iter().fold(HashMap::new(), |mut m, d| {
        let e = m.entry(d.script_hex.clone()).or_insert(d.from);
        *e = (*e).min(d.from);
        m
    });
    for d in &due {
        if by_script
            .get(&d.script_hex)
            .is_none_or(|(from, _)| *from > d.from)
        {
            let mut tries = vec![d.from];
            if let Some(&lo) = lowest.get(&d.script_hex).filter(|lo| **lo < d.from) {
                tries.insert(0, lo);
            }
            let mut read = Err(None);
            for from in tries {
                match src.payments_since(&d.script, from) {
                    Ok(p) => {
                        read = Ok((from, p));
                        break;
                    }
                    Err(e) => {
                        // Not tried again for the redemptions after this one.
                        lowest.remove(&d.script_hex);
                        read = Err(Some(e));
                    }
                }
            }
            match read {
                Ok(r) => {
                    by_script.insert(d.script_hex.clone(), r);
                }
                Err(e) => {
                    let e = e.map(|e| e.to_string()).unwrap_or_default();
                    out.notes.push(format!(
                        "rule 12(d) could not read the payments to redemption {}'s script: {e}",
                        d.short
                    ));
                    continue;
                }
            }
        }
        let pays = &by_script[&d.script_hex].1;
        let left = |p: &Payment| {
            p.sats
                .saturating_sub(out.used.get(&(p.txid, p.vout)).copied().unwrap_or(0))
        };
        let pick = pays
            .iter()
            .filter(|p| p.height >= d.from && left(p) >= d.sats)
            .min_by_key(|p| (left(p), p.height))
            .map(|p| (p.txid, p.vout));
        match pick {
            Some(k) => {
                let u = out.used.entry(k).or_default();
                *u = u.saturating_add(d.sats);
            }
            None => out.findings.push(format!(
                "12(d): redemption {} of {} sats to {} is past due ({} blocks of grace after \
                 the hub's next distribution) and no confirmed output pays it that much",
                d.short, d.sats, d.address, cfg.grace_blocks
            )),
        }
    }
    for pr in &wallet.pending_redeems {
        let Some(a) = &pr.answer else { continue };
        let Ok(env) = serde_json::from_value::<Envelope>(a.clone()) else {
            continue;
        };
        if !env.verify() || !g.keys.contains(&env.hub_npub) {
            continue;
        }
        let b = &env.body;
        let queued = b["queued_ms"].as_u64();
        let wrong = b["redeem_id"] != pr.id.as_str()
            || b["sats"].as_u64().is_none_or(|s| s < pr.sats)
            || b["script"] != pr.script.as_str()
            || queued.is_none_or(|q| {
                q.saturating_add(MAX_RECEIPT_SKEW_MS) < pr.created_ms
                    || q > now.saturating_add(MAX_RECEIPT_SKEW_MS)
            });
        if wrong {
            out.findings.push(format!(
                "12(d): the hub signed a receipt for redemption {} naming {} for {} sats to {} \
                 queued at {}, for {} sats of proofs to {} asked for at {} ms",
                &pr.id[..pr.id.len().min(16)],
                b["redeem_id"],
                b["sats"],
                b["script"],
                b["queued_ms"],
                pr.sats,
                pr.script,
                pr.created_ms
            ));
        }
    }
    Ok(())
}

/// One keyset list, read up to the `seq` the liabilities named.
struct ListRead {
    sum: u64,
    /// Each item's key (`B_` or `Y`): its amount, and its `C_` on the issued list.
    items: HashMap<[u8; 33], (u64, Option<String>)>,
}

enum Listed {
    Read(ListRead),
    TooLong,
    /// What is wrong with it (a finding).
    Bad(String),
}

/// Every item of keyset `id`'s `list` (`issued` or `spent`) up to `max_seq`: each `seq` after
/// the last, each key a point listed once, each amount a power of two.
fn read_list(
    src: &dyn Sources,
    hub: &Key32,
    id: &str,
    list: &str,
    field: &str,
    max_seq: Option<i64>,
) -> Result<Listed> {
    let mut after = 0i64;
    let mut read = ListRead {
        sum: 0,
        items: HashMap::new(),
    };
    for _ in 0..MAX_PAGES {
        let body = verified(
            src.hub_get(
                &format!("/ehash/keysets/{id}/{list}?after={after}&limit={PAGE}"),
                None,
            )?,
            hub,
        )?;
        let items = body["items"].as_array().cloned().unwrap_or_default();
        if items.len() > PAGE {
            return Ok(Listed::Bad(format!("a page of {} items", items.len())));
        }
        let mut last = after;
        for it in &items {
            let Some(seq) = it["seq"].as_i64() else {
                return Ok(Listed::Bad("an item without a seq".into()));
            };
            if seq <= last {
                return Ok(Listed::Bad(format!("seq {seq} after {last}")));
            }
            last = seq;
            if max_seq.is_some_and(|m| seq > m) {
                return Ok(Listed::Read(read));
            }
            let Some(k) = point33(&it[field]) else {
                return Ok(Listed::Bad(format!("item {seq}'s {field} is not a point")));
            };
            let amount = it["amount"].as_u64().unwrap_or(0);
            if cashu::check_amount(amount).is_err() {
                return Ok(Listed::Bad(format!(
                    "item {seq}'s amount {} is not a power of two",
                    it["amount"]
                )));
            }
            let c = it["C_"].as_str().map(str::to_ascii_lowercase);
            if read.items.insert(k, (amount, c)).is_some() {
                return Ok(Listed::Bad(format!(
                    "{field} {} is listed twice",
                    hex::encode(k)
                )));
            }
            match read.sum.checked_add(amount) {
                Some(s) => read.sum = s,
                None => return Ok(Listed::Bad("its amounts overflow".into())),
            }
        }
        match items.last() {
            Some(_) if items.len() == PAGE && max_seq.is_none_or(|m| last < m) => {
                if last <= after {
                    return Err(crate::HubFault(format!(
                        "/ehash/keysets/{id}/{list}: paging does not advance"
                    ))
                    .into());
                }
                after = last;
            }
            _ => return Ok(Listed::Read(read)),
        }
    }
    Ok(Listed::TooLong)
}

/// Whether `v` is the miner's own signed binding, mode B, for this hub.
fn binding_is_mode_b(cfg: &AuditConfig, g: &Given<'_>, v: &Value) -> bool {
    let Ok(ev) = serde_json::from_value::<Event>(v.clone()) else {
        return false;
    };
    ev.kind == kinds::PAYOUT_BINDING
        && ev.verify()
        && hubledger::keys::parse_pubkey(&ev.pubkey).ok() == Some(cfg.miner_npub)
        && PayoutMode::from_tags(&ev.tags).is_ok_and(|m| m == PayoutMode::B)
        && ev.tag("d").is_some_and(|d| {
            d == "any" || hubledger::keys::parse_pubkey(d).is_ok_and(|k| g.keys.contains(&k))
        })
}

/// Each keyset's published keys, read once, or why they were refused.
type Keysets = HashMap<String, Result<Vec<(u64, PublicKey)>, String>>;

/// The miner's outputs, as its issuances list them: by keyset id, `B_` with the amount
/// asked for, the `C_` listed and the issuance.
type Mine = BTreeMap<String, Vec<([u8; 33], u64, String, String)>>;

/// Rules 12(a) and (b) on the miner's issuances: what verifies is credited.
#[allow(clippy::too_many_arguments)]
fn issuances(
    cfg: &AuditConfig,
    src: &dyn Sources,
    g: &Given<'_>,
    out: &mut Outcome,
    key: &hubledger::SigningKey,
    keysets: &mut Keysets,
    mine: &mut Mine,
    seen_parts: &mut BTreeMap<String, (u64, u64)>,
) -> Result<bool> {
    let hub = g.keys.current();
    let mut all = Vec::new();
    let mut binding = Value::Null;
    let mut served_b = false;
    let mut after = 0i64;
    let mut complete = false;
    for page in 0..MAX_ISSUANCE_PAGES {
        let me = verified(
            src.hub_get(
                &format!(
                    "/ehash/{}?hub={}&after={after}&limit={PAGE}",
                    cfg.miner_npub.hex(),
                    hub.hex()
                ),
                Some(key),
            )?,
            &hub,
        )?;
        if page == 0 {
            served_b = me["mode"] == "B";
            binding = me["binding"].clone();
        }
        let items = me["issuances"].as_array().cloned().unwrap_or_default();
        if items.len() > PAGE {
            return Err(crate::HubFault(format!(
                "/ehash/{}: a page of {} issuances, more than the {PAGE} asked for",
                cfg.miner_npub.hex(),
                items.len()
            ))
            .into());
        }
        all.extend(items);
        if me["truncated"] != true {
            complete = true;
            break;
        }
        match me["next_after"].as_i64() {
            Some(n) if n > after => after = n,
            _ => {
                return Err(crate::HubFault(format!(
                    "/ehash/{}: paging does not advance",
                    cfg.miner_npub.hex()
                ))
                .into())
            }
        }
    }
    if !complete {
        out.notes.push(format!(
            "the miner has more than {} issuances: rule 12 read the first",
            MAX_ISSUANCE_PAGES * PAGE
        ));
    }
    let binding_b = served_b && binding_is_mode_b(cfg, g, &binding);
    if served_b && !binding_b {
        out.notes.push(
            "the hub says the miner is mode B and serves no binding of the miner's saying so"
                .into(),
        );
    }
    out.mode_b = binding_b;
    let miner_hex = cfg.miner_npub.hex();
    let prev_parts = g.kept.and_then(|k| k.miner_issuances.get(&miner_hex));
    let (mut seen_iss, mut seen_ev, mut seen_b, mut seen_ledger_ids) = (
        HashSet::new(),
        HashSet::new(),
        HashSet::new(),
        HashSet::new(),
    );
    let mut parts_regressed = false;
    for iss in &all {
        out.issuances_checked += 1;
        let id = iss["issuance_id"].as_str().unwrap_or("").to_string();
        let short = id[..id.len().min(16)].to_string();
        let ks_id = iss["keyset"].as_str().unwrap_or("").to_string();
        let sats = iss["sats"].as_u64().unwrap_or(0);
        let pf_opt = iss["parts"]["federation"].as_u64();
        let pu_opt = iss["parts"]["upstream"].as_u64();
        let (pf, pu) = (pf_opt.unwrap_or(0), pu_opt.unwrap_or(0));
        let outputs = iss["outputs"].as_array().cloned().unwrap_or_default();
        // One issuance, one event, one output: each counts once.
        let ev_id = iss["auth_event"]["id"].as_str().unwrap_or("").to_string();
        let bs: Vec<Option<[u8; 33]>> = outputs.iter().map(|o| point33(&o["B_"])).collect();
        let twice = !seen_iss.insert(id.clone())
            || !seen_ev.insert(ev_id)
            || bs.iter().flatten().any(|b| !seen_b.insert(*b));
        if twice {
            out.findings.push(format!(
                "12(a): issuance {short} (its id, event or an output) is listed more than once"
            ));
            continue;
        }
        // (a) the miner asked for exactly this, of this hub.
        let mut asked_amounts: HashMap<[u8; 33], u64> = HashMap::new();
        let a = (|| -> Result<(), String> {
            let ev: Event = serde_json::from_value(iss["auth_event"].clone())
                .map_err(|_| "no NIP-98 event".to_string())?;
            let body = iss["auth_body"].as_str().ok_or("no request body")?;
            if ev.kind != kinds::HTTP_AUTH || !ev.verify() {
                return Err("its NIP-98 event is not a signed kind-27235 event".into());
            }
            if hubledger::keys::parse_pubkey(&ev.pubkey).ok() != Some(cfg.miner_npub) {
                return Err("its NIP-98 event is not the miner's".into());
            }
            if !ev
                .tag("method")
                .is_some_and(|m| m.eq_ignore_ascii_case("POST"))
            {
                return Err("its NIP-98 event is not for a POST".into());
            }
            let u = nip98::path_and_query(ev.tag("u").unwrap_or(""));
            let (path, query) = u.split_once('?').unwrap_or((u, ""));
            if path != "/ehash/blind" {
                return Err("its NIP-98 event is not for /ehash/blind".into());
            }
            if nip98::named_hub(Some(query), |k| g.keys.contains(k)) != Named::This {
                return Err("its NIP-98 event does not name this hub (hub=)".into());
            }
            if ev.tag("payload") != Some(hex::encode(hubledger::sha256(body.as_bytes())).as_str()) {
                return Err("its NIP-98 payload tag is not the body's hash".into());
            }
            #[derive(serde::Deserialize)]
            struct Req {
                keyset: String,
                outputs: Vec<BlindedMessage>,
            }
            let req: Req =
                serde_json::from_str(body).map_err(|_| "its body is not a mint request")?;
            if req.outputs.is_empty() {
                return Err("its body asks for no outputs".into());
            }
            for o in &req.outputs {
                if o.id.as_str() != req.keyset || cashu::check_amount(o.amount).is_err() {
                    return Err(
                        "its body asks for an output off its keyset, or of no amount".into(),
                    );
                }
                if asked_amounts.insert(o.b.0.serialize(), o.amount).is_some() {
                    return Err("its body asks for an output twice".into());
                }
            }
            let mut asked: Vec<(u64, [u8; 33])> = req
                .outputs
                .iter()
                .map(|o| (o.amount, o.b.0.serialize()))
                .collect();
            let mut listed: Vec<(u64, [u8; 33])> = outputs
                .iter()
                .zip(&bs)
                .map(|(o, b)| (o["amount"].as_u64().unwrap_or(0), b.unwrap_or([0; 33])))
                .collect();
            asked.sort();
            listed.sort();
            if req.keyset != ks_id
                || asked != listed
                || outputs.iter().any(|o| o["id"] != ks_id.as_str())
            {
                return Err("the miner asked for other outputs than those listed".into());
            }
            if cashu::issuance_id(&cfg.miner_npub, &req.keyset, &asked).hex() != id {
                return Err("its id is not its outputs'".into());
            }
            let sum = asked.iter().try_fold(0u64, |s, (a, _)| s.checked_add(*a));
            let (Some(pf_v), Some(pu_v)) = (pf_opt, pu_opt) else {
                return Err("missing or non-unsigned parts.federation / parts.upstream".into());
            };
            if sum != Some(sats) || pf_v.checked_add(pu_v) != Some(sats) {
                return Err(format!(
                    "the ledger debited {} sats for outputs worth {}",
                    pf_v.saturating_add(pu_v),
                    sum.map_or("too much".into(), |s| s.to_string())
                ));
            }
            let ids_arr = iss["ledger_entry_ids"]
                .as_array()
                .ok_or_else(|| "missing ledger_entry_ids".to_string())?;
            let active_paths = usize::from(pf_v > 0) + usize::from(pu_v > 0);
            let expected_entries = 2 * active_paths;
            if ids_arr.len() != expected_entries {
                return Err(format!(
                    "lists {} ledger_entry_ids for {active_paths} active path(s), expected {expected_entries}",
                    ids_arr.len()
                ));
            }
            let mut local_ids = HashSet::with_capacity(ids_arr.len());
            for raw_id in ids_arr {
                let eid = raw_id.as_i64().filter(|&v| v > 0).ok_or_else(|| {
                    "has a non-positive or non-integer ledger_entry_id".to_string()
                })?;
                if !local_ids.insert(eid) || seen_ledger_ids.contains(&eid) {
                    return Err(format!("reuses ledger_entry_id {eid}"));
                }
            }
            if let Some(&(old_f, old_u)) = prev_parts.and_then(|m| m.get(&id)) {
                if (old_f, old_u) != (pf_v, pu_v) {
                    parts_regressed = true;
                    return Err(format!(
                        "changed its path parts from (federation={old_f}, upstream={old_u}) to \
                         (federation={pf_v}, upstream={pu_v})"
                    ));
                }
            }
            seen_ledger_ids.extend(local_ids);
            Ok(())
        })();
        if let Err(why) = &a {
            out.findings.push(format!("12(a): issuance {short}: {why}"));
        }
        // (b) every signature holds against the published keys, for the amount asked.
        let keys = keysets
            .entry(ks_id.clone())
            .or_insert_with(|| keyset_keys(src, &ks_id))
            .clone();
        let b = (|| -> Result<(), String> {
            let keys = keys?;
            let msgs: Vec<Value> = outputs
                .iter()
                .map(|o| json!({ "amount": o["amount"], "id": ks_id, "B_": o["B_"] }))
                .collect();
            let restored = src
                .mint_post("/ehash/v1/restore", &json!({ "outputs": msgs }))
                .map_err(|e| format!("POST /ehash/v1/restore: {e}"))?;
            let ro = restored["outputs"].as_array().cloned().unwrap_or_default();
            let rs = restored["signatures"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let by_b: HashMap<[u8; 33], (Value, Value)> = ro
                .into_iter()
                .zip(rs)
                .filter_map(|(o, s)| Some((point33(&o["B_"])?, (o, s))))
                .collect();
            for (o, bp) in outputs.iter().zip(&bs) {
                let Some(bp) = bp else {
                    return Err("an output's B_ is not a point".into());
                };
                let bh = hex::encode(bp);
                // The amount is the miner's, from what it asked; else as listed.
                let amt = asked_amounts
                    .get(bp)
                    .copied()
                    .unwrap_or_else(|| o["amount"].as_u64().unwrap_or(0));
                let (r, sig) = by_b
                    .get(bp)
                    .ok_or_else(|| format!("/v1/restore has no signature for output {bh}"))?;
                let lower = |v: &Value| v.as_str().map(str::to_ascii_lowercase);
                if o["amount"].as_u64() != Some(amt)
                    || r["amount"].as_u64() != Some(amt)
                    || sig["amount"].as_u64() != Some(amt)
                    || r["id"] != ks_id.as_str()
                    || sig["id"] != ks_id.as_str()
                {
                    return Err(format!(
                        "output {bh} is listed, restored or signed for another amount or keyset \
                         than the {amt} sats on {ks_id} asked for"
                    ));
                }
                if lower(&sig["C_"]) != lower(&o["C_"])
                    || lower(&sig["dleq"]["e"]) != lower(&o["dleq"]["e"])
                    || lower(&sig["dleq"]["s"]) != lower(&o["dleq"]["s"])
                {
                    return Err(format!(
                        "output {bh} is listed and restored with other signatures"
                    ));
                }
                let a = keys
                    .iter()
                    .find(|(x, _)| *x == amt)
                    .map(|k| k.1)
                    .ok_or_else(|| format!("keyset {ks_id} has no key for {amt}"))?;
                let Some(cp) = sig["C_"]
                    .as_str()
                    .and_then(|s| cashu::parse_point_hex(s).ok())
                else {
                    return Err(format!("output {bh}: C_ is not a point"));
                };
                let bpk =
                    cashu::parse_point(bp).map_err(|_| format!("output {bh}: not a point"))?;
                let d = match (hexb::<32>(&sig["dleq"]["e"]), hexb::<32>(&sig["dleq"]["s"])) {
                    (Some(e), Some(s)) => DleqProof { e, s },
                    _ => return Err(format!("output {bh}: no DLEQ proof")),
                };
                if !cashu::dleq_verify(&a, &bpk, &cp, &d) {
                    return Err(format!(
                        "output {bh}: the DLEQ proof does not hold against keyset {ks_id}'s \
                         published key for {amt}: it was not signed with it"
                    ));
                }
            }
            Ok(())
        })();
        if let Err(why) = &b {
            out.findings.push(format!("12(b): issuance {short}: {why}"));
        }
        for (o, bp) in outputs.iter().zip(&bs) {
            let Some(bp) = bp else { continue };
            let amt = asked_amounts
                .get(bp)
                .copied()
                .unwrap_or_else(|| o["amount"].as_u64().unwrap_or(0));
            let c = o["C_"].as_str().unwrap_or("").to_ascii_lowercase();
            mine.entry(ks_id.clone())
                .or_default()
                .push((*bp, amt, c, short.clone()));
        }
        if a.is_ok() && b.is_ok() {
            out.mode_b = true;
            out.verified.0 = out.verified.0.saturating_add(pf);
            out.verified.1 = out.verified.1.saturating_add(pu);
            seen_parts.insert(id, (pf, pu));
        }
    }
    if complete {
        if let Some(prev) = prev_parts {
            for id in prev.keys() {
                if !seen_iss.contains(id) {
                    parts_regressed = true;
                    let short = &id[..id.len().min(16)];
                    out.findings
                        .push(format!("12(a): issuance {short}, listed before, is gone"));
                }
            }
        }
    }
    Ok(parts_regressed)
}

pub(crate) fn check(cfg: &AuditConfig, src: &dyn Sources, g: &Given<'_>) -> Result<Outcome> {
    let mut out = Outcome::default();
    let e = &g.info["ehash"];
    if !e.is_object() {
        // A hub that minted and no longer serves its mint: what it had outstanding is
        // unaccounted, and the miner's redemptions are still owed.
        if let Some(kept) = g.kept {
            let owed: u128 = kept
                .keysets
                .values()
                .map(|k| k.issued_sats.saturating_sub(k.burned_sats) as u128)
                .sum();
            if owed > 0 {
                out.ran = true;
                out.findings.push(format!(
                    "12(c): the hub had {owed} sats of eHash outstanding when this auditor last \
                     read it, and no longer serves its mint"
                ));
            }
            out.seen = Some(kept.clone());
        }
        if let Some(path) = &cfg.ehash_wallet_file {
            let wallet = hb_miner::ehash::Wallet::load(path)?;
            // A receipt the wallet refused is evidence too, the mint gone or not.
            let has_work = !wallet.redemptions.is_empty()
                || wallet.pending_redeems.iter().any(|p| p.answer.is_some());
            if has_work && wallet.hub_npub.is_none_or(|h| g.keys.contains(&h)) {
                out.ran = true;
                redemption_failures(cfg, src, g, &mut out, &wallet)?;
            }
        }
        return Ok(out);
    }
    out.ran = true;
    let hub = g.keys.current();
    let cap_days = cfg
        .max_ehash_hold_days
        .unwrap_or(DEFAULT_EHASH_HOLD_DAYS)
        .clamp(0.0, MAX_EHASH_HOLD_DAYS);
    let served_hold = (e["hold_days"]
        .as_f64()
        .unwrap_or(0.0)
        .clamp(0.0, MAX_EHASH_HOLD_DAYS)
        * 86_400_000.0)
        .round() as u64;
    let pinned = g.kept.map_or(served_hold, |k| k.hold_ms.min(served_hold));
    if g.kept.is_some_and(|k| served_hold > k.hold_ms) {
        out.notes.push(format!(
            "the hub's eHash hold is {} days, more than the {} days first seen: rule 5 waits \
             the first",
            served_hold as f64 / 86_400_000.0,
            pinned as f64 / 86_400_000.0
        ));
    }
    out.hold_ms = pinned.min((cap_days * 86_400_000.0).round() as u64);
    let mut seen = EhashSeen {
        hold_ms: pinned,
        keysets: BTreeMap::new(),
        miner_issuances: g
            .kept
            .map(|k| k.miner_issuances.clone())
            .unwrap_or_default(),
    };
    let mut keysets: Keysets = HashMap::new();
    let mut mine: Mine = BTreeMap::new();
    let mut parts_regressed = false;
    match cfg.miner_key.as_ref() {
        Some(key) => {
            let mut cur_parts = BTreeMap::new();
            parts_regressed = issuances(
                cfg,
                src,
                g,
                &mut out,
                key,
                &mut keysets,
                &mut mine,
                &mut cur_parts,
            )?;
            if !parts_regressed {
                let entry = seen
                    .miner_issuances
                    .entry(cfg.miner_npub.hex())
                    .or_default();
                for (id, parts) in cur_parts {
                    entry.insert(id, parts);
                }
            }
        }
        None => out.notes.push(
            "the hub mints eHash (mode B), and rule 12 reads the miner's issuances with its key: \
             set [miner] nsec_file. Rules 12(a) and (b) did not run, and rule 5 waits no hold \
             for this miner"
                .into(),
        ),
    }

    // (c) the public lists, the counters and the account.
    let liab = verified(src.hub_get("/ehash/liabilities", None)?, &hub)?;
    let mut totals = Some((0u64, 0u64));
    let mut regressed = parts_regressed;
    let mut ids = HashSet::new();
    for k in liab["keysets"].as_array().cloned().unwrap_or_default() {
        let id = k["id"].as_str().unwrap_or("").to_string();
        if !ids.insert(id.clone()) {
            out.findings.push(format!(
                "12(c): keyset {id} is listed twice in /ehash/liabilities"
            ));
            continue;
        }
        if cashu::check_keyset_id(&id).is_err() {
            out.findings.push(format!(
                "12(c): /ehash/liabilities lists a keyset id {id:?}"
            ));
            continue;
        }
        let (issued, burned) = (
            k["issued_sats"].as_u64().unwrap_or(0),
            k["burned_sats"].as_u64().unwrap_or(0),
        );
        if burned > issued {
            out.findings.push(format!(
                "12(c): keyset {id} burned {burned} sats of the {issued} it issued"
            ));
        }
        totals = totals.and_then(|(i, b)| Some((i.checked_add(issued)?, b.checked_add(burned)?)));
        let keys_hash = k["keys_hash"].as_str().unwrap_or("").to_string();
        if let Some(prev) = g.kept.and_then(|s| s.keysets.get(&id)) {
            if issued < prev.issued_sats || burned < prev.burned_sats || keys_hash != prev.keys_hash
            {
                regressed = true;
                out.findings.push(format!(
                    "12(c): keyset {id} was issued {} and burned {} sats with keys {} when this \
                     auditor last read it; now {issued}, {burned}, {keys_hash}",
                    prev.issued_sats, prev.burned_sats, prev.keys_hash
                ));
            }
        }
        let read = keysets
            .entry(id.clone())
            .or_insert_with(|| keyset_keys(src, &id))
            .clone();
        match read {
            Ok(keys) => {
                if hex::encode(cashu::keys_hash(&keys)) != keys_hash {
                    out.findings.push(format!(
                        "12(c): keyset {id}'s keys_hash is not that of the keys it publishes"
                    ));
                }
            }
            Err(why) => out.findings.push(format!("12(b): {why}")),
        }
        let listed = read_list(src, &hub, &id, "issued", "B_", k["max_issued_seq"].as_i64())?;
        let spent = read_list(src, &hub, &id, "spent", "Y", k["max_spent_seq"].as_i64())?;
        match (&listed, &spent) {
            (Listed::Bad(why), _) => {
                out.findings
                    .push(format!("12(c): keyset {id}'s issued list: {why}"));
            }
            (_, Listed::Bad(why)) => {
                out.findings
                    .push(format!("12(c): keyset {id}'s spent list: {why}"));
            }
            (Listed::Read(li), Listed::Read(sp)) => {
                if li.sum != issued {
                    out.findings.push(format!(
                        "12(c): keyset {id}'s issued list sums to {} sats, its counter says {issued}",
                        li.sum
                    ));
                }
                if sp.sum != burned {
                    out.findings.push(format!(
                        "12(c): keyset {id}'s spent list sums to {} sats, its counter says {burned}",
                        sp.sum
                    ));
                }
                for (b, amt, c, iss) in mine.get(&id).into_iter().flatten() {
                    match li.items.get(b) {
                        Some((a, lc)) if a == amt && lc.as_deref() == Some(c.as_str()) => {}
                        Some((a, _)) => out.findings.push(format!(
                            "12(c): output {} of issuance {iss} is in keyset {id}'s issued list \
                             as {a} sats or with another signature, not the {amt} sats it was \
                             signed for",
                            hex::encode(b)
                        )),
                        None => out.findings.push(format!(
                            "12(c): output {} of issuance {iss} is not in keyset {id}'s issued \
                             list",
                            hex::encode(b)
                        )),
                    }
                }
            }
            _ => out.notes.push(format!(
                "keyset {id}'s lists are longer than {} items: rule 12(c) did not sum them",
                MAX_PAGES * PAGE
            )),
        }
        seen.keysets.insert(
            id,
            KeysetSeen {
                issued_sats: issued,
                burned_sats: burned,
                keys_hash,
            },
        );
    }
    for id in mine.keys().filter(|id| !ids.contains(*id)) {
        out.findings.push(format!(
            "12(c): the miner was issued on keyset {id}, which /ehash/liabilities does not list"
        ));
    }
    if let Some(kept) = g.kept {
        for id in kept.keysets.keys() {
            if !seen.keysets.contains_key(id) {
                regressed = true;
                out.findings
                    .push(format!("12(c): keyset {id}, listed before, is gone"));
            }
        }
    }
    match totals {
        None => out
            .findings
            .push("12(c): the keysets' counters overflow".to_string()),
        Some((issued, burned)) => {
            let balance = liab["ehash_account_balance_sats"]
                .as_i64()
                .unwrap_or(i64::MIN);
            let outstanding = issued as i128 - burned as i128;
            if balance as i128 != outstanding {
                out.findings.push(format!(
                    "12(c): the eHash account holds {balance} sats, and the keysets' issued less \
                     burned is {outstanding}"
                ));
            }
            if liab["total_issued_sats"].as_u64() != Some(issued)
                || liab["total_burned_sats"].as_u64() != Some(burned)
                || liab["outstanding_sats"].as_u64() != Some(issued.saturating_sub(burned))
            {
                out.findings
                    .push("12(c): the totals are not the keysets' sums".to_string());
            }
            let cap = e["max_outstanding_sats"].as_u64().unwrap_or(u64::MAX);
            if outstanding > cap as i128 {
                out.findings.push(format!(
                    "12(c): {outstanding} sats outstanding, past the hub's cap of {cap}"
                ));
            }
        }
    }

    // (d) the miner's redemptions.
    if let Some(path) = &cfg.ehash_wallet_file {
        let wallet = hb_miner::ehash::Wallet::load(path)?;
        if wallet.hub_npub.is_some_and(|h| !g.keys.contains(&h)) {
            out.notes.push(format!(
                "{} is another hub's wallet: rule 12(d) did not read it",
                path.display()
            ));
        } else {
            redemption_failures(cfg, src, g, &mut out, &wallet)?;
        }
    }
    if !regressed {
        out.seen = Some(seen);
    } else {
        out.seen = g.kept.cloned();
    }
    Ok(out)
}
