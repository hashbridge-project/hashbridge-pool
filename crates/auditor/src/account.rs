//! Audit rule 11, account delivery (B#6, amendment 53, TDR 06 step 7), plus
//! Arrangement 2 receipt, summary, and paged pool-share fetching for rules 2
//! and 10.
//!
//! When a miner mines Arrangement 2 (`upstream=<pool_user>`), the hub routes
//! the miner's upstream shares to the miner's own account at the primary pool
//! and issues signed [`AccountReceipt`]s instead of ledger [`Receipt`]s:
//!
//! - **Rule 2:** Every served `AccountReceipt` is decoded, deduplicated by
//!   `share_hash` (within `account_receipts` and against federation and
//!   Arrangement 1 receipts), and verified (BIP-340 signature under the hub's
//!   key or a rotated key, `miner_npub`, valid `local_target`, PoW
//!   `share_hash <= from_compact(local_target)`, clock slack). Verified
//!   `AccountReceipt`s count toward two-sided accepted-share parity.
//! - **Rule 10:** `AccountReceipt`s count in `W_up`, and only the account's
//!   own `account_outages` apply under the daily `max_outage_secs_per_day` cap
//!   (hub Arrangement 1 `upstream_outages` do not apply). Arrangement
//!   mismatches fail Rule 10 on both federation and standalone upstream audits.
//! - **Rule 11 (Account Delivery):**
//!   - **(11a — exact cryptographic & statistical delivery check):**
//!     - Every `AccountReceipt` must have a valid `pool_target` whose difficulty
//!       is within [`MAX_RECEIPT_POOL_LOCAL_RATIO`] (`4,096x`) of `local_target`,
//!       and each UTC day's non-outage work-weighted average ratio
//!       (`var_sum / Σ w_local^2`) must not exceed [`MAX_DAY_POOL_LOCAL_RATIO`]
//!       (`64x`).
//!     - If `meets_pool_target() == Some(true)`, it must carry `sent == true`
//!       and appear in paged `GET /upstream/accounts/:miner/pool_shares` with a
//!       valid verdict, matching `account_id`, and matching `target`.
//!     - If `meets_pool_target() == Some(false)`, it must carry `sent == false`.
//!     - Reverse check: every pool share listed before the receipts read must
//!       have a matching verified `sent == true` `AccountReceipt`.
//!     - Verdict rate bound: non-accepted verdicts (`rejected`, `dropped`,
//!       `unconfirmed`, plus unresolved `pending`/`submitted` on finished days)
//!       must not exceed `5% + 5 * ceil(sqrt(max(1, ceil(5% * N_sent))))`
//!       both over the aggregate retention window and per finished UTC day.
//!     - Two-sided `W_sent` vs `W_acct` consistency on finished days.
//!   - **(11b — two-sided pool statement bound):** When `[miner.account]
//!     pool_days_file` is supplied (`{ "YYYY-MM-DD": <work> | { "work": <u128>,
//!     "shares": <u64> }, ... }` in JSON or TOML, UTC dates), for each finished
//!     UTC day present in the file:
//!     - When `"shares"` is provided (`shares > 0`) and non-outage `W_acct > 0`,
//!       `w_pool_actual = work / shares`: the day's non-outage work-weighted
//!       mean signed pool weight (`var_sum / W_acct`) must lie within
//!       `[w_pool_actual / 4, 4 * w_pool_actual]` (exact integer cross-
//!       multiplication), and both upper and lower `5σ` variance terms derive
//!       strictly from the pool's own `(work, shares)` figure.
//!     - Upper bound: hub-claimed `accepted_pool_work` must not exceed
//!       `pool_work + 5% + 5σ`.
//!     - Lower bound: `pool_work` must not fall below receipted account work
//!       `W_acct(day) - (5% + 5σ)`, and a real day of receipted work cannot pass
//!       with `pool_work == 0` by inflating `pool_target`.
//!     - Bare-work unjudgeable guard: when `"shares"` is omitted and `W_acct > 0`,
//!       if the hub's signed receipts have average pool/local weight ratio `> 4`
//!       (`var_sum > 4 * Σ w_local^2`) AND `5σ >= W_acct / 2`, fail Rule 11(b).

use crate::sources::{SourceError, Sources};
use crate::split::{self, Outage, DAY_MS};
use crate::{day_label, str_u64, verified, AuditConfig, Pages, RECEIPT_CLOCK_SLACK_MS};
use anyhow::{anyhow, bail, Context, Result};
use hub_api::state::PoolVerdict;
use hubledger::account::{pool_account_id, AccountReceipt};
use hubledger::fpps::{self as hf, TermsVersion};
use hubledger::keyrot::HubKeys;
use hubledger::nostr::Event;
use hubledger::outage;
use hubledger::target::{from_compact, meets, share_weight, U256};
use hubledger::util::u128_str;
use hubledger::Key32;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

/// Per-receipt sanity ceiling on `pool_target` difficulty relative to
/// `local_target` difficulty (`t_local / t_pool <= MAX_RECEIPT_POOL_LOCAL_RATIO`).
/// Catches absurd/broken single receipts while tolerating brief startup or
/// reconnect vardiff transients; the daily work-weighted average is bounded
/// much more tightly by [`MAX_DAY_POOL_LOCAL_RATIO`].
pub const MAX_RECEIPT_POOL_LOCAL_RATIO: u64 = 4_096;

/// Maximum work-weighted daily average ratio of `pool_target` difficulty to
/// `local_target` difficulty over non-outage receipts
/// (`var_sum <= MAX_DAY_POOL_LOCAL_RATIO * Σ w_local^2`). Honest hubs floor
/// account job difficulty at `pool_diff / 32`, leaving a 2x safety margin while
/// preventing a cheating hub from sustaining an unreachable `pool_target` to
/// suppress `sent` shares or inflate `5σ` variance bounds.
pub const MAX_DAY_POOL_LOCAL_RATIO: u64 = 64;

/// Outcome of fetching a private Arrangement-2 hub endpoint.
pub(crate) enum EndpointOutcome<T> {
    Ok(T),
    NotFound(String),
    AuthDenied(String),
}

impl<T> EndpointOutcome<T> {
    pub fn as_ok(&self) -> Option<&T> {
        match self {
            EndpointOutcome::Ok(v) => Some(v),
            _ => None,
        }
    }

    pub fn failure_message(&self, endpoint: &str) -> Option<String> {
        match self {
            EndpointOutcome::Ok(_) => None,
            EndpointOutcome::NotFound(m) => {
                Some(format!("{endpoint} returned 404 Not Found ({m})"))
            }
            EndpointOutcome::AuthDenied(m) => Some(format!(
                "{endpoint} refused authenticated miner request ({m})"
            )),
        }
    }
}

/// Primary pool history from `/hub` and `/upstream/terms` (`L2`), so renaming
/// or replacing the primary pool in a newer terms version does not break
/// historical `AccountReceipt`s.
#[derive(Debug, Clone, Default)]
pub(crate) struct PrimaryPools {
    pub current: Option<String>,
    /// Verified terms versions (sorted by `effective_ms` ascending).
    pub terms: Vec<TermsVersion>,
}

impl PrimaryPools {
    /// Expected primary pool name in force at `unix_ms`.
    pub fn pool_at(&self, unix_ms: u64) -> Option<&str> {
        let from_terms = self
            .terms
            .iter()
            .rfind(|v| v.effective_ms() <= unix_ms)
            .and_then(|v| v.terms.pools.first())
            .map(|p| p.name.as_str())
            .filter(|s| !s.is_empty());
        from_terms.or(self.current.as_deref())
    }

    /// Expected `(account_id, pool_name)` for `pool_user` at `unix_ms`.
    pub fn expected_aid_at(&self, unix_ms: u64, pool_user: &str) -> Option<(Key32, &str)> {
        self.pool_at(unix_ms)
            .map(|p| (pool_account_id(p, pool_user), p))
    }

    /// Every `account_id` that `pool_user` could legitimately have had across
    /// the current `/hub` primary pool and every verified terms version.
    pub fn all_aids(&self, pool_user: &str) -> HashSet<Key32> {
        let mut set = HashSet::new();
        if let Some(p) = self.current.as_deref() {
            set.insert(pool_account_id(p, pool_user));
        }
        for v in &self.terms {
            if let Some(p) = v.terms.pools.first().filter(|p| !p.name.is_empty()) {
                set.insert(pool_account_id(&p.name, pool_user));
            }
        }
        set
    }

    pub fn current_aid(&self, pool_user: &str) -> Option<Key32> {
        self.current
            .as_deref()
            .map(|p| pool_account_id(p, pool_user))
    }
}

/// Fetch `/hub`'s current primary pool name together with any verified
/// `/upstream/terms` history (`L2`).
pub(crate) fn fetch_primary_pools(
    cfg: &AuditConfig,
    keys: &HubKeys,
    src: &dyn Sources,
    info: &Value,
) -> Result<PrimaryPools> {
    let current = primary_pool_name(info);
    let terms = match src.hub_get("/upstream/terms", None) {
        Ok(env) => {
            let body = verified(env, &cfg.hub_npub)?;
            let events: Vec<Event> = body["terms"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|t| serde_json::from_value(t["event"].clone()).ok())
                .collect();
            let (dated, _) = crate::dated_terms(&events);
            let mut vs = hf::check_terms_chain_on(&keys.all(), dated, &cfg.chain).0;
            vs.sort_by_key(|v| (v.effective_ms(), v.terms.seq));
            vs
        }
        Err(SourceError::NotFound(_)) => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    Ok(PrimaryPools { current, terms })
}

/// Verified `AccountReceipt`s fetched from `GET /upstream/accounts/:miner/receipts`.
#[derive(Default)]
pub(crate) struct FetchedAccounts {
    pub receipts: Vec<(u64, AccountReceipt)>,
    pub read_ms: u64,
    pub refused: Vec<String>,
}

/// One pool-target share listed in `GET /upstream/accounts/:miner/pool_shares`.
#[derive(Debug, Clone)]
pub(crate) struct ListedPoolShare {
    pub account_id: Key32,
    pub target: u32,
    pub verdict: PoolVerdict,
    pub created_ms: u64,
}

/// Per-day hub summary for one `(day, account_id)` from `GET /upstream/accounts/:miner`.
#[derive(Debug, Clone, Default)]
pub(crate) struct HubAccountDay {
    pub claimed_accepted_work: u128,
    pub claimed_accepted_shares: u64,
}

/// Parsed response of lightweight `GET /upstream/accounts/:miner?from=...`.
#[derive(Debug, Clone, Default)]
pub(crate) struct AccountSummary {
    pub days: BTreeMap<(u64, Key32), HubAccountDay>,
    pub outages: Vec<(Key32, Outage)>,
    pub bad_rows: Vec<String>,
}

/// Parsed paged response of `GET /upstream/accounts/:miner/pool_shares?after=...`.
#[derive(Debug, Clone, Default)]
pub(crate) struct AccountPoolShares {
    pub shares: HashMap<Key32, ListedPoolShare>,
    /// `(accepted_work, accepted_count)` summed from the listed shares per `(day, account_id)`.
    pub accepted_by_day: BTreeMap<(u64, Key32), (u128, u64)>,
    pub bad_rows: Vec<String>,
}

/// One finished day checked under Rule 11(b).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountDayCheck {
    pub day: u64,
    #[serde(with = "u128_str")]
    pub hub_accepted_work: u128,
    pub hub_accepted_shares: u64,
    #[serde(default, with = "u128_str")]
    pub receipted_work: u128,
    #[serde(with = "u128_str")]
    pub pool_accepted_work: u128,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_accepted_shares: Option<u64>,
    pub fails: bool,
}

/// What Rule 11 checked, for [`crate::Report`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountReport {
    /// Expected `account_id` (`pool_account_id(primary_pool, pool_user)`), if known.
    pub account_id: Option<Key32>,
    /// Primary pool name used to derive `account_id`.
    pub pool: Option<String>,
    /// Verified `AccountReceipt`s checked under Rule 11(a).
    pub receipts_checked: usize,
    /// Pool-target `AccountReceipt`s verified present in `/upstream/accounts/:miner/pool_shares`.
    pub pool_shares_checked: usize,
    /// Finished days compared against `pool_days_file` under Rule 11(b).
    pub days_checked: Vec<AccountDayCheck>,
    pub pool_statement_checked: bool,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Result of running Rule 11.
pub(crate) struct Checked {
    pub failures: Vec<String>,
    pub judged: bool,
    pub report: AccountReport,
}

/// Verify a single `AccountReceipt` row from `/upstream/accounts/:miner/receipts`.
fn served_account_receipt(
    cfg: &AuditConfig,
    keys: &HubKeys,
    row: &Value,
    served_ms: u64,
) -> Result<AccountReceipt, String> {
    let bytes = hex::decode(row["hex"].as_str().unwrap_or("")).unwrap_or_default();
    let ar = AccountReceipt::from_bytes(&bytes).map_err(|e| format!("does not decode: {e}"))?;
    if !ar.verify() || !keys.contains(&ar.hub_npub) || ar.miner_npub != cfg.miner_npub {
        return Err("has a bad signature or wrong keys".into());
    }
    if !keys.key_valid_at_ms(&ar.hub_npub, ar.unix_ms) {
        return Err(format!(
            "is signed by retired hub key {} after key rotation",
            ar.hub_npub.short()
        ));
    }
    if ar.share_weight().is_none() {
        return Err(format!("has invalid local_target {:08x}", ar.local_target));
    }
    if !meets(&ar.share_hash.0, from_compact(ar.local_target)) {
        return Err(format!(
            "share {} does not meet local_target {:08x}",
            ar.share_hash.short(),
            ar.local_target
        ));
    }
    let latest = served_ms
        .min(cfg.clock.now_ms())
        .saturating_add(RECEIPT_CLOCK_SLACK_MS);
    if ar.unix_ms > latest {
        return Err(format!(
            "is dated {} ({} ms), more than a day past the hub's answer serving it or this \
             auditor's clock",
            day_label(ar.unix_ms / DAY_MS),
            ar.unix_ms
        ));
    }
    Ok(ar)
}

/// Page, deduplicate (`H2`), and verify all `AccountReceipt`s for `cfg.miner_npub`.
pub(crate) fn fetch_receipts(
    cfg: &AuditConfig,
    keys: &HubKeys,
    src: &dyn Sources,
) -> Result<EndpointOutcome<FetchedAccounts>> {
    let hub = &cfg.hub_npub;
    let npub_hex = cfg.miner_npub.hex();
    let hub_hex = hub.hex();
    let mut out = FetchedAccounts::default();
    let mut seen_hashes: HashSet<Key32> = HashSet::new();
    let mut max_key_idx: usize = 0;
    let mut after = 0u64;
    let mut pages = Pages::new("/upstream/accounts/receipts");
    loop {
        let path = format!(
            "/upstream/accounts/{npub_hex}/receipts?after={after}&limit=1000&hub={hub_hex}"
        );
        let env = match src.hub_get(&path, cfg.miner_key.as_ref()) {
            Ok(env) => env,
            Err(SourceError::NotFound(m)) if after == 0 => return Ok(EndpointOutcome::NotFound(m)),
            Err(SourceError::Auth(m)) if after == 0 => {
                if cfg.account.is_none() && cfg.miner_key.is_none() {
                    return Ok(EndpointOutcome::NotFound(m));
                }
                if cfg.account.is_some() && cfg.miner_key.is_some() {
                    return Ok(EndpointOutcome::AuthDenied(m));
                }
                return Err(SourceError::Auth(m).into());
            }
            Err(e) => return Err(e.into()),
        };
        out.read_ms = env.signed_at_ms;
        let body = verified(env, hub)?;
        let page = body["receipts"].as_array().cloned().unwrap_or_default();
        for r in &page {
            let seq = r["seq"].as_u64().unwrap_or(0);
            match served_account_receipt(cfg, keys, r, out.read_ms) {
                Ok(ar) => {
                    let key_idx = keys.key_index(&ar.hub_npub).unwrap_or(0);
                    if key_idx < max_key_idx {
                        out.refused.push(format!(
                            "account receipt seq {seq} is signed by retired hub key {} after a \
                             newer hub key was already active",
                            ar.hub_npub.short()
                        ));
                    } else if !seen_hashes.insert(ar.share_hash) {
                        out.refused.push(format!(
                            "account receipt seq {seq} duplicates share_hash {}",
                            ar.share_hash.short()
                        ));
                    } else {
                        max_key_idx = key_idx;
                        out.receipts.push((seq, ar));
                    }
                }
                Err(why) => out.refused.push(format!("account receipt seq {seq} {why}")),
            }
        }
        match pages.next(page.len(), body["next"].as_u64())? {
            Some(next) => after = next,
            None => return Ok(EndpointOutcome::Ok(out)),
        }
    }
}

/// Fetch and parse lightweight `GET /upstream/accounts/:miner?from=<from_ms>`.
pub(crate) fn fetch_summary(
    cfg: &AuditConfig,
    src: &dyn Sources,
    from_ms: u64,
) -> Result<EndpointOutcome<AccountSummary>> {
    let hub = &cfg.hub_npub;
    let path = format!(
        "/upstream/accounts/{}?from={from_ms}&hub={}",
        cfg.miner_npub.hex(),
        hub.hex()
    );
    let env = match src.hub_get(&path, cfg.miner_key.as_ref()) {
        Ok(env) => env,
        Err(SourceError::NotFound(m)) => return Ok(EndpointOutcome::NotFound(m)),
        Err(SourceError::Auth(m)) => {
            if cfg.account.is_none() && cfg.miner_key.is_none() {
                return Ok(EndpointOutcome::NotFound(m));
            }
            if cfg.account.is_some() && cfg.miner_key.is_some() {
                return Ok(EndpointOutcome::AuthDenied(m));
            }
            return Err(SourceError::Auth(m).into());
        }
        Err(e) => return Err(e.into()),
    };
    let body = verified(env, hub)?;
    let mut out = AccountSummary::default();

    for d in body["days"].as_array().into_iter().flatten() {
        let day = d["day"].as_u64().unwrap_or(0);
        let Some(aid) = d["account_id"]
            .as_str()
            .and_then(|s| Key32::from_hex(s).ok())
        else {
            out.bad_rows
                .push(format!("day {day} has invalid or missing account_id"));
            continue;
        };
        let claimed_accepted_work = parse_u128_json(&d["accepted_pool_work"]).unwrap_or(0);
        let claimed_accepted_shares = str_u64(d, "accepted_pool_shares");
        // L6: refuse duplicate (day, account_id) rows instead of silently keeping the first.
        if out
            .days
            .insert(
                (day, aid),
                HubAccountDay {
                    claimed_accepted_work,
                    claimed_accepted_shares,
                },
            )
            .is_some()
        {
            out.bad_rows.push(format!(
                "{} (account {}): duplicate day entry in /upstream/accounts",
                day_label(day),
                aid.short()
            ));
        }
    }

    for o in body["outages"].as_array().into_iter().flatten() {
        let Some(aid) = o["account_id"]
            .as_str()
            .and_then(|s| Key32::from_hex(s).ok())
        else {
            continue;
        };
        out.outages.push((
            aid,
            Outage {
                start_ms: str_u64(o, "start_ms"),
                end_ms: o["end_ms"].as_u64(),
                reason: o["reason"].as_str().unwrap_or("").to_string(),
            },
        ));
    }

    Ok(EndpointOutcome::Ok(out))
}

/// Page `GET /upstream/accounts/:miner/pool_shares?after=&from=&limit=1000` (`M1`).
pub(crate) fn fetch_pool_shares(
    cfg: &AuditConfig,
    src: &dyn Sources,
    from_ms: u64,
) -> Result<EndpointOutcome<AccountPoolShares>> {
    let hub = &cfg.hub_npub;
    let npub_hex = cfg.miner_npub.hex();
    let hub_hex = hub.hex();
    let mut out = AccountPoolShares::default();
    let mut after = 0u64;
    let mut pages = Pages::new("/upstream/accounts/pool_shares");
    loop {
        let path = format!(
            "/upstream/accounts/{npub_hex}/pool_shares?after={after}&from={from_ms}&limit=1000&hub={hub_hex}"
        );
        let env = match src.hub_get(&path, cfg.miner_key.as_ref()) {
            Ok(env) => env,
            Err(SourceError::NotFound(m)) if after == 0 => return Ok(EndpointOutcome::NotFound(m)),
            Err(SourceError::Auth(m)) if after == 0 => {
                if cfg.account.is_none() && cfg.miner_key.is_none() {
                    return Ok(EndpointOutcome::NotFound(m));
                }
                if cfg.account.is_some() && cfg.miner_key.is_some() {
                    return Ok(EndpointOutcome::AuthDenied(m));
                }
                return Err(SourceError::Auth(m).into());
            }
            Err(e) => return Err(e.into()),
        };
        let body = verified(env, hub)?;
        let page = body["shares"].as_array().cloned().unwrap_or_default();
        for sh in &page {
            let Some(share_hash) = sh["share_hash"]
                .as_str()
                .and_then(|s| Key32::from_hex(s).ok())
            else {
                out.bad_rows
                    .push("pool share row has missing or invalid share_hash".into());
                continue;
            };
            let Some(aid) = sh["account_id"]
                .as_str()
                .and_then(|s| Key32::from_hex(s).ok())
            else {
                out.bad_rows.push(format!(
                    "pool share {} has missing or invalid account_id",
                    share_hash.short()
                ));
                continue;
            };
            let target = sh["target"].as_u64().unwrap_or(0) as u32;
            let Some(verdict) = sh["verdict"].as_str().and_then(PoolVerdict::parse) else {
                out.bad_rows.push(format!(
                    "pool share {} has missing or invalid verdict",
                    share_hash.short()
                ));
                continue;
            };
            let created_ms = str_u64(sh, "created_ms");
            let day = created_ms / DAY_MS;
            if out
                .shares
                .insert(
                    share_hash,
                    ListedPoolShare {
                        account_id: aid,
                        target,
                        verdict,
                        created_ms,
                    },
                )
                .is_some()
            {
                out.bad_rows.push(format!(
                    "pool share {} listed more than once in /pool_shares",
                    share_hash.short()
                ));
                continue;
            }
            if verdict == PoolVerdict::Accepted {
                let acc = out.accepted_by_day.entry((day, aid)).or_default();
                acc.0 = acc.0.saturating_add(u128::from(share_weight(target)));
                acc.1 = acc.1.saturating_add(1);
            }
        }
        match pages.next(page.len(), body["next"].as_u64())? {
            Some(next) => after = next,
            None => return Ok(EndpointOutcome::Ok(out)),
        }
    }
}

fn parse_u128_json(v: &Value) -> Option<u128> {
    if let Some(n) = v.as_u64() {
        return Some(u128::from(n));
    }
    v.as_str().and_then(|s| s.parse::<u128>().ok())
}

/// Primary pool name from `/hub`: prefers `upstream.pools[0].name` (the
/// canonical `PoolCfg.name` used by `pool_account_id`), falling back to
/// `upstream_pool` / `upstream.pool` (host part without `:port` for legacy/mock
/// responses that omit `upstream.pools`).
pub(crate) fn primary_pool_name(info: &Value) -> Option<String> {
    if let Some(name) = info["upstream"]["pools"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|p| p["name"].as_str())
        .filter(|s| !s.is_empty())
    {
        return Some(name.to_string());
    }
    info["upstream_pool"]
        .as_str()
        .or_else(|| info["upstream"]["pool"].as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.rsplit_once(':').map_or(s, |(h, _)| h).to_string())
}

/// Parse `"YYYY-MM-DD"` to UTC day number since Unix epoch (`1970-01-01 == 0`).
/// Pure deterministic integer math (Howard Hinnant's civil-from-days inverse).
pub fn parse_date_day(s: &str) -> Result<u64> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        bail!("expected YYYY-MM-DD date, got {s:?}");
    }
    let y: i64 = parts[0]
        .parse()
        .map_err(|_| anyhow!("invalid year in {s:?}"))?;
    let m: u32 = parts[1]
        .parse()
        .map_err(|_| anyhow!("invalid month in {s:?}"))?;
    let d: u32 = parts[2]
        .parse()
        .map_err(|_| anyhow!("invalid day in {s:?}"))?;
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) {
        bail!("date out of range: {s:?}");
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => unreachable!(),
    };
    if d < 1 || d > max_d {
        bail!("day out of range in {s:?}");
    }
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * m_adj + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days).map_err(|_| anyhow!("date precedes 1970-01-01: {s:?}"))
}

/// One UTC day entry in `[miner.account] pool_days_file`: either a bare work
/// figure (`u128`, backwards-compatible) or `{ "work": <u128>, "shares": <u64> }`
/// anchoring Rule 11(b) share weight and variance directly to the pool statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolDayStatement {
    pub work: u128,
    pub shares: Option<u64>,
}

fn de_u128_any<'de, D>(de: D) -> std::result::Result<u128, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct V;
    impl serde::de::Visitor<'_> for V {
        type Value = u128;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a non-negative integer or decimal string")
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<u128, E> {
            Ok(u128::from(v))
        }
        fn visit_u128<E: serde::de::Error>(self, v: u128) -> std::result::Result<u128, E> {
            Ok(v)
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<u128, E> {
            u128::try_from(v).map_err(|_| E::custom("negative integer not allowed"))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<u128, E> {
            v.parse::<u128>().map_err(E::custom)
        }
    }
    de.deserialize_any(V)
}

fn de_u64_any<'de, D>(de: D) -> std::result::Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct V;
    impl serde::de::Visitor<'_> for V {
        type Value = u64;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a non-negative 64-bit integer or decimal string")
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<u64, E> {
            Ok(v)
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<u64, E> {
            u64::try_from(v).map_err(|_| E::custom("negative integer not allowed"))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<u64, E> {
            v.parse::<u64>().map_err(E::custom)
        }
    }
    de.deserialize_any(V)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolDayObject {
    #[serde(deserialize_with = "de_u128_any")]
    work: u128,
    #[serde(deserialize_with = "de_u64_any")]
    shares: u64,
}

impl<'de> Deserialize<'de> for PoolDayStatement {
    fn deserialize<D>(de: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = PoolDayStatement;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(
                    "a non-negative work integer/string or an object {\"work\": ..., \"shares\": ...}",
                )
            }
            fn visit_u64<E: serde::de::Error>(
                self,
                v: u64,
            ) -> std::result::Result<PoolDayStatement, E> {
                Ok(PoolDayStatement {
                    work: u128::from(v),
                    shares: None,
                })
            }
            fn visit_u128<E: serde::de::Error>(
                self,
                v: u128,
            ) -> std::result::Result<PoolDayStatement, E> {
                Ok(PoolDayStatement {
                    work: v,
                    shares: None,
                })
            }
            fn visit_i64<E: serde::de::Error>(
                self,
                v: i64,
            ) -> std::result::Result<PoolDayStatement, E> {
                let work =
                    u128::try_from(v).map_err(|_| E::custom("negative integer not allowed"))?;
                Ok(PoolDayStatement { work, shares: None })
            }
            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<PoolDayStatement, E> {
                let work = v.parse::<u128>().map_err(E::custom)?;
                Ok(PoolDayStatement { work, shares: None })
            }
            fn visit_map<A>(self, map: A) -> std::result::Result<PoolDayStatement, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let obj =
                    PoolDayObject::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                if obj.work > 0 && obj.shares == 0 {
                    return Err(serde::de::Error::custom(
                        "invalid pool statement: work > 0 with shares == 0",
                    ));
                }
                if obj.work == 0 && obj.shares > 0 {
                    return Err(serde::de::Error::custom(
                        "invalid pool statement: work == 0 with shares > 0",
                    ));
                }
                Ok(PoolDayStatement {
                    work: obj.work,
                    shares: Some(obj.shares),
                })
            }
        }
        de.deserialize_any(V)
    }
}

/// Parse a `pool_days_file` string (JSON or TOML) mapping UTC `"YYYY-MM-DD"` to
/// either bare accepted pool work (`u128`, integer or decimal string) or
/// `{ "work": <u128>, "shares": <u64> }`.
pub fn parse_pool_days_str(text: &str) -> Result<BTreeMap<u64, PoolDayStatement>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(BTreeMap::new());
    }
    let raw: BTreeMap<String, PoolDayStatement> = if trimmed.starts_with('{') {
        serde_json::from_str(trimmed).context(
            "pool_days_file: invalid JSON object of \"YYYY-MM-DD\": <work> | {\"work\", \"shares\"}",
        )?
    } else {
        toml::from_str(trimmed).context(
            "pool_days_file: invalid TOML table of \"YYYY-MM-DD\" = <work> | { work = ..., shares = ... }",
        )?
    };
    let mut out = BTreeMap::new();
    for (k, stmt) in raw {
        let day = parse_date_day(&k)?;
        out.insert(day, stmt);
    }
    Ok(out)
}

/// Read and parse a `pool_days_file` from disk.
pub fn read_pool_days_file(path: &Path) -> Result<BTreeMap<u64, PoolDayStatement>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading pool_days_file {}", path.display()))?;
    parse_pool_days_str(&text).with_context(|| format!("parsing pool_days_file {}", path.display()))
}

/// Exact integer `ceil(sqrt(n))` for `u128`.
fn ceil_isqrt(n: u128) -> u128 {
    if n <= 1 {
        return n;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let next = (x + n / x) / 2;
        if next >= x {
            break;
        }
        x = next;
    }
    if x.saturating_mul(x) < n {
        x + 1
    } else {
        x
    }
}

/// Exact integer `ceil(sqrt(n))` for `U256` (zero floats, cannot overflow).
fn ceil_isqrt_u256(n: U256) -> U256 {
    if n <= U256::one() {
        return n;
    }
    let bits = n.bits();
    let mut x = U256::one() << bits.div_ceil(2);
    loop {
        let q = n / x;
        // Compute (x + q) / 2 without overflowing U256:
        let next = (x >> 1) + (q >> 1) + ((x & q) & U256::one());
        if next >= x {
            break;
        }
        x = next;
    }
    if x.checked_mul(x).is_some_and(|sq| sq < n) {
        x + U256::one()
    } else {
        x
    }
}

/// Exact `ceil((a * b) / d)` in `U256` (`d > 0`, cannot overflow since
/// `a, b <= u128::MAX` gives `a * b < 2^256 - 2^129 + 1`).
fn ceil_mul_div_u256(a: u128, b: u128, d: u64) -> U256 {
    debug_assert!(d > 0);
    let num = U256::from(a) * U256::from(b);
    let den = U256::from(d);
    let q = num / den;
    let r = num % den;
    if r.is_zero() {
        q
    } else {
        q + U256::one()
    }
}

/// Rule 11(a) verdict rate bound (`H1`, `N2`): true when non-accepted pool shares
/// (`n_bad`) exceed `5% + 5 * ceil(sqrt(max(1, ceil(5% * n_sent))))`.
/// Pure integer math; allows transient rejects on tiny runs while catching
/// systematic withholding labelled `rejected`/`dropped`/`unconfirmed`.
pub fn exceeds_verdict_bound(n_bad: u64, n_sent: u64) -> bool {
    if n_sent == 0 || n_bad == 0 {
        return false;
    }
    let five_pct = u128::from(n_sent) / 20;
    let mu = (u128::from(n_sent) * 5).div_ceil(100).max(1);
    let five_sigma = 5u128.saturating_mul(ceil_isqrt(mu));
    u128::from(n_bad) > five_pct.saturating_add(five_sigma)
}

/// Rule 11(b) upper bound: true when `hub_work` exceeds `pool_work` by more
/// than `5% + 5σ`. When `pool_shares` (`> 0`) is supplied by the pool
/// statement, `5σ` is computed strictly from the pool's own `(pool_work,
/// pool_shares)` figure (`var = ceil(pool_work^2 / pool_shares)`), independent
/// of hub-claimed share counts or targets. Pure `U256` integer arithmetic.
pub fn exceeds_pool_bound(
    hub_work: u128,
    accepted_share_count: u64,
    pool_work: u128,
    pool_shares: Option<u64>,
) -> bool {
    if hub_work <= pool_work {
        return false;
    }
    let excess = U256::from(hub_work - pool_work);
    let five_pct = (U256::from(pool_work) * U256::from(5u64)) / U256::from(100u64);
    let five_sigma = match pool_shares {
        Some(ps) if ps > 0 => {
            let pool_var = ceil_mul_div_u256(pool_work, pool_work, ps);
            U256::from(5u64) * ceil_isqrt_u256(pool_var)
        }
        _ => {
            let n = u128::from(accepted_share_count);
            let avg_weight = if n > 0 { hub_work / n } else { 0 };
            U256::from(5u64) * U256::from(ceil_isqrt(n)) * U256::from(avg_weight)
        }
    };
    excess > five_pct + five_sigma
}

/// Rule 11(a) work-weighted daily `pool_target` / `local_target` ratio cap
/// (`S1`): true when `var_sum > MAX_DAY_POOL_LOCAL_RATIO * Σ w_local^2` over
/// non-outage receipts on a day with `receipted_work > 0`. Exact integer math.
pub fn day_ratio_exceeds_cap(receipted_work: u128, var_sum: U256, local_sq_sum: U256) -> bool {
    if receipted_work == 0 {
        return false;
    }
    var_sum.full_mul(U256::one()) > local_sq_sum.full_mul(U256::from(MAX_DAY_POOL_LOCAL_RATIO))
}

/// Rule 11(b) work-weighted pool target weight check (`S1` + `S4`):
/// compares the day's non-outage work-weighted mean signed pool weight
/// (`var_sum / W_acct`) against the pool statement's average share weight
/// (`pool_work / pool_shares`) within `[1/4, 4x]` using exact `U512`
/// cross-multiplication: fails if `4 * var_sum * shares < W_acct * work` or
/// `var_sum * shares > 4 * W_acct * work`. Zero floats, zero overflow.
pub fn weighted_pool_weight_outside_4x(
    receipted_work: u128,
    var_sum: U256,
    pool_work: u128,
    pool_shares: u64,
) -> bool {
    if receipted_work == 0 || pool_shares == 0 {
        return false;
    }
    let lhs = var_sum.full_mul(U256::from(pool_shares));
    let rhs = U256::from(receipted_work).full_mul(U256::from(pool_work));
    (lhs << 2) < rhs || lhs > (rhs << 2)
}

/// Rule 11(b) bare-work unjudgeable guard (`R1`): when `pool_days_file`
/// provides only bare `work` (no `shares`) on a finished day with
/// `receipted_work > 0`, refuse to pass a day where the hub's signed
/// `pool_target` ratio is inflated (`var_sum > 4 * Σ w_local^2`) AND `5σ`
/// swamps half of `receipted_work` (`2 * 5σ >= W_acct`), leaving the statement
/// with no statistical power against partial delivery.
pub fn bare_statement_unjudgeable(receipted_work: u128, var_sum: U256, local_sq_sum: U256) -> bool {
    if receipted_work == 0 {
        return false;
    }
    let ratio_high = var_sum > local_sq_sum.saturating_mul(U256::from(4u64));
    let five_sigma = U256::from(5u64) * ceil_isqrt_u256(var_sum);
    let slack_swamps = five_sigma.saturating_mul(U256::from(2u64)) >= U256::from(receipted_work);
    ratio_high && slack_swamps
}

/// Rule 11(b) lower bound (`H1`): true when `pool_work` falls below receipted
/// account work `receipted_work` by more than `5% + 5 * ceil_isqrt(variance_sum)`,
/// where `variance_sum = Σ w_local * w_pool`, OR when `pool_work == 0` on a real
/// day of receipted work where `pool_target` was set so hard that `5σ` swamped
/// `receipted_work`. Pure `U256` integer arithmetic.
pub fn below_receipted_bound(
    receipted_work: u128,
    variance_sum: U256,
    day_receipts: u64,
    expected_sent_milli: U256,
    pool_work: u128,
) -> bool {
    if receipted_work == 0 {
        return false;
    }
    let w_acct = U256::from(receipted_work);
    let p_work = U256::from(pool_work);
    let five_pct = (w_acct * U256::from(5u64)) / U256::from(100u64);
    let five_sigma = U256::from(5u64) * ceil_isqrt_u256(variance_sum);
    let slack = five_pct + five_sigma;
    if p_work + slack < w_acct {
        return true;
    }
    if pool_work == 0
        && (expected_sent_milli >= U256::from(15_000u64) || (day_receipts >= 50 && slack >= w_acct))
    {
        return true;
    }
    false
}

/// Two-sided consistency between observed `W_sent` (`sent = 1` pool work) and
/// receipted `W_acct` (`local_target` work) on a finished UTC day (`H1`).
fn sent_work_inconsistent(
    receipted_work: u128,
    sent_work: u128,
    variance_sum: U256,
    n_sent: u64,
    expected_sent_milli: U256,
) -> bool {
    if receipted_work == 0 {
        return sent_work > 0;
    }
    let w_acct = U256::from(receipted_work);
    let w_sent = U256::from(sent_work);
    let diff = if w_sent > w_acct {
        w_sent - w_acct
    } else {
        w_acct - w_sent
    };
    let five_pct = (w_acct * U256::from(5u64)) / U256::from(100u64);
    let five_sigma = U256::from(5u64) * ceil_isqrt_u256(variance_sum);
    if diff > five_pct + five_sigma {
        return true;
    }
    n_sent == 0 && expected_sent_milli >= U256::from(15_000u64)
}

#[derive(Default)]
struct DayReceiptStats {
    w_acct: u128,
    w_sent: u128,
    var_sum: U256,
    local_sq_sum: U256,
    expected_sent_milli: U256,
    n_receipts: u64,
    n_sent: u64,
}

/// Run Rule 11 (11a exact & statistical delivery + 11b two-sided pool statement check).
#[allow(clippy::too_many_arguments)]
pub(crate) fn check(
    cfg: &AuditConfig,
    pool_user: &str,
    primary_pools: &PrimaryPools,
    acct_receipts: &[(u64, AccountReceipt)],
    acct_read_ms: Option<u64>,
    receipts_err: Option<String>,
    summary_outcome: &EndpointOutcome<AccountSummary>,
    pool_shares_outcome: &EndpointOutcome<AccountPoolShares>,
    from_ms: u64,
) -> Result<Checked> {
    let current_aid = primary_pools.current_aid(pool_user);
    let all_aids = primary_pools.all_aids(pool_user);
    let mut report = AccountReport {
        account_id: current_aid,
        pool: primary_pools.current.clone(),
        ..Default::default()
    };
    let mut failures = Vec::new();
    let mut judged = false;

    // M6: when the miner declares `[miner] account`, a 404 or authenticated
    // 401/403 on any account endpoint is a hub fault (Rule 11 fails), NEVER N/A.
    if let Some(msg) = receipts_err {
        failures.push(format!(
            "miner declared pool account {pool_user:?}, but {msg}"
        ));
        judged = true;
    }
    if let Some(msg) =
        summary_outcome.failure_message(&format!("/upstream/accounts/{}", cfg.miner_npub.hex()))
    {
        failures.push(format!(
            "miner declared pool account {pool_user:?}, but {msg}"
        ));
        judged = true;
    }
    if let Some(msg) = pool_shares_outcome.failure_message(&format!(
        "/upstream/accounts/{}/pool_shares",
        cfg.miner_npub.hex()
    )) {
        failures.push(format!(
            "miner declared pool account {pool_user:?}, but {msg}"
        ));
        judged = true;
    }

    let (Some(summary), Some(pool_shares)) = (summary_outcome.as_ok(), pool_shares_outcome.as_ok())
    else {
        return Ok(Checked {
            failures,
            judged,
            report,
        });
    };

    for bad in &summary.bad_rows {
        failures.push(format!("/upstream/accounts: {bad}"));
        judged = true;
    }
    for bad in &pool_shares.bad_rows {
        failures.push(format!("/upstream/accounts/pool_shares: {bad}"));
        judged = true;
    }

    // Verify per-day summary totals match the paged listed accepted shares
    // (prevents inflating accepted_pool_work without listing shares).
    let mut all_day_keys: HashSet<(u64, Key32)> = summary.days.keys().copied().collect();
    all_day_keys.extend(pool_shares.accepted_by_day.keys().copied());
    for (day, aid) in all_day_keys {
        let (claimed_w, claimed_n) = summary.days.get(&(day, aid)).map_or((0, 0), |d| {
            (d.claimed_accepted_work, d.claimed_accepted_shares)
        });
        let (listed_w, listed_n) = pool_shares
            .accepted_by_day
            .get(&(day, aid))
            .copied()
            .unwrap_or((0, 0));
        if claimed_w != listed_w || claimed_n != listed_n {
            failures.push(format!(
                "{} (account {}): summary claims accepted_pool_work={claimed_w} ({claimed_n} shares), \
                 but paged /pool_shares accepted rows sum to {listed_w} ({listed_n} shares)",
                day_label(day),
                aid.short(),
            ));
            judged = true;
        }
    }

    let now_ms = cfg.clock.now_ms();
    let today = now_ms / DAY_MS;

    // Capped account outages (ONLY this account's outages, M2) for W_acct(day).
    let acct_outages: Vec<Outage> = summary
        .outages
        .iter()
        .filter(|(aid, _)| all_aids.is_empty() || all_aids.contains(aid))
        .map(|(_, o)| o.clone())
        .collect();
    let cap_secs = cfg
        .max_outage_secs_per_day
        .unwrap_or(outage::MAX_OUTAGE_SECS_PER_DAY);
    let newest_ms = acct_receipts
        .iter()
        .map(|(_, r)| r.unix_ms)
        .max()
        .unwrap_or(0);
    let (left_out, _) = split::spans(
        &acct_outages,
        cap_secs,
        now_ms.max(newest_ms).saturating_add(1),
    );

    // ---- Rule 11(a): exact cryptographic & statistical delivery check ----
    let mut sent_receipt_hashes: HashSet<Key32> = HashSet::new();
    let mut n_sent_verdict = 0u64;
    let mut n_bad_verdict = 0u64;
    let mut day_verdicts: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    let mut day_stats: BTreeMap<u64, DayReceiptStats> = BTreeMap::new();

    for &(seq, ref ar) in acct_receipts {
        judged = true;
        report.receipts_checked += 1;

        let expected = primary_pools.expected_aid_at(ar.unix_ms, pool_user);
        let aid_ok = match expected {
            Some((exp, pool_name)) => {
                if ar.account_id != exp {
                    failures.push(format!(
                        "account receipt seq {seq} (share {}) names account {}, expected {} ({pool_name}/{pool_user})",
                        ar.share_hash.short(),
                        ar.account_id.short(),
                        exp.short(),
                    ));
                    false
                } else {
                    true
                }
            }
            None => true,
        };

        let meets_opt = ar.meets_pool_target();
        let mut pool_target_sane = false;
        match meets_opt {
            None => {
                failures.push(format!(
                    "account receipt seq {seq} (share {}) has invalid pool_target {:08x}",
                    ar.share_hash.short(),
                    ar.pool_target
                ));
            }
            Some(meets_pool) => {
                // H1 + S1: reject absurd single-receipt pool_target (> MAX_RECEIPT_POOL_LOCAL_RATIO x
                // harder than local_target); the work-weighted daily average is capped tightly at
                // MAX_DAY_POOL_LOCAL_RATIO (64x) over non-outage receipts below.
                let t_local = from_compact(ar.local_target);
                let t_pool = from_compact(ar.pool_target);
                if t_pool.is_zero() || (t_local / t_pool) > U256::from(MAX_RECEIPT_POOL_LOCAL_RATIO)
                {
                    failures.push(format!(
                        "account receipt seq {seq} (share {}) has unreachable pool_target {:08x} \
                         relative to local_target {:08x} (> {MAX_RECEIPT_POOL_LOCAL_RATIO}x harder)",
                        ar.share_hash.short(),
                        ar.pool_target,
                        ar.local_target
                    ));
                } else {
                    pool_target_sane = true;
                }

                if meets_pool {
                    report.pool_shares_checked += 1;
                    sent_receipt_hashes.insert(ar.share_hash);
                    if !ar.sent {
                        failures.push(format!(
                            "account receipt seq {seq} (share {}) meets pool_target {:08x} but has sent=false",
                            ar.share_hash.short(),
                            ar.pool_target
                        ));
                    }
                    match pool_shares.shares.get(&ar.share_hash) {
                        None => {
                            // Only require presence in `/pool_shares?from=from_ms` when the
                            // receipt itself is inside the fetched window.
                            if ar.unix_ms >= from_ms {
                                failures.push(format!(
                                    "account receipt seq {seq} (share {}) meets pool_target {:08x} \
                                     but is missing from /upstream/accounts/pool_shares",
                                    ar.share_hash.short(),
                                    ar.pool_target
                                ));
                            }
                        }
                        Some(listed) => {
                            if listed.account_id != ar.account_id {
                                failures.push(format!(
                                    "account receipt seq {seq} (share {}) listed under account {}, receipt names {}",
                                    ar.share_hash.short(),
                                    listed.account_id.short(),
                                    ar.account_id.short()
                                ));
                            }
                            if listed.target != ar.pool_target {
                                failures.push(format!(
                                    "account receipt seq {seq} (share {}) listed with pool target {:08x}, receipt has {:08x}",
                                    ar.share_hash.short(),
                                    listed.target,
                                    ar.pool_target
                                ));
                            }
                            let day = ar.unix_ms / DAY_MS;
                            let finished = day < today;
                            match listed.verdict {
                                PoolVerdict::Accepted => {
                                    n_sent_verdict = n_sent_verdict.saturating_add(1);
                                    let dv = day_verdicts.entry(day).or_default();
                                    dv.0 = dv.0.saturating_add(1);
                                }
                                PoolVerdict::Rejected
                                | PoolVerdict::Dropped
                                | PoolVerdict::Unconfirmed => {
                                    n_sent_verdict = n_sent_verdict.saturating_add(1);
                                    n_bad_verdict = n_bad_verdict.saturating_add(1);
                                    let dv = day_verdicts.entry(day).or_default();
                                    dv.0 = dv.0.saturating_add(1);
                                    dv.1 = dv.1.saturating_add(1);
                                }
                                PoolVerdict::Pending | PoolVerdict::Submitted => {
                                    if finished {
                                        n_sent_verdict = n_sent_verdict.saturating_add(1);
                                        n_bad_verdict = n_bad_verdict.saturating_add(1);
                                        let dv = day_verdicts.entry(day).or_default();
                                        dv.0 = dv.0.saturating_add(1);
                                        dv.1 = dv.1.saturating_add(1);
                                    }
                                }
                            }
                        }
                    }
                } else if ar.sent {
                    failures.push(format!(
                        "account receipt seq {seq} (share {}) does not meet pool_target {:08x} but has sent=true",
                        ar.share_hash.short(),
                        ar.pool_target
                    ));
                }
            }
        }

        if aid_ok && pool_target_sane {
            let day = ar.unix_ms / DAY_MS;
            if !outage::is_left_out(&left_out, ar.unix_ms) {
                let st = day_stats.entry(day).or_default();
                let w_local = u128::from(share_weight(ar.local_target));
                let w_pool = u128::from(share_weight(ar.pool_target));
                st.w_acct = st.w_acct.saturating_add(w_local);
                st.n_receipts = st.n_receipts.saturating_add(1);
                st.var_sum = st
                    .var_sum
                    .saturating_add(U256::from(w_local) * U256::from(w_pool));
                st.local_sq_sum = st
                    .local_sq_sum
                    .saturating_add(U256::from(w_local) * U256::from(w_local));
                if w_pool > 0 {
                    st.expected_sent_milli = st.expected_sent_milli.saturating_add(
                        (U256::from(w_local) * U256::from(1_000u64)) / U256::from(w_pool),
                    );
                }
                if ar.sent {
                    st.w_sent = st.w_sent.saturating_add(w_pool);
                    st.n_sent = st.n_sent.saturating_add(1);
                }
            }
        }
    }

    // L6: reverse check — every listed pool share created before the receipts read
    // (and inside the fetched window) must match a verified `sent = 1` AccountReceipt.
    let read_cut = acct_read_ms.unwrap_or(u64::MAX);
    for (share_hash, listed) in &pool_shares.shares {
        if listed.created_ms < read_cut
            && listed.created_ms >= from_ms
            && !sent_receipt_hashes.contains(share_hash)
        {
            failures.push(format!(
                "pool share {} listed in /upstream/accounts/pool_shares has no matching verified \
                 sent=true AccountReceipt",
                share_hash.short()
            ));
            judged = true;
        }
    }

    // H1: bound non-accepted verdicts among sent=1 pool shares (aggregate window).
    if n_sent_verdict > 0 && exceeds_verdict_bound(n_bad_verdict, n_sent_verdict) {
        failures.push(format!(
            "{n_bad_verdict} of {n_sent_verdict} pool-target account shares had non-accepted \
             verdicts (exceeds 5% + 5 sigma)"
        ));
        judged = true;
    }

    // N2: bound non-accepted verdicts per finished UTC day as well so a hub cannot
    // concentrate a whole day of mislabelled rejected/dropped shares inside multi-day slack.
    for (&day, &(day_sent, day_bad)) in &day_verdicts {
        if day >= today || day_sent == 0 {
            continue;
        }
        if exceeds_verdict_bound(day_bad, day_sent) {
            failures.push(format!(
                "{}: {day_bad} of {day_sent} pool-target account shares had non-accepted \
                 verdicts (exceeds 5% + 5 sigma)",
                day_label(day)
            ));
            judged = true;
        }
    }

    // S1: enforce work-weighted daily pool/local ratio cap (<= 64x) over non-outage receipts.
    for (&day, st) in &day_stats {
        if day_ratio_exceeds_cap(st.w_acct, st.var_sum, st.local_sq_sum) {
            failures.push(format!(
                "{}: work-weighted pool_target / local_target ratio exceeds {MAX_DAY_POOL_LOCAL_RATIO}x \
                 (unreachable pool_target average over {} non-outage receipts)",
                day_label(day),
                st.n_receipts,
            ));
            judged = true;
        }
    }

    // H1: two-sided consistency of observed sent=1 work `W_sent` against receipted `W_acct`.
    for (&day, st) in &day_stats {
        if day >= today {
            continue;
        }
        if sent_work_inconsistent(
            st.w_acct,
            st.w_sent,
            st.var_sum,
            st.n_sent,
            st.expected_sent_milli,
        ) {
            failures.push(format!(
                "{}: sent pool-target work {} ({} sent shares) is inconsistent with receipted \
                 account work {} ({} receipts, exceeds 5% + 5 sigma)",
                day_label(day),
                st.w_sent,
                st.n_sent,
                st.w_acct,
                st.n_receipts,
            ));
            judged = true;
        }
    }

    // ---- Rule 11(b): two-sided pool statement bound ----
    match &cfg.pool_days_file {
        None => {
            report
                .notes
                .push("rule 11(b) not checked: no [miner.account] pool_days_file supplied".into());
        }
        Some(path) => {
            let pool_days = read_pool_days_file(path)?;
            report.pool_statement_checked = true;
            for (day, stmt) in pool_days {
                if day >= today {
                    report.notes.push(format!(
                        "{}: not finished yet, rule 11(b) skipped",
                        day_label(day)
                    ));
                    continue;
                }
                let pool_work = stmt.work;
                let pool_share_count = stmt.shares;
                let (hub_work, hub_shares) = pool_shares
                    .accepted_by_day
                    .iter()
                    .filter(|((d, aid), _)| {
                        *d == day && (all_aids.is_empty() || all_aids.contains(aid))
                    })
                    .fold((0u128, 0u64), |acc, (_, &(w, n))| {
                        (acc.0.saturating_add(w), acc.1.saturating_add(n))
                    });
                let st = day_stats.get(&day);
                let receipted_work = st.map_or(0, |s| s.w_acct);
                let receipt_var_sum = st.map_or_else(U256::zero, |s| s.var_sum);
                let local_sq_sum = st.map_or_else(U256::zero, |s| s.local_sq_sum);
                let day_receipts = st.map_or(0, |s| s.n_receipts);
                let expected_sent_milli = st.map_or_else(U256::zero, |s| s.expected_sent_milli);

                // R1(a) + S1 + S4: when `shares > 0` is given in pool_days_file and non-outage
                // `W_acct > 0`, compare the day's work-weighted mean signed pool weight
                // (`var_sum / W_acct`) against `work / shares` within `[1/4, 4x]` using exact
                // integer cross-multiplication, and anchor the day's Rule 11(b) lower/upper
                // bound variance strictly to the pool's own figure.
                let mut target_mismatch = false;
                let lower_var_sum = match pool_share_count {
                    Some(ps) if ps > 0 => {
                        if weighted_pool_weight_outside_4x(
                            receipted_work,
                            receipt_var_sum,
                            pool_work,
                            ps,
                        ) {
                            target_mismatch = true;
                            let w_pool_mean = receipt_var_sum / U256::from(receipted_work);
                            let w_pool_actual = pool_work / u128::from(ps);
                            failures.push(format!(
                                "{}: work-weighted mean receipt pool_target weight {w_pool_mean} \
                                 is outside [1/4, 4x] of pool statement average share weight \
                                 {w_pool_actual} (work={pool_work}, shares={ps})",
                                day_label(day)
                            ));
                        }
                        ceil_mul_div_u256(receipted_work, pool_work, ps)
                    }
                    _ => receipt_var_sum,
                };

                let upper_fails =
                    exceeds_pool_bound(hub_work, hub_shares, pool_work, pool_share_count);
                let lower_fails = below_receipted_bound(
                    receipted_work,
                    lower_var_sum,
                    day_receipts,
                    expected_sent_milli,
                    pool_work,
                );
                // R1(c): on bare-work statements (no `shares`), refuse to pass a day where the
                // hub's signed pool_target ratio > 4x inflates 5σ >= W_acct / 2.
                let unjudgeable = pool_share_count.is_none()
                    && bare_statement_unjudgeable(receipted_work, receipt_var_sum, local_sq_sum);

                let fails = target_mismatch || upper_fails || lower_fails || unjudgeable;
                judged = true;
                if upper_fails {
                    failures.push(format!(
                        "{}: hub claims accepted_pool_work={hub_work} ({hub_shares} shares), \
                         pool statement reports {pool_work} (exceeds 5% + 5 sigma)",
                        day_label(day)
                    ));
                }
                if lower_fails {
                    failures.push(format!(
                        "{}: pool statement reports {pool_work}, below receipted account work \
                         {receipted_work} ({day_receipts} receipts, outside 5% + 5 sigma)",
                        day_label(day)
                    ));
                }
                if unjudgeable {
                    failures.push(format!(
                        "{}: hub's signed pool_target ratio (> 4x local_target) leaves too few \
                         expected pool shares (5 sigma >= W_acct / 2) to verify bare-work pool \
                         statement without \"shares\"",
                        day_label(day)
                    ));
                }
                report.days_checked.push(AccountDayCheck {
                    day,
                    hub_accepted_work: hub_work,
                    hub_accepted_shares: hub_shares,
                    receipted_work,
                    pool_accepted_work: pool_work,
                    pool_accepted_shares: pool_share_count,
                    fails,
                });
            }
        }
    }

    Ok(Checked {
        failures,
        judged,
        report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_parsing_matches_day_label() {
        assert_eq!(parse_date_day("1970-01-01").unwrap(), 0);
        assert_eq!(parse_date_day("1970-01-02").unwrap(), 1);
        assert_eq!(parse_date_day("2024-02-29").unwrap(), 19_782);
        assert_eq!(day_label(19_782), "2024-02-29");
        assert_eq!(parse_date_day("2026-12-04").unwrap(), 20_791);
        assert_eq!(day_label(20_791), "2026-12-04");
        assert!(parse_date_day("2023-02-29").is_err());
        assert!(parse_date_day("2026-13-01").is_err());
        assert!(parse_date_day("bad").is_err());
    }

    #[test]
    fn pool_days_parses_json_and_toml() {
        let j = parse_pool_days_str(
            r#"{
                "2026-12-01": 65536000,
                "2026-12-02": "131072000",
                "2026-12-03": {"work": "196608000", "shares": 3000},
                "2026-12-04": {"work": 0, "shares": 0}
            }"#,
        )
        .unwrap();
        assert_eq!(j.len(), 4);
        assert_eq!(
            j[&parse_date_day("2026-12-01").unwrap()],
            PoolDayStatement {
                work: 65_536_000,
                shares: None,
            }
        );
        assert_eq!(
            j[&parse_date_day("2026-12-02").unwrap()],
            PoolDayStatement {
                work: 131_072_000,
                shares: None,
            }
        );
        assert_eq!(
            j[&parse_date_day("2026-12-03").unwrap()],
            PoolDayStatement {
                work: 196_608_000,
                shares: Some(3000),
            }
        );
        assert_eq!(
            j[&parse_date_day("2026-12-04").unwrap()],
            PoolDayStatement {
                work: 0,
                shares: Some(0),
            }
        );

        let t = parse_pool_days_str(
            "\"2026-12-01\" = 65536000\n\
             \"2026-12-02\" = \"340282366920938463463374607431768211455\"\n\
             \"2026-12-03\" = { work = 65536000, shares = 1000 }\n\
             [\"2026-12-04\"]\n\
             work = \"131072000\"\n\
             shares = 2000\n",
        )
        .unwrap();
        assert_eq!(
            t[&parse_date_day("2026-12-01").unwrap()],
            PoolDayStatement {
                work: 65_536_000,
                shares: None,
            }
        );
        assert_eq!(
            t[&parse_date_day("2026-12-02").unwrap()],
            PoolDayStatement {
                work: u128::MAX,
                shares: None,
            }
        );
        assert_eq!(
            t[&parse_date_day("2026-12-03").unwrap()],
            PoolDayStatement {
                work: 65_536_000,
                shares: Some(1000),
            }
        );
        assert_eq!(
            t[&parse_date_day("2026-12-04").unwrap()],
            PoolDayStatement {
                work: 131_072_000,
                shares: Some(2000),
            }
        );

        // Invalid pool statements must be rejected:
        // 1. work > 0 with shares == 0
        assert!(parse_pool_days_str(r#"{"2026-12-01": {"work": 100, "shares": 0}}"#).is_err());
        // 2. work == 0 with shares > 0
        assert!(parse_pool_days_str(r#"{"2026-12-01": {"work": 0, "shares": 5}}"#).is_err());
        // 3. unknown field rejected by deny_unknown_fields
        assert!(
            parse_pool_days_str(r#"{"2026-12-01": {"work": 100, "shares": 5, "extra": 1}}"#)
                .is_err()
        );
        assert!(
            parse_pool_days_str("\"2026-12-01\" = { work = 100, shares = 5, extra = 1 }\n")
                .is_err()
        );
        // 4. object missing required shares field
        assert!(parse_pool_days_str(r#"{"2026-12-01": {"work": 100}}"#).is_err());
        // 5. negative work or shares
        assert!(parse_pool_days_str(r#"{"2026-12-01": -1}"#).is_err());
        assert!(parse_pool_days_str(r#"{"2026-12-01": {"work": 100, "shares": -1}}"#).is_err());
    }

    #[test]
    fn rule_11b_bound_exact_integer_math() {
        let w = 65_536u128;
        // 800 shares, honest (0% deficit): passes (bare and pool-anchored).
        assert!(!exceeds_pool_bound(800 * w, 800, 800 * w, None));
        assert!(!exceeds_pool_bound(800 * w, 800, 800 * w, Some(800)));
        // 800 shares, 2.5% variance: passes.
        assert!(!exceeds_pool_bound(800 * w, 800, 780 * w, None));
        assert!(!exceeds_pool_bound(800 * w, 800, 780 * w, Some(780)));
        // 800 shares, 25% skim (pool sees 600): excess = 200w, bound = 30w + 5*29w = 175w -> FAILS.
        assert!(exceeds_pool_bound(800 * w, 800, 600 * w, None));
        assert!(exceeds_pool_bound(800 * w, 800, 600 * w, Some(600)));
        // Hub cannot inflate upper-bound slack by claiming 10 giant shares when pool saw 600 shares:
        assert!(!exceeds_pool_bound(800 * w, 10, 600 * w, None));
        assert!(exceeds_pool_bound(800 * w, 10, 600 * w, Some(600)));
        // Exact boundary: N = 400 (sqrt = 20, avg_weight = w), hub = 400w.
        assert!(!exceeds_pool_bound(400 * w, 400, 286 * w, None));
        assert!(exceeds_pool_bound(400 * w, 400, 285 * w, None));
        // Zero overflow at extreme u128::MAX.
        assert!(!exceeds_pool_bound(u128::MAX, u64::MAX, u128::MAX, None));
        assert!(!exceeds_pool_bound(
            u128::MAX,
            u64::MAX,
            u128::MAX,
            Some(u64::MAX)
        ));

        // Lower bound against receipted work W_acct:
        let var_800 = U256::from(800 * w) * U256::from(w);
        assert!(!below_receipted_bound(
            800 * w,
            var_800,
            800,
            U256::from(800_000u64),
            800 * w
        ));
        assert!(!below_receipted_bound(
            800 * w,
            var_800,
            800,
            U256::from(800_000u64),
            780 * w
        ));
        // 25% withheld (even if labelled rejected!): 600w vs 800w receipted -> FAILS.
        assert!(below_receipted_bound(
            800 * w,
            var_800,
            800,
            U256::from(800_000u64),
            600 * w
        ));
        // Hard pool_target inflating 5*sigma >= W_acct with pool_work == 0 -> FAILS.
        let huge_var = U256::from(800 * w) * U256::from(64 * w);
        assert!(below_receipted_bound(
            800 * w,
            huge_var,
            800,
            U256::from(12_500u64),
            0
        ));

        // R1(c) bare_statement_unjudgeable:
        // Honest short run with R = 4 (N = 50): ratio <= 4 -> NOT unjudgeable.
        let lsq_50 = U256::from(50u64) * U256::from(w) * U256::from(w);
        assert!(!bare_statement_unjudgeable(
            50 * w,
            lsq_50 * U256::from(4u64),
            lsq_50
        ));
        // Inflated pool_target R = 64 on N = 1000: var_sum > 4 * lsq AND 5σ >= W_acct/2 -> unjudgeable!
        let lsq_1000 = U256::from(1_000u64) * U256::from(w) * U256::from(w);
        assert!(bare_statement_unjudgeable(
            1_000 * w,
            lsq_1000 * U256::from(64u64),
            lsq_1000
        ));
        // Large N = 7000 at R = 64: 5σ < W_acct/2 -> judgeable (lower bound itself catches partial delivery).
        let lsq_7000 = U256::from(7_000u64) * U256::from(w) * U256::from(w);
        assert!(!bare_statement_unjudgeable(
            7_000 * w,
            lsq_7000 * U256::from(64u64),
            lsq_7000
        ));

        // Verdict bound: small-sample transient rejects pass, systematic 25% fails.
        assert!(!exceeds_verdict_bound(2, 10));
        assert!(!exceeds_verdict_bound(1, 20));
        assert!(exceeds_verdict_bound(25, 100));
        assert!(exceeds_verdict_bound(100, 400));
        assert!(exceeds_verdict_bound(200, 800));
        assert!(!exceeds_verdict_bound(40, 800));

        // S1: work-weighted daily ratio cap (<= 64x) and work-weighted pool weight [1/4, 4x]:
        let lsq_100 = U256::from(100u64) * U256::from(w) * U256::from(w);
        assert!(!day_ratio_exceeds_cap(
            100 * w,
            lsq_100 * U256::from(64u64),
            lsq_100
        ));
        assert!(day_ratio_exceeds_cap(
            100 * w,
            lsq_100 * U256::from(64u64) + U256::one(),
            lsq_100
        ));
        assert!(!day_ratio_exceeds_cap(0, U256::MAX, U256::zero()));

        // Work-weighted mean pool weight vs work/shares within [1/4, 4x]:
        let w_acct = 1_000 * w;
        let mean_1x = U256::from(w_acct) * U256::from(w);
        assert!(!weighted_pool_weight_outside_4x(
            w_acct,
            mean_1x,
            1_000 * w,
            1_000
        ));
        assert!(!weighted_pool_weight_outside_4x(
            w_acct,
            mean_1x * U256::from(4u64),
            1_000 * w,
            1_000
        ));
        assert!(weighted_pool_weight_outside_4x(
            w_acct,
            mean_1x * U256::from(4u64) + U256::one(),
            1_000 * w,
            1_000
        ));
        assert!(!weighted_pool_weight_outside_4x(
            w_acct,
            mean_1x,
            4_000 * w,
            1_000
        ));
        assert!(weighted_pool_weight_outside_4x(
            w_acct,
            mean_1x,
            4_000 * w + 1,
            1_000
        ));
        // Zero overflow at u128::MAX / u64::MAX / U256::MAX:
        assert!(!weighted_pool_weight_outside_4x(
            u128::MAX,
            U256::from(u128::MAX) * U256::from(u128::MAX / u128::from(u64::MAX)),
            u128::MAX,
            u64::MAX
        ));

        // U256 ceil_isqrt edge cases including U256::MAX (no overflow).
        assert_eq!(ceil_isqrt_u256(U256::zero()), U256::zero());
        assert_eq!(ceil_isqrt_u256(U256::one()), U256::one());
        assert_eq!(ceil_isqrt_u256(U256::from(16u64)), U256::from(4u64));
        assert_eq!(ceil_isqrt_u256(U256::from(17u64)), U256::from(5u64));
        let root_max = ceil_isqrt_u256(U256::MAX);
        assert_eq!(root_max, U256::one() << 128);
    }
}
