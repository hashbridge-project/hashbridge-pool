//! Mode B eHash in the engine (B#8, amendment 54): the hold on a mode B balance, the
//! checks and records of a mint, a swap and a redemption, and the bodies that describe
//! the mint. Proof checks and signatures run off the lock ([`sign_outputs`],
//! [`verify_inputs`]): a request takes the lock to check what it asks against the
//! ledger, signs or verifies without it, and takes it again to check once more and
//! write, in one durable transaction, before it answers.

use super::Engine;
use crate::ehash::{nut, BlindRow, Burn, Conflict, IssuanceRow, Mint, RedemptionRow};
use crate::state::{EntryKind, LedgerEntry, ScriptHex};
use hubledger::ehash::{
    self as cashu, BlindSignature, BlindedMessage, DleqProof, Keyset, KeysetIdStr, Point, Proof,
};
use hubledger::nostr::PayoutMode;
use hubledger::types::Path;
use hubledger::Key32;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

/// Issuances `GET /ehash/:npub` lists at most a page, oldest first (`after`, `limit`).
pub const ISSUANCES_LISTED: usize = 500;

/// A refusal in NUT-00's error form, `{detail, code}`, with its HTTP status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NutError {
    pub status: u16,
    pub code: u32,
    pub detail: String,
}

impl NutError {
    pub fn bad(code: u32, detail: impl Into<String>) -> Self {
        Self {
            status: 400,
            code,
            detail: detail.into(),
        }
    }

    fn unavailable(detail: impl Into<String>) -> Self {
        Self {
            status: 503,
            code: 0,
            detail: detail.into(),
        }
    }

    fn disabled() -> Self {
        Self {
            status: 501,
            code: 0,
            detail: "this hub pays in mode A; eHash (mode B) is not enabled".into(),
        }
    }
}

/// `POST /ehash/blind`'s body.
#[derive(Debug, Clone, Deserialize)]
pub struct MintReq {
    pub keyset: String,
    pub outputs: Vec<BlindedMessage>,
}

/// `POST /ehash/v1/swap`'s body.
#[derive(Debug, Clone, Deserialize)]
pub struct SwapReq {
    pub inputs: Vec<Proof>,
    pub outputs: Vec<BlindedMessage>,
}

/// `POST /ehash/redeem-onchain`'s body.
#[derive(Debug, Clone, Deserialize)]
pub struct RedeemReq {
    pub inputs: Vec<Proof>,
    pub address: String,
}

/// What a request needs of the mint, read under the lock and used without it.
#[derive(Clone)]
pub struct MintCtx {
    pub mint: Arc<Mint>,
    pub active: Arc<Keyset>,
    /// Every keyset the mint has had, by day.
    pub days: BTreeMap<u32, String>,
    pub max_inputs: usize,
    pub max_outputs: usize,
    pub redeem_min: u64,
    pub chain: String,
    pub now: u64,
}

impl MintCtx {
    /// The day of keyset `id`: its full id, or a 16-character short id naming one.
    pub fn day_of(&self, id: &str) -> Option<u32> {
        keyset_day(&self.days, id)
    }
}

/// The day of keyset `id` among `days`: its full id, or a 16-character short id
/// (or version-1-length prefix) naming exactly one.
pub fn keyset_day(days: &BTreeMap<u32, String>, id: &str) -> Option<u32> {
    if let Some((d, _)) = days.iter().find(|(_, k)| k.as_str() == id) {
        return Some(*d);
    }
    if id.len() != 16 {
        return None;
    }
    let mut hits = days.iter().filter(|(_, k)| k.starts_with(id));
    match (hits.next(), hits.next()) {
        (Some((d, _)), None) => Some(*d),
        _ => None,
    }
}

/// The checked outputs of a request: their sum. Which keyset they are on is
/// [`on_active`]'s check, after a retry has been looked up (a retry after UTC midnight
/// names yesterday's).
pub fn check_outputs(ctx: &MintCtx, outs: &[BlindedMessage]) -> Result<u64, NutError> {
    if outs.is_empty() || outs.len() > ctx.max_outputs {
        return Err(NutError::bad(
            nut::LIMIT,
            format!("1 to {} outputs", ctx.max_outputs),
        ));
    }
    let mut seen = HashSet::new();
    let mut sum = 0u64;
    for o in outs {
        if cashu::check_amount(o.amount).is_err() || ctx.active.key(o.amount).is_none() {
            return Err(NutError::bad(
                nut::AMOUNT,
                format!("no key for amount {}", o.amount),
            ));
        }
        if !seen.insert(o.b.0.serialize()) {
            return Err(NutError::bad(nut::OUTPUT_SIGNED, "an output appears twice"));
        }
        sum = sum
            .checked_add(o.amount)
            .ok_or_else(|| NutError::bad(nut::AMOUNT, "outputs overflow"))?;
    }
    Ok(sum)
}

/// Every output on the active keyset.
pub fn on_active(ctx: &MintCtx, outs: &[BlindedMessage]) -> Result<(), NutError> {
    if outs.iter().any(|o| o.id.as_str() != ctx.active.id) {
        return Err(NutError::bad(
            nut::KEYSET,
            format!("outputs must be on the active keyset {}", ctx.active.id),
        ));
    }
    Ok(())
}

/// The cheap checks of a request's inputs, under no lock and before any curve work:
/// their count and shape, each one's keyset day, and their sum. Their `Y`s and
/// signatures are [`verify_inputs`]'s, off the runtime.
pub fn check_inputs(ctx: &MintCtx, ins: &[Proof]) -> Result<(Vec<u32>, u64), NutError> {
    if ins.is_empty() || ins.len() > ctx.max_inputs {
        return Err(NutError::bad(
            nut::LIMIT,
            format!("1 to {} inputs", ctx.max_inputs),
        ));
    }
    let mut days = Vec::with_capacity(ins.len());
    let mut sum = 0u64;
    for p in ins {
        p.check()
            .map_err(|e| NutError::bad(nut::PROOF_INVALID, e.to_string()))?;
        let day = ctx
            .day_of(p.id.as_str())
            .ok_or_else(|| NutError::bad(nut::KEYSET, format!("unknown keyset {}", p.id)))?;
        sum = sum
            .checked_add(p.amount)
            .ok_or_else(|| NutError::bad(nut::AMOUNT, "inputs overflow"))?;
        days.push(day);
    }
    Ok((days, sum))
}

/// Each input's `Y` (hash to curve, once), none twice, and its signature by the mint,
/// on the day [`check_inputs`] found: the burns. Blocking: run it off the async runtime.
pub fn verify_inputs(mint: &Mint, ins: &[Proof], days: &[u32]) -> Result<Vec<Burn>, NutError> {
    let mut seen = HashSet::new();
    let mut burns = Vec::with_capacity(ins.len());
    for (p, day) in ins.iter().zip(days) {
        let y = cashu::hash_to_curve(p.secret.as_bytes())
            .map_err(|e| NutError::bad(nut::PROOF_INVALID, e.to_string()))?;
        let yb = y.serialize();
        if !seen.insert(yb) {
            return Err(NutError::bad(nut::ALREADY_SPENT, "an input appears twice"));
        }
        let ok = mint
            .keyset(*day)
            .key(p.amount)
            .is_some_and(|k| cashu::verify_y(&k.secret, &y, &p.c.0));
        if !ok {
            return Err(NutError::bad(nut::PROOF_INVALID, "proof does not verify"));
        }
        burns.push(Burn {
            y: yb,
            keyset_day: *day,
            amount: p.amount,
        });
    }
    Ok(burns)
}

/// The blind signatures on `outs` with `keyset`'s keys; with `wrong`'s, for the
/// `ehash_bad_sig` cheat. Blocking.
pub fn sign_outputs(
    keyset: &Keyset,
    wrong: Option<&Keyset>,
    outs: &[BlindedMessage],
) -> Result<Vec<(Point, DleqProof)>, NutError> {
    outs.iter()
        .map(|o| {
            let k = wrong
                .unwrap_or(keyset)
                .key(o.amount)
                .ok_or_else(|| NutError::bad(nut::AMOUNT, "no key for this amount"))?;
            let (c, d) = cashu::sign_blinded(&k.secret, &o.b.0)
                .map_err(|e| NutError::bad(nut::OUTPUT_SIGNED, e.to_string()))?;
            Ok((Point(c), d))
        })
        .collect()
}

/// `outs`' signatures in NUT-00's form.
pub fn signatures(outs: &[BlindedMessage], sigs: &[(Point, DleqProof)]) -> Vec<BlindSignature> {
    outs.iter()
        .zip(sigs)
        .map(|(o, (c, d))| BlindSignature {
            amount: o.amount,
            id: o.id,
            c: *c,
            dleq: Some(*d),
        })
        .collect()
}

/// Stored signatures in NUT-00's form, each on its day's keyset.
pub fn stored_signatures(rows: &[BlindRow], days: &BTreeMap<u32, String>) -> Vec<BlindSignature> {
    rows.iter()
        .filter_map(|r| r.signature(days.get(&r.keyset_day)?))
        .collect()
}

/// Stored rows in the order of `outs`, a retried request's: its outputs may come in
/// another order than the first time, and a NUT-00 signature does not name its `B_`.
/// The stored order when they are not the same outputs.
pub fn in_order(rows: Vec<BlindRow>, outs: &[BlindedMessage]) -> Vec<BlindRow> {
    let at: HashMap<[u8; 33], usize> = rows.iter().enumerate().map(|(i, r)| (r.b, i)).collect();
    let idx: Option<Vec<usize>> = outs
        .iter()
        .map(|o| at.get(&o.b.0.serialize()).copied())
        .collect();
    match idx {
        Some(idx) if idx.len() == rows.len() => idx.into_iter().map(|i| rows[i].clone()).collect(),
        _ => rows,
    }
}

/// What `entries` move per path, federation first: the parts `sats` takes from an
/// account's `(federation, upstream)` balances.
fn take_parts(fed: i64, up: i64, sats: u64) -> [(Path, i64); 2] {
    let sats = sats.min(i64::MAX as u64) as i64;
    let f = fed.max(0).min(sats);
    let _ = up;
    [(Path::Federation, f), (Path::Upstream, sats - f)]
}

fn entry(npub: Key32, path: Path, kind: EntryKind, sats: i64, at: u64) -> LedgerEntry {
    LedgerEntry {
        npub,
        path,
        kind,
        sats,
        block_hash: None,
        snapshot_seq: None,
        txid: None,
        created_ms: at,
        period_day: None,
    }
}

impl Engine {
    /// The mint, with `[ehash] enabled`.
    pub fn ehash_mint_keys(&self) -> Option<Arc<Mint>> {
        self.mint.clone()
    }

    /// Start-up: the keysets the store lists, today's added, and the eHash account
    /// checked against them (an honest hub's always agree).
    pub(crate) fn ehash_start(&mut self) -> anyhow::Result<()> {
        if self.mint.is_none() {
            return Ok(());
        }
        let mint = self.mint.clone().expect("checked above");
        let rows = self.store.ehash_keysets()?;
        // The seed must be the one the keysets were listed under: another (a seed file
        // replaced, or a database moved to another chain) would serve other keys under
        // the ids the wallets hold.
        for k in &rows {
            let id = &mint.keyset(k.day).id;
            if *id != k.id {
                anyhow::bail!(
                    "eHash keyset day {} is listed as {}, and [ehash] seed_file derives {id}: \
                     the seed file is not this database's; the hub will not start",
                    k.day,
                    k.id
                );
            }
        }
        self.ehash_days = rows.iter().map(|k| (k.day, k.id.clone())).collect();
        self.ehash_active()
            .ok_or_else(|| anyhow::anyhow!("listing today's eHash keyset failed"))?;
        let c = &self.cfg.cheats;
        let cheating = c.ehash_hide_issuance || c.ehash_short_redeem;
        // The counters against the rows they count.
        let sums = self.store.ehash_day_sums()?;
        for k in &rows {
            let s = sums.get(&k.day).copied().unwrap_or_default();
            if (s.listed != k.issued_sats || s.burned != k.burned_sats || s.unlisted != 0)
                && !cheating
            {
                anyhow::bail!(
                    "eHash keyset day {}: its counters say {} sats issued and {} burned, its rows \
                     {} ({} unlisted) and {}: the database is inconsistent; the hub will not start",
                    k.day,
                    k.issued_sats,
                    k.burned_sats,
                    s.listed,
                    s.unlisted,
                    s.burned
                );
            }
        }
        let outstanding: i128 = rows
            .iter()
            .map(|k| k.issued_sats as i128 - k.burned_sats as i128)
            .sum();
        let balance = self.state.balance(&cashu::ehash_account()) as i128;
        if balance != outstanding && !cheating {
            anyhow::bail!(
                "the eHash account holds {balance} sats, and the keysets' issued less burned is \
                 {outstanding}: the database is inconsistent; the hub will not start"
            );
        }
        // The redemptions still to be paid, or paid and not yet pruned.
        self.ehash_redeeming = self
            .store
            .ehash_redemption_ids()?
            .iter()
            .map(cashu::redemption_account)
            .filter(|a| self.state.pay_scripts.contains_key(a))
            .collect();
        tracing::warn!(
            outstanding,
            keysets = self.ehash_days.len(),
            "EXPERIMENTAL: mode B eHash is enabled; this hub is a Cashu mint for its mode B \
             miners, and its tokens are worth only what this hub pays for them"
        );
        Ok(())
    }

    /// Today's keyset, listed in the store the first time it is asked for.
    fn ehash_active(&mut self) -> Option<Arc<Keyset>> {
        let mint = self.mint.clone()?;
        let day = cashu::utc_day(self.now());
        let ks = mint.keyset(day);
        if !self.ehash_days.contains_key(&day) {
            if let Err(e) = self.store.ehash_put_keyset(day, &ks.id) {
                self.storage_failed("eHash keyset", e);
                return None;
            }
            self.ehash_days.insert(day, ks.id.clone());
        }
        Some(ks)
    }

    /// What a mint request needs, under the lock.
    pub fn ehash_ctx(&mut self) -> Result<MintCtx, NutError> {
        let mint = self.mint.clone().ok_or_else(NutError::disabled)?;
        if self.storage_error.is_some() {
            return Err(NutError::unavailable("hub storage unavailable"));
        }
        let active = self
            .ehash_active()
            .ok_or_else(|| NutError::unavailable("hub storage unavailable"))?;
        Ok(MintCtx {
            mint,
            active,
            days: self.ehash_days.clone(),
            max_inputs: self.cfg.ehash.max_inputs,
            max_outputs: self.cfg.ehash.max_outputs,
            redeem_min: self.cfg.ehash.redeem_min(&self.cfg.wallet),
            chain: self.cfg.network.chain.clone(),
            now: self.now(),
        })
    }

    /// Every keyset the mint has had, by day.
    pub fn ehash_keyset_days(&self) -> BTreeMap<u32, String> {
        self.ehash_days.clone()
    }

    /// The binding whose payout mode is in effect: a pending one that is mode A (a change
    /// to mode A takes effect at once; the script it names still waits its delay), else
    /// the active one. A change to mode B waits `payout_change_delay_blocks` as pending.
    pub fn mode_binding(&self, npub: &Key32) -> Option<&crate::state::Binding> {
        let b = self.state.bindings.get(npub)?;
        match &b.pending {
            Some(p) if p.payout_mode == PayoutMode::A => Some(p),
            _ => b.active.as_ref(),
        }
    }

    /// The miner's payout mode ([`Engine::mode_binding`]'s). An address miner's is A.
    pub fn payout_mode(&self, npub: &Key32) -> PayoutMode {
        self.mode_binding(npub)
            .map_or(PayoutMode::A, |b| b.payout_mode)
    }

    /// Whether the distribution leaves the miner's balance for it to mint: a mode B
    /// miner's, on a hub that mints, until it has been above zero `hold_days`.
    pub(crate) fn ehash_holds(&self, npub: &Key32, now: u64) -> bool {
        if self.mint.is_none() || self.payout_mode(npub) != PayoutMode::B {
            return false;
        }
        if self.cfg.cheats.ehash_refuse {
            return true;
        }
        self.state
            .positive_since
            .get(npub)
            .is_some_and(|since| now.saturating_sub(*since) < self.cfg.ehash.hold_ms())
    }

    /// What the miner may mint now: its balance, when it is mode B on a hub that mints.
    pub fn ehash_mintable(&self, npub: &Key32) -> u64 {
        if self.mint.is_none() || self.payout_mode(npub) != PayoutMode::B {
            return 0;
        }
        self.state.balance(npub).max(0) as u64
    }

    /// What the eHash account holds: the tokens outstanding.
    pub fn ehash_outstanding(&self) -> u64 {
        self.state.balance(&cashu::ehash_account()).max(0) as u64
    }

    /// `/hub`'s `ehash` object.
    pub fn ehash_hub_json(&self) -> Option<Value> {
        let mint = self.mint.as_ref()?;
        let day = cashu::utc_day(self.now());
        Some(json!({
            "experimental": true,
            "mint_url": format!("{}/ehash", self.cfg.api.public_base_url.trim_end_matches('/')),
            "unit": "sat",
            "active_keyset": mint.keyset(day).id,
            "hold_days": self.cfg.ehash.hold_days,
            "redeem_min_sats": self.cfg.ehash.redeem_min(&self.cfg.wallet),
            "max_outstanding_sats": self.cfg.ehash.max_outstanding_sats,
        }))
    }

    /// The checks of a mint against the ledger: a mode B miner, the cap, the balance.
    fn mint_check(&self, npub: &Key32, sum: u64) -> Result<(), NutError> {
        if self.cfg.cheats.ehash_refuse {
            return Err(NutError::bad(0, "mints are refused"));
        }
        if self.payout_mode(npub) != PayoutMode::B {
            return Err(NutError::bad(
                0,
                "this miner's binding is mode A: bind with mode B (hb-miner init --mode b) to mint",
            ));
        }
        let cap = self.cfg.ehash.max_outstanding_sats;
        if self.ehash_outstanding().saturating_add(sum) > cap {
            return Err(NutError::bad(
                nut::LIMIT,
                format!(
                    "the hub's outstanding eHash would pass its cap of {cap} sats ([ehash] \
                     max_outstanding_sats); mint less, or later"
                ),
            ));
        }
        let mintable = self.ehash_mintable(npub);
        if sum > mintable {
            return Err(NutError::bad(
                0,
                format!("{sum} sats is more than the {mintable} sats mintable"),
            ));
        }
        Ok(())
    }

    /// A mint already made, by its id: the answer it was given, its signatures in the
    /// order of `outs` (the retried request's).
    pub fn ehash_issued_answer(
        &self,
        id: &Key32,
        outs: &[BlindedMessage],
    ) -> Result<Option<Value>, NutError> {
        let iss = self
            .store
            .ehash_issuance(id)
            .map_err(|e| NutError::unavailable(format!("reading the issuance: {e:#}")))?;
        let Some(iss) = iss else {
            return Ok(None);
        };
        let rows = self
            .store
            .ehash_blinded_of(id)
            .map_err(|e| NutError::unavailable(format!("reading the issuance: {e:#}")))?;
        let rows = in_order(rows, outs);
        Ok(Some(json!({
            "issuance_id": iss.id.hex(),
            "keyset": self.ehash_days.get(&iss.keyset_day),
            "amount": iss.sats,
            "signatures": stored_signatures(&rows, &self.ehash_days),
        })))
    }

    /// Before signing a mint: its checks under the lock. `Ok(Some(answer))` when it was
    /// made before.
    pub fn ehash_mint_begin(
        &mut self,
        ctx: &MintCtx,
        npub: &Key32,
        id: &Key32,
        sum: u64,
        outs: &[BlindedMessage],
    ) -> Result<Option<Value>, NutError> {
        if let Some(a) = self.ehash_issued_answer(id, outs)? {
            return Ok(Some(a));
        }
        on_active(ctx, outs)?;
        self.mint_check(npub, sum)?;
        self.outputs_unsigned(outs)?;
        Ok(None)
    }

    fn outputs_unsigned(&self, outs: &[BlindedMessage]) -> Result<(), NutError> {
        let bs: Vec<[u8; 33]> = outs.iter().map(|o| o.b.0.serialize()).collect();
        let known = self
            .store
            .ehash_blinded(&bs)
            .map_err(|e| NutError::unavailable(format!("reading signatures: {e:#}")))?;
        if known.iter().any(Option::is_some) {
            return Err(NutError::bad(nut::OUTPUT_SIGNED, "outputs already signed"));
        }
        Ok(())
    }

    fn inputs_unspent(&self, burns: &[Burn]) -> Result<(), NutError> {
        let ys: Vec<[u8; 33]> = burns.iter().map(|b| b.y).collect();
        let known = self
            .store
            .ehash_spent(&ys)
            .map_err(|e| NutError::unavailable(format!("reading spent proofs: {e:#}")))?;
        if known.iter().any(Option::is_some) {
            return Err(NutError::bad(nut::ALREADY_SPENT, "token already spent"));
        }
        Ok(())
    }

    fn blind_rows(
        &self,
        ctx: &MintCtx,
        origin: &Key32,
        outs: &[BlindedMessage],
        sigs: &[(Point, DleqProof)],
    ) -> Vec<BlindRow> {
        let hide = self.cfg.cheats.ehash_hide_issuance;
        outs.iter()
            .zip(sigs)
            .enumerate()
            .map(|(i, (o, (c, d)))| BlindRow {
                seq: 0,
                b: o.b.0.serialize(),
                keyset_day: ctx.active.day,
                amount: o.amount,
                c: c.0.serialize(),
                dleq_e: d.e,
                dleq_s: d.s,
                origin: *origin,
                output_idx: i as u32,
                unix_ms: ctx.now,
                listed: !(hide && (i % 2 == 1 || outs.len() == 1)),
            })
            .collect()
    }

    fn ehash_store_failed(&mut self, what: &str, e: anyhow::Error) -> NutError {
        self.storage_failed(what, e);
        NutError::unavailable("hub storage unavailable")
    }

    /// After signing: the mint checked again and written, before the answer leaves.
    #[allow(clippy::too_many_arguments)]
    pub fn ehash_mint_commit(
        &mut self,
        ctx: &MintCtx,
        npub: &Key32,
        id: &Key32,
        sum: u64,
        outs: &[BlindedMessage],
        sigs: &[(Point, DleqProof)],
        auth: Value,
    ) -> Result<Value, NutError> {
        if let Some(a) = self.ehash_issued_answer(id, outs)? {
            return Ok(a);
        }
        if self.storage_error.is_some() {
            return Err(NutError::unavailable("hub storage unavailable"));
        }
        if cashu::utc_day(self.now()) != ctx.active.day {
            return Err(NutError::bad(
                nut::KEYSET,
                "the active keyset changed at UTC midnight: mint again on today's",
            ));
        }
        self.mint_check(npub, sum)?;
        let now = self.now();
        let ehash = cashu::ehash_account();
        let mut entries = Vec::new();
        for (path, s) in take_parts(
            self.state.path_balance(npub, Path::Federation),
            self.state.path_balance(npub, Path::Upstream),
            sum,
        ) {
            if s != 0 {
                entries.push(entry(*npub, path, EntryKind::EhashMint, -s, now));
                entries.push(entry(ehash, path, EntryKind::EhashMint, s, now));
            }
        }
        let rows = self.blind_rows(ctx, id, outs, sigs);
        let iss = IssuanceRow {
            seq: 0,
            id: *id,
            npub: *npub,
            keyset_day: ctx.active.day,
            sats: sum,
            ledger_entry_ids: Vec::new(),
            auth_event: auth,
            unix_ms: now,
        };
        match self.store.ehash_mint(&iss, &rows, &entries) {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Err(NutError::bad(nut::OUTPUT_SIGNED, "outputs already signed")),
            Err(e) => return Err(self.ehash_store_failed("eHash mint", e)),
        }
        self.state.push_entries(entries);
        tracing::info!(miner = %hubledger::keys::npub_encode(npub), sats = sum, "eHash minted");
        Ok(json!({
            "issuance_id": id.hex(),
            "keyset": ctx.active.id,
            "amount": sum,
            "signatures": signatures(outs, sigs),
        }))
    }

    /// A swap made before, by its origin: its signatures, in the order of `outs`.
    pub fn ehash_swapped(
        &self,
        origin: &Key32,
        outs: &[BlindedMessage],
    ) -> Result<Option<Value>, NutError> {
        let rows = self
            .store
            .ehash_blinded_of(origin)
            .map_err(|e| NutError::unavailable(format!("reading the swap: {e:#}")))?;
        if rows.is_empty() || rows.len() != outs.len() {
            return Ok(None);
        }
        let rows = in_order(rows, outs);
        Ok(Some(
            json!({ "signatures": stored_signatures(&rows, &self.ehash_days) }),
        ))
    }

    /// Before signing a swap: a swap made before is answered as it was; else outputs on
    /// the active keyset, unspent inputs, unsigned outputs, and no keyset burned past
    /// what it issued.
    pub fn ehash_swap_begin(
        &self,
        ctx: &MintCtx,
        origin: &Key32,
        burns: &[Burn],
        outs: &[BlindedMessage],
    ) -> Result<Option<Value>, NutError> {
        if let Some(a) = self.ehash_swapped(origin, outs)? {
            return Ok(Some(a));
        }
        on_active(ctx, outs)?;
        self.inputs_unspent(burns)?;
        self.outputs_unsigned(outs)?;
        self.burns_covered(burns)?;
        Ok(None)
    }

    /// Whether the books cover `burns`: no keyset burned past what it issued. The hub's
    /// signatures are what proofs are checked against, so a valid proof the mint never
    /// issued means its seed has leaked; the redemption is refused, and what a leaked
    /// seed can take stays bounded by the tokens outstanding.
    fn burns_covered(&self, burns: &[Burn]) -> Result<(), NutError> {
        if self.cfg.cheats.ehash_hide_issuance {
            return Ok(()); // its counters leave out what it hid
        }
        let rows = self
            .store
            .ehash_keysets()
            .map_err(|e| NutError::unavailable(format!("reading the keysets: {e:#}")))?;
        let mut by_day: BTreeMap<u32, u64> = BTreeMap::new();
        for b in burns {
            let s = by_day.entry(b.keyset_day).or_default();
            *s = s.saturating_add(b.amount);
        }
        for (day, sats) in by_day {
            let ok = rows
                .iter()
                .find(|k| k.day == day)
                .is_some_and(|k| k.burned_sats.saturating_add(sats) <= k.issued_sats);
            if !ok {
                tracing::error!(
                    keyset_day = day,
                    sats,
                    "ALERT: valid eHash proofs worth more than keyset day {day} has outstanding: \
                     the mint's seed may have leaked; refused"
                );
                return Err(NutError::unavailable(
                    "the mint's books do not cover these proofs; refused",
                ));
            }
        }
        Ok(())
    }

    /// After: the swap written, before the answer leaves.
    pub fn ehash_swap_commit(
        &mut self,
        ctx: &MintCtx,
        origin: &Key32,
        burns: &[Burn],
        outs: &[BlindedMessage],
        sigs: &[(Point, DleqProof)],
    ) -> Result<Value, NutError> {
        if let Some(a) = self.ehash_swapped(origin, outs)? {
            return Ok(a);
        }
        if self.storage_error.is_some() {
            return Err(NutError::unavailable("hub storage unavailable"));
        }
        if cashu::utc_day(self.now()) != ctx.active.day {
            return Err(NutError::bad(
                nut::KEYSET,
                "the active keyset changed at UTC midnight: swap again on today's",
            ));
        }
        let cap = !self.cfg.cheats.ehash_hide_issuance;
        let rows = self.blind_rows(ctx, origin, outs, sigs);
        match self.store.ehash_swap(origin, burns, &rows, ctx.now, cap) {
            Ok(Ok(())) => {}
            Ok(Err(Conflict::Spent)) => {
                return Err(NutError::bad(nut::ALREADY_SPENT, "token already spent"))
            }
            Ok(Err(Conflict::OutputSigned)) => {
                return Err(NutError::bad(nut::OUTPUT_SIGNED, "outputs already signed"))
            }
            Ok(Err(Conflict::Uncovered)) => {
                self.alert(
                    "ALERT: an eHash swap its keysets' books do not cover reached the store, \
                     which refused it: the mint's counters or account have moved under it"
                        .into(),
                );
                return Err(NutError::unavailable(
                    "the mint's books do not cover these proofs; refused",
                ));
            }
            Err(e) => return Err(self.ehash_store_failed("eHash swap", e)),
        }
        Ok(json!({ "signatures": signatures(outs, sigs) }))
    }

    /// The redemptions paid: each account whose balance is zero and whose payment has
    /// confirmed leaves `pay_scripts`, so they do not pile up in every distribution's
    /// scan. Its redemption and payment stay on record for `GET /ehash/redeem/:id`.
    pub(crate) fn ehash_prune_paid(&mut self) {
        let done: Vec<Key32> = self
            .ehash_redeeming
            .iter()
            .filter(|a| self.state.balance(a) == 0)
            .filter(|a| {
                matches!(
                    self.store.ehash_redemption_payment(a),
                    Ok(Some((_, ref s))) if s == "confirmed"
                )
            })
            .copied()
            .collect();
        for a in done {
            if let Err(e) = self.store.delete_pay_script(&a) {
                self.storage_failed("eHash redemption", e);
                return;
            }
            self.state.pay_scripts.remove(&a);
            self.ehash_redeeming.remove(&a);
        }
    }

    /// A redemption's signed body.
    pub fn redemption_body(r: &RedemptionRow) -> Value {
        json!({
            "redeem_id": r.id.hex(),
            "sats": r.sats,
            "script": hex::encode(&r.script),
            "queued_ms": r.unix_ms,
        })
    }

    /// A redemption made before: its body.
    pub fn ehash_redeemed(&self, id: &Key32) -> Result<Option<RedemptionRow>, NutError> {
        self.store
            .ehash_redemption(id)
            .map_err(|e| NutError::unavailable(format!("reading the redemption: {e:#}")))
    }

    /// Before verifying a redemption: a payable script, enough sats, unspent inputs.
    pub fn ehash_redeem_begin(
        &self,
        ctx: &MintCtx,
        id: &Key32,
        burns: &[Burn],
        sum: u64,
    ) -> Result<Option<RedemptionRow>, NutError> {
        if let Some(r) = self.ehash_redeemed(id)? {
            return Ok(Some(r));
        }
        if sum < ctx.redeem_min {
            return Err(NutError::bad(
                nut::AMOUNT,
                format!(
                    "{sum} sats is less than the {} sats a redemption must be",
                    ctx.redeem_min
                ),
            ));
        }
        self.inputs_unspent(burns)?;
        self.redeem_covered(sum)?;
        self.burns_covered(burns)?;
        Ok(None)
    }

    /// Whether the eHash account holds `sum`: a redemption never pays out of the mode A
    /// balances beside it.
    fn redeem_covered(&self, sum: u64) -> Result<(), NutError> {
        if self.ehash_outstanding() < sum {
            tracing::error!(
                sum,
                outstanding = self.ehash_outstanding(),
                "ALERT: an eHash redemption for more than the tokens outstanding: the mint's \
                 seed may have leaked; refused"
            );
            return Err(NutError::unavailable(
                "the mint's books do not cover this redemption; refused",
            ));
        }
        Ok(())
    }

    /// After: the proofs burned and the redemption queued for the next distribution.
    pub fn ehash_redeem_commit(
        &mut self,
        id: &Key32,
        script: &[u8],
        burns: &[Burn],
        sum: u64,
    ) -> Result<RedemptionRow, NutError> {
        if let Some(r) = self.ehash_redeemed(id)? {
            return Ok(r);
        }
        if self.storage_error.is_some() {
            return Err(NutError::unavailable("hub storage unavailable"));
        }
        self.redeem_covered(sum)?;
        let now = self.now();
        let queued = if self.cfg.cheats.ehash_short_redeem {
            sum * 9 / 10
        } else {
            sum
        };
        let ehash = cashu::ehash_account();
        let account = cashu::redemption_account(id);
        let mut entries = Vec::new();
        let parts = take_parts(
            self.state.path_balance(&ehash, Path::Federation),
            self.state.path_balance(&ehash, Path::Upstream),
            sum,
        );
        for (path, s) in parts {
            if s != 0 {
                entries.push(entry(ehash, path, EntryKind::EhashRedeem, -s, now));
            }
        }
        // What the account is credited, on the paths the eHash account gave it from.
        let mut left = queued.min(i64::MAX as u64) as i64;
        for (path, s) in parts {
            let c = s.min(left);
            left -= c;
            if c != 0 {
                entries.push(entry(account, path, EntryKind::Credit, c, now));
            }
        }
        let r = RedemptionRow {
            id: *id,
            script: script.to_vec(),
            sats: sum,
            unix_ms: now,
            queued_sats: queued,
        };
        let cap = !self.cfg.cheats.ehash_hide_issuance;
        match self.store.ehash_redeem(&r, burns, &entries, cap) {
            Ok(Ok(())) => {}
            Ok(Err(Conflict::Uncovered)) => {
                self.alert(
                    "ALERT: an eHash redemption its keysets' books do not cover reached the store, \
                     which refused it: the mint's counters or account have moved under it"
                    .into(),
                );
                return Err(NutError::unavailable(
                    "the mint's books do not cover these proofs; refused",
                ));
            }
            Ok(Err(_)) => return Err(NutError::bad(nut::ALREADY_SPENT, "token already spent")),
            Err(e) => return Err(self.ehash_store_failed("eHash redemption", e)),
        }
        self.state.push_entries(entries);
        self.state
            .pay_scripts
            .insert(account, ScriptHex(script.to_vec()));
        self.ehash_redeeming.insert(account);
        tracing::info!(redeem_id = %id.hex(), sats = sum, "eHash redemption queued");
        Ok(r)
    }

    /// `GET /ehash/redeem/:id`'s body.
    pub fn redemption_status(
        st: &crate::store::Store,
        id: &Key32,
    ) -> anyhow::Result<Option<Value>> {
        let Some(r) = st.ehash_redemption(id)? else {
            return Ok(None);
        };
        let paid = st.ehash_redemption_payment(&cashu::redemption_account(id))?;
        let mut b = Self::redemption_body(&r);
        // A distribution recorded but not yet sent (`built`), or waiting for its signer
        // (`psbt`), has not paid anything yet.
        let sent = paid
            .as_ref()
            .filter(|(_, status)| !matches!(status.as_str(), "built" | "psbt"));
        b["status"] = json!(match (&paid, sent) {
            (_, Some(_)) => "paid",
            (Some(_), None) => "pending",
            (None, _) => "queued",
        });
        b["txid"] = json!(sent.map(|(t, _)| hubledger::btc::display_hex(&t.0)));
        b["confirmed"] = json!(sent.is_some_and(|(_, s)| s == "confirmed"));
        Ok(Some(b))
    }

    /// `GET /ehash/:npub`'s body, read off the lock: `mode`, `mintable`,
    /// `positive_since` and the binding come from the engine. A page of the miner's
    /// issuances, oldest first, after `after` (an issuance's `seq`).
    #[allow(clippy::too_many_arguments)]
    pub fn ehash_miner_body(
        st: &crate::store::Store,
        npub: &Key32,
        mode: PayoutMode,
        binding: Option<Value>,
        mintable: u64,
        positive_since: Option<u64>,
        days: &BTreeMap<u32, String>,
        after: i64,
        limit: usize,
    ) -> anyhow::Result<Value> {
        let mut issuances = Vec::new();
        let page = st.ehash_issuances_after(npub, after, limit.saturating_add(1))?;
        let truncated = page.len() > limit;
        let mut next_after = None;
        for iss in page.into_iter().take(limit) {
            next_after = Some(iss.seq);
            let rows = st.ehash_blinded_of(&iss.id)?;
            let outputs: Vec<Value> = rows
                .iter()
                .map(|r| {
                    json!({
                        "amount": r.amount,
                        "id": days.get(&r.keyset_day),
                        "B_": hex::encode(r.b),
                        "C_": hex::encode(r.c),
                        "dleq": { "e": hex::encode(r.dleq_e), "s": hex::encode(r.dleq_s) },
                    })
                })
                .collect();
            let parts = st.entry_parts(&iss.ledger_entry_ids, npub)?;
            issuances.push(json!({
                "seq": iss.seq,
                "issuance_id": iss.id.hex(),
                "keyset": days.get(&iss.keyset_day),
                "keyset_day": iss.keyset_day,
                "sats": iss.sats,
                "parts": { "federation": parts.0, "upstream": parts.1 },
                "outputs": outputs,
                "ledger_entry_ids": iss.ledger_entry_ids,
                "auth_event": iss.auth_event.get("event"),
                "auth_body": iss.auth_event.get("body"),
                "unix_ms": iss.unix_ms,
            }));
        }
        Ok(json!({
            "npub": hubledger::keys::npub_encode(npub),
            "mode": mode.as_str(),
            "binding": binding,
            "mintable_sats": mintable,
            "positive_since_ms": positive_since,
            "issuances": issuances,
            "truncated": truncated,
            "next_after": if truncated { next_after } else { None },
        }))
    }

    /// `GET /ehash/liabilities`'s body, read off the lock.
    pub fn ehash_liabilities_body(
        st: &crate::store::Store,
        mint: &Mint,
        today: u32,
    ) -> anyhow::Result<Value> {
        // One read transaction: the counters, the account and the lists' last `seq`s
        // agree, and an auditor sums each list up to its `max_*_seq` only.
        let snap = st.ehash_liabilities_snapshot()?;
        let balance = snap.balance;
        let (mut issued, mut burned) = (0u64, 0u64);
        let keysets: Vec<Value> = snap
            .keysets
            .iter()
            .map(|(k, max_issued, max_spent)| {
                issued = issued.saturating_add(k.issued_sats);
                burned = burned.saturating_add(k.burned_sats);
                json!({
                    "id": k.id,
                    "day": k.day,
                    "active": k.day == today,
                    "keys_hash": hex::encode(cashu::keys_hash(&mint.keyset(k.day).public_keys())),
                    "issued_sats": k.issued_sats,
                    "burned_sats": k.burned_sats,
                    "max_issued_seq": max_issued,
                    "max_spent_seq": max_spent,
                })
            })
            .collect();
        Ok(json!({
            "ehash_account_balance_sats": balance,
            "total_issued_sats": issued,
            "total_burned_sats": burned,
            "outstanding_sats": issued.saturating_sub(burned),
            "keysets": keysets,
        }))
    }
}

/// A keyset as NUT-01 serves it.
pub fn keys_json(ks: &Keyset) -> Value {
    let keys: serde_json::Map<String, Value> = ks
        .public_keys()
        .iter()
        .map(|(a, p)| (a.to_string(), json!(hex::encode(p.serialize()))))
        .collect();
    json!({ "id": ks.id, "unit": cashu::UNIT, "active": true, "input_fee_ppk": 0, "keys": keys })
}

/// `id` as NUT-00 serializes it.
pub fn keyset_id(id: &str) -> Option<KeysetIdStr> {
    KeysetIdStr::parse(id).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_id_names_one_keyset() {
        let mut days = BTreeMap::new();
        days.insert(1, format!("01{}", "a".repeat(64)));
        days.insert(2, format!("01{}", "b".repeat(64)));
        assert_eq!(keyset_day(&days, &days[&1].clone()), Some(1));
        assert_eq!(keyset_day(&days, &days[&2][..16]), Some(2));
        assert_eq!(keyset_day(&days, "01aa"), None);
        days.insert(3, format!("01{}{}", "a".repeat(14), "c".repeat(50)));
        assert_eq!(keyset_day(&days, &days[&1][..16]), None, "ambiguous");
    }

    /// A retried request's signatures come in its own outputs' order.
    #[test]
    fn stored_rows_follow_the_retried_outputs_order() {
        let id = KeysetIdStr::parse(&format!("01{}", "a".repeat(64))).unwrap();
        let pt = |s: &str| Point(cashu::hash_to_curve(s.as_bytes()).unwrap());
        let msg = |s: &str, amount: u64| BlindedMessage {
            amount,
            id,
            b: pt(s),
        };
        let row = |s: &str, amount: u64, i: u32| BlindRow {
            seq: i as i64 + 1,
            b: pt(s).0.serialize(),
            keyset_day: 1,
            amount,
            c: pt("c").0.serialize(),
            dleq_e: [1; 32],
            dleq_s: [2; 32],
            origin: Key32([3; 32]),
            output_idx: i,
            unix_ms: 0,
            listed: true,
        };
        let rows = vec![row("x", 1, 0), row("y", 2, 1)];
        let again = in_order(rows.clone(), &[msg("y", 2), msg("x", 1)]);
        assert_eq!(again, vec![rows[1].clone(), rows[0].clone()]);
        // Not the same outputs: the stored order.
        assert_eq!(in_order(rows.clone(), &[msg("z", 2), msg("x", 1)]), rows);
    }

    #[test]
    fn a_mint_takes_the_federation_part_first() {
        assert_eq!(
            take_parts(70, 50, 100),
            [(Path::Federation, 70), (Path::Upstream, 30)]
        );
        assert_eq!(
            take_parts(-5, 200, 100),
            [(Path::Federation, 0), (Path::Upstream, 100)]
        );
        assert_eq!(
            take_parts(500, 0, 100),
            [(Path::Federation, 100), (Path::Upstream, 0)]
        );
    }
}
