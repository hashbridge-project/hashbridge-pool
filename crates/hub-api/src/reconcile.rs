//! `hb-hub reconcile` (B9, amendment 62): hold what the wallet spent to the hub's database, and
//! let an operator account for what the database does not know. A hub whose database is older
//! than its wallet froze its payments and its ledger (`engine::anchor`); this reads the wallet
//! and the chain, says what they hold that the database lacks, and with the operator's word
//! writes it in:
//!
//! - `--adopt`: a payment the chain has and the database lost is written back, its miners
//!   debited what it paid them. So is a move of the wallet's coins between its own addresses.
//! - `--ignore-operator-spend`: a spend that paid no miner was the operator's own.
//! - `--void-conflicted`: a recorded payment that can never confirm is credited back.
//!
//! Payments start again only once nothing is left unaccounted for. Nothing is taken from a block
//! a reorganisation could still take away: what is adopted, what voids a payment and the anchor
//! the next payment spends are all [`PAYMENT_FINALITY`] blocks deep.

use crate::chain::{anchor_outputs, match_vouts, tx_inputs, tx_of, OutPoint, ScanAsk, WalletScan};
use crate::chain::{AnchorSeen, PAYMENT_FINALITY};
use crate::state::{Distribution, DistributionOutput, EntryKind, HubState, LedgerEntry};
use crate::store::{witnessed_allocations, Meta, Store, Witnessed};
use anyhow::{bail, Context, Result};
use hubledger::btc::display_hex;
use hubledger::{Hash32, Key32, Path};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The wallet and the chain behind it, as `hb-hub reconcile` reads them.
pub trait WalletView {
    fn anchor_script(&self) -> Result<Vec<u8>>;
    fn scan(&self, ask: &ScanAsk) -> Result<WalletScan>;
    /// A transaction the wallet knows, and the height of its block.
    fn tx(&self, txid: &Hash32) -> Result<Option<(Vec<u8>, Option<u32>)>>;
    /// Whether the wallet can spend an output paying `script`.
    fn is_mine(&self, script: &[u8]) -> Result<bool>;
}

/// What the operator asked for.
#[derive(Debug, Clone, Default)]
pub struct Ask {
    /// Say what would be done, and write nothing.
    pub dry_run: bool,
    pub adopt: bool,
    pub void_conflicted: Vec<Key32>,
    pub ignore_operator_spend: Vec<Key32>,
    /// The highest snapshot number a relay, the node or an auditor holds from this hub.
    pub snapshot_seq: Option<u32>,
}

/// What was found and done.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub lines: Vec<String>,
    /// What is still unaccounted for. Payments stay frozen while there is any.
    pub open: Vec<String>,
}

/// Where the wallet pays itself, beside its own addresses.
pub struct Own<'a> {
    pub payout_script: &'a [u8],
    pub cold_script: Option<&'a [u8]>,
    pub witness_file: Option<&'a std::path::Path>,
    pub now_ms: u64,
}

struct Unknown {
    txid: Key32,
    raw: Vec<u8>,
    height: Option<u32>,
}

/// Hold `wallet` to `store`, whose saved state is `state` and `meta`, and do what `ask` says.
pub fn reconcile(
    store: &mut Store,
    state: &mut HubState,
    meta: Meta,
    wallet: &dyn WalletView,
    own: &Own<'_>,
    ask: &Ask,
) -> Result<Report> {
    let mut rep = Report::default();
    if let Some(seq) = store.check_journal()? {
        bail!("spend journal entry {seq} was altered: this database is not to be trusted");
    }
    let (payments, ledger) = store.frozen()?;
    rep.lines.push(match &payments {
        Some(r) => format!("payments are frozen: {r}"),
        None => "payments are not frozen".into(),
    });
    let script = wallet.anchor_script()?;
    match store.anchor_script()? {
        Some(s) if s != script => bail!(
            "this wallet derives another anchor than the one the database holds: it is not the \
             wallet the hub paid from"
        ),
        Some(_) => {}
        None if ask.dry_run => {}
        None => store.put_anchor_script(&script)?,
    }
    let anchor = store.anchor_outpoint()?;
    let scan = wallet.scan(&ScanAsk {
        anchor_script: script.clone(),
        since: store.reconciled_height()?,
        anchor,
        history: true,
    })?;

    for txid in &ask.ignore_operator_spend {
        ignore(
            store, state, wallet, own, &script, anchor, txid, ask, &mut rep,
        )?;
    }
    let mut unknown = unknown_spends(store, wallet, &scan, &ask.ignore_operator_spend)?;
    unknown.sort_by_key(|u| u.height.unwrap_or(u32::MAX));
    let mut settled: Vec<Key32> = ask.ignore_operator_spend.clone();
    for u in &unknown {
        if one(
            store, state, meta, wallet, own, &script, u, &scan, ask, &mut rep,
        )? {
            settled.push(u.txid);
        }
    }
    for txid in &ask.void_conflicted {
        void(store, wallet, &script, txid, &settled, ask, own, &mut rep)?;
    }

    // What the operator said is theirs, now or in an earlier run.
    let mut theirs = store.ignored_spends()?;
    if ask.dry_run {
        for t in &ask.ignore_operator_spend {
            if !of_the_hub(store, anchor, t)? {
                theirs.push(*t);
            }
        }
    }
    // The anchor the next payment spends: the unspent end of the chain of anchors.
    let paid = store.distribution_count()? > 0;
    let live = live_anchor(store, wallet, &script, anchor, &settled, &theirs)?;
    match (anchor, live) {
        (_, Live::Open(why)) => rep.open.push(why),
        (a, Live::At(l)) if a != Some(l) => {
            rep.lines.push(format!("the wallet's anchor is {l}"));
            if !ask.dry_run {
                store.put_anchor_outpoint(&l)?;
            }
        }
        (_, Live::Gone) => {
            rep.lines.push(
                "the wallet's anchor was spent and no other made: the wallet makes a new one"
                    .into(),
            );
            if !ask.dry_run {
                store.lose_anchor(scan.tip)?;
            }
        }
        (Some(a), Live::None) if scan.anchor != Some(AnchorSeen::Unspent) => rep.open.push(
            format!("the anchor {a} is not unspent, and no other is in a block yet"),
        ),
        (None, Live::None) if paid && !store.anchor_baseline()? => {
            if ask.adopt {
                rep.lines.push(
                    "the payments made before there was an anchor are taken as they are recorded"
                        .into(),
                );
                if !ask.dry_run {
                    store.put_anchor_baseline(scan.tip)?;
                }
            } else {
                rep.open.push(
                    "this database paid before the hub kept a payment anchor: check that its \
                     payments are the wallet's, then --adopt them"
                        .into(),
                );
            }
        }
        _ => {}
    }

    if ledger.is_some() {
        snapshot_numbers(store, state, ask, &mut rep)?;
    }
    if rep.open.is_empty() {
        if payments.is_some() || ledger.is_some() {
            rep.lines
                .push("everything is accounted for: payments open again".into());
        }
        if !ask.dry_run {
            store.put_reconciled_height(scan.tip.saturating_sub(PAYMENT_FINALITY))?;
            store.unfreeze()?;
        }
    }
    Ok(rep)
}

fn unknown_spends(
    store: &Store,
    wallet: &dyn WalletView,
    scan: &WalletScan,
    ignored: &[Key32],
) -> Result<Vec<Unknown>> {
    let mut found: BTreeMap<Key32, Option<u32>> = BTreeMap::new();
    for s in &scan.spends {
        found.insert(Key32(s.txid), s.height);
    }
    for t in &scan.touched {
        found.entry(Key32(*t)).or_insert(None);
    }
    if let Some(AnchorSeen::SpentBy(t)) = scan.anchor {
        found.entry(Key32(t)).or_insert(None);
    }
    let mut out = Vec::new();
    for (txid, height) in found {
        if ignored.contains(&txid) || store.knows_spend(&txid)? {
            continue;
        }
        let (raw, at) = wallet
            .tx(&txid.0)?
            .with_context(|| format!("the wallet does not have {}", display_hex(&txid.0)))?;
        out.push(Unknown {
            txid,
            raw,
            height: height.or(at),
        });
    }
    Ok(out)
}

/// Whose each script is, by the accounts the database pays now and those it paid.
fn miners_by_script(state: &HubState) -> BTreeMap<Vec<u8>, Vec<Key32>> {
    let mut m: BTreeMap<Vec<u8>, Vec<Key32>> = BTreeMap::new();
    let mut add = |script: &[u8], npub: Key32| {
        let of = m.entry(script.to_vec()).or_default();
        if !script.is_empty() && !of.contains(&npub) {
            of.push(npub);
        }
    };
    for (npub, s) in &state.pay_scripts {
        add(&s.0, *npub);
    }
    for o in state.distributions.iter().flat_map(|d| &d.outputs) {
        add(&o.script, o.npub);
    }
    m
}

/// Whether `script` is one the hub moves its own coins to: its payout address, cold storage, or
/// its anchor's.
fn hubs_own(script: &[u8], own: &Own<'_>, anchor: &[u8]) -> bool {
    script == anchor || script == own.payout_script || Some(script) == own.cold_script
}

/// A transaction the database has no record of. Whether it is accounted for now.
#[allow(clippy::too_many_arguments)]
fn one(
    store: &mut Store,
    state: &mut HubState,
    meta: Meta,
    wallet: &dyn WalletView,
    own: &Own<'_>,
    anchor: &[u8],
    u: &Unknown,
    scan: &WalletScan,
    ask: &Ask,
    rep: &mut Report,
) -> Result<bool> {
    let shown = display_hex(&u.txid.0);
    let tx = tx_of(&u.raw).with_context(|| format!("{shown} cannot be read"))?;
    let miners = miners_by_script(state);
    let bears_anchor = !anchor_outputs(&u.raw, anchor).is_empty();
    let where_ = match u.height {
        Some(h) => format!("in block {h}"),
        None => "in no block".into(),
    };
    rep.lines.push(format!(
        "{shown}, {where_}, spends the wallet's coins and is not in the database{}",
        if bears_anchor {
            ": a payment of the hub's, by its anchor"
        } else {
            ""
        }
    ));
    // Its outputs to others than the wallet. The anchor it made is the hub's, whoever mines to that
    // address; any other output to a miner's script may be what they were owed, at an address of
    // the hub's own too: taken for a move of the wallet's coins, it would be paid again.
    let made = anchor_outputs(&u.raw, anchor).first().copied();
    let mut outputs = Vec::new();
    let mut unclear = None;
    for (vout, o) in tx.outputs.iter().enumerate() {
        let miner = miners.contains_key(&o.script);
        let hubs = hubs_own(&o.script, own, anchor);
        let ours = made == Some(vout as u32) || (!miner && (hubs || wallet.is_mine(&o.script)?));
        if !ours {
            // A sweep to cold storage, or change, of a transaction that no anchor shows to be a
            // payment.
            if miner && hubs && !bears_anchor {
                unclear.get_or_insert(o.value);
            }
            let who = match miners.get(&o.script).map(Vec::as_slice) {
                Some([one]) => hubledger::keys::npub_encode(one),
                Some(_) => "several miners on one script".into(),
                None => "no miner this database knows".into(),
            };
            rep.lines.push(format!("  {} sats to {who}", o.value));
            outputs.push((vout as u32, o.clone()));
        }
    }
    if u.height.is_none() {
        // A wallet keeps what a block's transaction replaced, a fee bump of the one that
        // confirmed say. Once that is final it is nothing to account for.
        let (tip, spent) = spenders(wallet, anchor)?;
        let by = tx_inputs(&u.raw)
            .unwrap_or_default()
            .iter()
            .filter_map(|i| spent.get(i).copied())
            .min_by_key(|(_, h)| *h);
        match by {
            Some((t, h)) if deep(tip, h) => rep.lines.push(format!(
                "  it never can confirm: {} in block {h} spent its coins",
                display_hex(&t.0)
            )),
            Some((t, h)) => rep.open.push(format!(
                "{shown} was replaced by {} in block {h}: wait until that is {PAYMENT_FINALITY} \
                 blocks deep",
                display_hex(&t.0)
            )),
            None => rep.open.push(format!(
                "{shown} is in no block: wait until it is, or until it can never be"
            )),
        }
        return Ok(false);
    }
    if !ask.adopt {
        rep.open.push(if outputs.is_empty() || bears_anchor {
            format!("{shown}: --adopt writes it back")
        } else {
            format!(
                "{shown}: --adopt if the hub paid miners with it, \
                 --ignore-operator-spend {shown} if you did something else"
            )
        });
        return Ok(false);
    }
    let height = u.height.unwrap_or(scan.tip);
    if !deep(scan.tip, height) {
        rep.open.push(format!(
            "{shown} is in block {height}, which could still be reorganised away: --adopt it once \
             that is {PAYMENT_FINALITY} blocks deep"
        ));
        return Ok(false);
    }
    if outputs.is_empty() {
        rep.lines
            .push("  it moves the wallet's own coins: adopted".to_string());
        if !ask.dry_run {
            store.put_operator_spend(&u.txid, &u.raw, own.now_ms)?;
        }
        return Ok(true);
    }
    // Whom it paid: what the witness file says, or else whose the scripts are.
    let witnessed = match own.witness_file.filter(|f| f.exists()) {
        Some(f) => witnessed_allocations(f, &u.txid)?,
        None => None,
    };
    let total: i64 = outputs.iter().map(|(_, o)| o.value as i64).sum();
    let settles: Vec<Witnessed> = match witnessed {
        Some(w) => match place_witnessed(w, &outputs, &miners) {
            Ok(w) => w,
            Err(why) => {
                rep.open.push(format!(
                    "{shown}: the witness file's amounts are not what it paid: {why}"
                ));
                return Ok(false);
            }
        },
        None => {
            if let Some(sats) = unclear {
                rep.open.push(format!(
                    "{shown} moves {sats} sats to an address of the hub's that a miner is paid at \
                     too, and bears no payment anchor: set wallet.witness_file to the hub's \
                     witness file if it paid that miner, or --ignore-operator-spend {shown} if it \
                     moved the wallet's own coins"
                ));
                return Ok(false);
            }
            let mut s = Vec::new();
            for (_, o) in &outputs {
                let Some([npub]) = miners.get(&o.script).map(Vec::as_slice) else {
                    rep.open.push(format!(
                        "{shown} pays {} sats to a script that is not one miner's this database \
                         knows ({}): set wallet.witness_file to the hub's witness file, or \
                         --ignore-operator-spend it",
                        o.value,
                        hex::encode(&o.script)
                    ));
                    return Ok(false);
                };
                s.extend(split_paths(state, npub, o.value as i64).into_iter().map(
                    |(npub, path, sats)| Witnessed {
                        npub,
                        path,
                        sats,
                        script: Some(o.script.clone()),
                    },
                ));
            }
            s
        }
    };
    let entries: Vec<LedgerEntry> = settles
        .iter()
        .map(|w| LedgerEntry {
            npub: w.npub,
            path: w.path,
            kind: EntryKind::Payout,
            sats: -w.sats,
            block_hash: None,
            snapshot_seq: None,
            txid: Some(u.txid),
            created_ms: own.now_ms,
            period_day: None,
        })
        .collect();
    let d = Distribution {
        txid: u.txid,
        created_ms: own.now_ms,
        outputs: paid_rows(&settles, &u.raw)?,
    };
    rep.lines.push(format!(
        "  adopted: {} sats debited from {} accounts",
        total,
        settles
            .iter()
            .map(|s| s.npub)
            .collect::<BTreeSet<_>>()
            .len()
    ));
    if !ask.dry_run {
        store.adopt_distribution(&d, &entries, &u.raw, height, meta)?;
    }
    state.distributions.push(d);
    state.push_entries(entries);
    Ok(true)
}

/// The transaction that spent each coin, and the height of its block.
type Spenders = HashMap<OutPoint, (Key32, u32)>;

/// The tip, and every coin that a transaction of the wallet's in a block spent, of any age.
fn spenders(wallet: &dyn WalletView, anchor: &[u8]) -> Result<(u32, Spenders)> {
    let all = wallet.scan(&ScanAsk {
        anchor_script: anchor.to_vec(),
        since: None,
        anchor: None,
        history: false,
    })?;
    let mut spent = HashMap::new();
    for s in &all.spends {
        let Some(h) = s.height else { continue };
        let Some((raw, _)) = wallet.tx(&s.txid)? else {
            continue;
        };
        for i in tx_inputs(&raw).unwrap_or_default() {
            spent.insert(i, (Key32(s.txid), h));
        }
    }
    Ok((all.tip, spent))
}

/// Whether block `height` is deep enough at `tip` that what it holds is final.
fn deep(tip: u32, height: u32) -> bool {
    tip.saturating_add(1) >= height.saturating_add(PAYMENT_FINALITY)
}

/// Hold what the witness file says a payment settled, `w`, to what it paid on chain: each script
/// of `outputs` got exactly what the miners on it were owed, account by account. Each entry
/// comes back with the script it was paid to: what the witness file says, or else the one the
/// database knows as the miner's, or else the only one its amount fits. An error says what does
/// not fit: a payment is never put down to a miner by its total alone, nor to one on a script that
/// the database knows only as another's.
fn place_witnessed(
    w: Vec<Witnessed>,
    outputs: &[(u32, hubledger::btc::TxOut)],
    miners: &BTreeMap<Vec<u8>, Vec<Key32>>,
) -> std::result::Result<Vec<Witnessed>, String> {
    let sats = |s: i64| u64::try_from(s).unwrap_or(0);
    // What is left to account for of each script, and of each miner not placed yet.
    let mut left: BTreeMap<&[u8], u64> = BTreeMap::new();
    for (_, o) in outputs {
        *left.entry(&o.script).or_default() += o.value;
    }
    let mut owed: BTreeMap<Key32, u64> = BTreeMap::new();
    let mut place: BTreeMap<Key32, Vec<u8>> = BTreeMap::new();
    for a in &w {
        *owed.entry(a.npub).or_default() += sats(a.sats);
        let Some(script) = &a.script else { continue };
        if place
            .insert(a.npub, script.clone())
            .is_some_and(|s| s != *script)
        {
            return Err(format!(
                "{} is paid on two scripts",
                hubledger::keys::npub_encode(&a.npub)
            ));
        }
    }
    for npub in owed.keys() {
        let known: Vec<&[u8]> = left
            .keys()
            .filter(|s| miners.get(**s).is_some_and(|m| m.contains(npub)))
            .copied()
            .collect();
        if let ([script], false) = (&known[..], place.contains_key(npub)) {
            place.insert(*npub, script.to_vec());
        }
    }
    let take = |left: &mut BTreeMap<&[u8], u64>, npub: &Key32, script: &[u8], n: u64| {
        let who = hubledger::keys::npub_encode(npub);
        if miners.get(script).is_some_and(|m| !m.contains(npub)) {
            return Err(format!(
                "{who} would be who was paid at {}, which this database knows as another miner's. \
                 If the script moved to them since, let the hub take their payout binding first",
                hex::encode(script)
            ));
        }
        match left.get_mut(script) {
            Some(l) if *l >= n => {
                *l -= n;
                Ok(())
            }
            Some(l) => Err(format!(
                "{who} was owed {n} sats and its script got {l} it could be paid from"
            )),
            None => Err(format!("{who} was owed {n} sats and its script got none")),
        }
    };
    for (npub, script) in &place {
        take(&mut left, npub, script, owed[npub])?;
    }
    // Miners whose script nothing names: by an amount that fits one of them and one script only,
    // or, with one script left, all of them on it.
    loop {
        left.retain(|_, l| *l > 0);
        let lost: Vec<(Key32, u64)> = owed
            .iter()
            .filter(|(k, _)| !place.contains_key(*k))
            .map(|(k, n)| (*k, *n))
            .collect();
        if lost.is_empty() {
            break;
        }
        let fits = left.iter().find_map(|(script, l)| {
            let mut who = lost.iter().filter(|(_, n)| n == l);
            let only = who.next().filter(|_| who.next().is_none())?;
            (left.values().filter(|x| *x == l).count() == 1).then(|| (only.0, script.to_vec()))
        });
        let placed: Vec<(Key32, Vec<u8>)> = match fits {
            Some(p) => vec![p],
            None if left.len() == 1 => {
                let script = left.keys().next().map(|s| s.to_vec()).unwrap_or_default();
                lost.iter().map(|(k, _)| (*k, script.clone())).collect()
            }
            None => {
                return Err(format!(
                    "{} of its miners are on scripts this database does not know, and their \
                     amounts do not tell which",
                    lost.len()
                ))
            }
        };
        for (npub, script) in placed {
            take(&mut left, &npub, &script, owed[&npub])?;
            place.insert(npub, script);
        }
    }
    if let Some((script, l)) = left.iter().next() {
        return Err(format!(
            "it paid {l} sats to {} that no miner was owed",
            hex::encode(script)
        ));
    }
    Ok(w.into_iter()
        .map(|a| Witnessed {
            script: place.get(&a.npub).cloned(),
            ..a
        })
        .collect())
}

/// A row for each miner the payment `raw` paid, with what it was paid and the output that did:
/// miners on one script share one, or have one each ([`match_vouts`]).
fn paid_rows(settles: &[Witnessed], raw: &[u8]) -> Result<Vec<DistributionOutput>> {
    let mut paid: BTreeMap<(Key32, &[u8]), u64> = BTreeMap::new();
    for a in settles {
        *paid
            .entry((a.npub, a.script.as_deref().unwrap_or_default()))
            .or_default() += a.sats.max(0) as u64;
    }
    let wanted: Vec<(&[u8], u64)> = paid.iter().map(|((_, s), n)| (*s, *n)).collect();
    let vouts = match_vouts(raw, &wanted).context("a miner's payout is in none of its outputs")?;
    let mut rows: Vec<DistributionOutput> = paid
        .iter()
        .zip(vouts)
        .map(|(((npub, script), sats), vout)| DistributionOutput {
            vout,
            npub: *npub,
            script: script.to_vec(),
            sats: *sats,
        })
        .collect();
    rows.sort_by_key(|r| r.vout);
    Ok(rows)
}

/// What an account was paid, by path: what each path owes it first, the rest on the
/// federation's.
fn split_paths(state: &HubState, npub: &Key32, sats: i64) -> Vec<(Key32, Path, i64)> {
    let up = state.path_balance(npub, Path::Upstream).max(0);
    let fed = state.path_balance(npub, Path::Federation).max(0).min(sats);
    let up = up.min(sats - fed);
    let fed = sats - up;
    [(Path::Federation, fed), (Path::Upstream, up)]
        .into_iter()
        .filter(|(_, s)| *s > 0)
        .map(|(p, s)| (*npub, p, s))
        .collect()
}

/// Whether `txid` is a payment the hub recorded, or made the anchor it holds: not the operator's
/// to call their own.
fn of_the_hub(store: &Store, held: Option<OutPoint>, txid: &Key32) -> Result<bool> {
    Ok(held.is_some_and(|a| a.txid == txid.0) || store.journal_origin(txid)?.is_some())
}

/// Take `txid` for the operator's own, now and in every later run. One adopted before, as a move of
/// the wallet's own coins, may still be said to be theirs.
#[allow(clippy::too_many_arguments)]
fn ignore(
    store: &mut Store,
    state: &HubState,
    wallet: &dyn WalletView,
    own: &Own<'_>,
    anchor: &[u8],
    held: Option<OutPoint>,
    txid: &Key32,
    ask: &Ask,
    rep: &mut Report,
) -> Result<()> {
    let shown = display_hex(&txid.0);
    let (raw, _) = wallet
        .tx(&txid.0)?
        .with_context(|| format!("the wallet does not have {shown}"))?;
    if of_the_hub(store, held, txid)? {
        rep.lines.push(format!(
            "{shown} is in the database already, as the hub's own: it is not ignored"
        ));
        return Ok(());
    }
    if store.ignored_spends()?.contains(txid) {
        rep.lines
            .push(format!("{shown} is in the database already"));
        return Ok(());
    }
    let miners = miners_by_script(state);
    let tx = tx_of(&raw).with_context(|| format!("{shown} cannot be read"))?;
    // One that bears the anchor is a payment, at whatever address of the hub's a miner is paid;
    // without, what goes to one is the operator's to say.
    let made = anchor_outputs(&raw, anchor).first().copied();
    if let Some((_, o)) = tx.outputs.iter().enumerate().find(|(vout, o)| {
        made != Some(*vout as u32)
            && miners.contains_key(&o.script)
            && (made.is_some() || !hubs_own(&o.script, own, anchor))
    }) {
        bail!(
            "{shown} pays a miner {} sats: it is a payment to --adopt, and ignoring it would \
             pay them again",
            o.value
        );
    }
    if made.is_some() {
        rep.lines.push(format!(
            "{shown} bears the hub's payment anchor and pays no miner this database knows"
        ));
    }
    rep.lines
        .push(format!("{shown} is taken as the operator's own"));
    if !ask.dry_run {
        store.put_ignored_spend(txid, &raw, own.now_ms)?;
    }
    Ok(())
}

/// Credit back a recorded payment that never can confirm: every transaction it could still be,
/// one the external signer has yet to sign included, spends a coin that a recorded transaction,
/// final in the chain, spent. A fee bump may spend coins the first does not, and losing one of
/// those leaves the first as good as it was.
#[allow(clippy::too_many_arguments)]
fn void(
    store: &mut Store,
    wallet: &dyn WalletView,
    anchor: &[u8],
    txid: &Key32,
    settled: &[Key32],
    ask: &Ask,
    own: &Own<'_>,
    rep: &mut Report,
) -> Result<()> {
    let shown = display_hex(&txid.0);
    let variants = store.payment_variants(txid)?;
    if variants.is_empty() {
        bail!("{shown} is no payment this database holds the transaction of");
    }
    // By whichever of its transactions the operator names it: the debits are the payment's.
    let owed = match store.payment_debits(txid)? {
        Some((status, _)) if status == "replaced" => {
            rep.lines
                .push(format!("{shown}: its miners were credited again before"));
            return Ok(());
        }
        Some((_, sats)) if sats > 0 => sats,
        _ => bail!("{shown} paid no miner: there is nobody to credit, and nothing was voided"),
    };
    let origin = store.journal_origin(txid)?.unwrap_or(*txid);
    let (tip, spent) = spenders(wallet, anchor)?;
    for (by, h) in spent.values().copied().collect::<BTreeSet<_>>() {
        if by == *txid
            || variants.iter().any(|(t, _)| *t == by)
            || store.journal_origin(&by)? == Some(origin)
        {
            bail!(
                "{shown} is in block {h}{}: it was paid",
                if by == *txid {
                    String::new()
                } else {
                    format!(", as {}", display_hex(&by.0))
                }
            );
        }
    }
    let mut replaced_by = BTreeSet::new();
    for (variant, raw) in &variants {
        let by: BTreeSet<(Key32, u32)> = tx_inputs(raw)
            .unwrap_or_default()
            .iter()
            .filter_map(|i| spent.get(i).copied())
            .collect();
        if by.is_empty() {
            bail!(
                "no transaction in a block spends the coins of {}: {shown} can still confirm",
                display_hex(&variant.0)
            );
        }
        let mut known = Vec::new();
        for (t, h) in &by {
            if settled.contains(t) || store.knows_spend(t)? {
                known.push((*t, *h));
            }
        }
        if let Some((t, _)) = known.iter().find(|(_, h)| deep(tip, *h)) {
            replaced_by.insert(*t);
            continue;
        }
        rep.open.push(match (known.first(), by.first()) {
            (Some((t, h)), _) => format!(
                "{shown} was replaced by {} in block {h}: void it once that is \
                 {PAYMENT_FINALITY} blocks deep",
                display_hex(&t.0)
            ),
            (None, Some((t, _))) => format!(
                "{shown} was replaced by {}, which has to be accounted for first",
                display_hex(&t.0)
            ),
            (None, None) => format!("{shown} can still confirm"),
        });
        return Ok(());
    }
    rep.lines.push(format!(
        "{shown} was replaced by {} and never can confirm: its miners are credited again, \
         {owed} sats",
        replaced_by
            .iter()
            .map(|t| display_hex(&t.0))
            .collect::<Vec<_>>()
            .join(" and ")
    ));
    if !ask.dry_run {
        let (credited, _) = store.void_payment(txid, own.now_ms)?;
        let sats: i64 = credited.iter().map(|e| e.sats).sum();
        if sats != owed {
            bail!("{shown}: {sats} sats were credited again, not the {owed} it debited");
        }
    }
    Ok(())
}

/// Where the chain of the wallet's anchors ends ([`live_anchor`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Live {
    /// In this output, unspent and final.
    At(OutPoint),
    /// In a transaction that spent the last and made no other, final too.
    Gone,
    /// No chain the database knows is in a block.
    None,
    /// It cannot be told yet, or not until an operator says more.
    Open(String),
}

/// The end of the chain of the wallet's anchors, on the main chain: from the first anchor the
/// database recorded, or the one it holds (`current`), each spent by a transaction accounted for
/// that made the next. An output that merely pays the anchor's script [`ANCHOR_SATS`] is none:
/// anyone can make one, and a payment spending it could confirm beside another hub's that spends
/// the real one. A database that lost even the first anchor starts from the wallet's own
/// transaction that made one, spending no anchor, that all others follow.
///
/// A chain of the wallet's own that is not the database's is another hub's, and while it has an
/// end that hub can pay from it: whatever the database holds, that is never passed over. `theirs`
/// are transactions that the operator says they made: an output of one that nothing spent is no
/// hub's.
///
/// [`ANCHOR_SATS`]: crate::chain::ANCHOR_SATS
fn live_anchor(
    store: &Store,
    wallet: &dyn WalletView,
    script: &[u8],
    current: Option<OutPoint>,
    settled: &[Key32],
    theirs: &[Key32],
) -> Result<Live> {
    struct Seen {
        height: u32,
        makes: Option<OutPoint>,
        inputs: Vec<OutPoint>,
        /// It spends the wallet's coins, and is accounted for.
        ours: bool,
        known: bool,
    }
    let all = wallet.scan(&ScanAsk {
        anchor_script: script.to_vec(),
        since: None,
        anchor: None,
        history: true,
    })?;
    let ours: BTreeSet<Hash32> = all.spends.iter().map(|s| s.txid).collect();
    let mut seen: BTreeMap<Hash32, Seen> = BTreeMap::new();
    for t in all.touched.iter().chain(&ours) {
        if seen.contains_key(t) {
            continue;
        }
        let Some((raw, Some(height))) = wallet.tx(t)? else {
            continue;
        };
        seen.insert(
            *t,
            Seen {
                height,
                makes: anchor_outputs(&raw, script).first().map(|vout| OutPoint {
                    txid: *t,
                    vout: *vout,
                }),
                inputs: tx_inputs(&raw).unwrap_or_default(),
                ours: ours.contains(t),
                known: settled.contains(&Key32(*t)) || store.knows_spend(&Key32(*t))?,
            },
        );
    }
    let mut spender: HashMap<OutPoint, Hash32> = HashMap::new();
    for (t, s) in &seen {
        for i in &s.inputs {
            spender.insert(*i, *t);
        }
    }

    let mut roots: BTreeSet<Hash32> = store.anchor_roots()?.iter().map(|k| k.0).collect();
    roots.extend(current.map(|a| a.txid));
    roots.retain(|t| seen.contains_key(t));
    if roots.is_empty() && current.is_some() {
        return Ok(Live::None);
    }
    // Where the wallet itself began a chain, the database's or not.
    let anchors: BTreeSet<OutPoint> = seen
        .values()
        .filter(|s| s.ours)
        .filter_map(|s| s.makes)
        .collect();
    let mut firsts: Vec<(Hash32, OutPoint)> = seen
        .iter()
        .filter(|(_, s)| s.ours && s.known && !s.inputs.iter().any(|i| anchors.contains(i)))
        .filter_map(|(t, s)| s.makes.map(|o| (*t, o)))
        .collect();
    firsts.retain(|(t, o)| spender.contains_key(o) || !theirs.contains(&Key32(*t)));
    if roots.is_empty() {
        let followed: Vec<String> = firsts
            .iter()
            .filter(|(_, o)| spender.contains_key(o))
            .map(|(t, _)| display_hex(t))
            .collect();
        if followed.len() > 1 {
            return Ok(Live::Open(format!(
                "the wallet paid from {} chains of anchors ({}): two hubs ran on it, and which one \
                 this database is of cannot be told",
                followed.len(),
                followed.join(", ")
            )));
        }
        roots.extend(firsts.iter().map(|(t, _)| *t));
    }

    /// Where a chain of anchors comes to.
    enum End {
        At(OutPoint, u32),
        Gone(u32),
        Unknown(OutPoint, Hash32),
    }
    let end_of = |first: &Hash32| {
        let mut at = &seen[first];
        loop {
            let Some(o) = at.makes else {
                return End::Gone(at.height);
            };
            let Some(next) = spender.get(&o) else {
                return End::At(o, at.height);
            };
            at = &seen[next];
            if !at.known {
                return End::Unknown(o, *next);
            }
        }
    };
    let mut ends: BTreeMap<OutPoint, u32> = BTreeMap::new();
    let mut gone: Option<u32> = None;
    for root in &roots {
        match end_of(root) {
            End::At(o, h) => {
                ends.insert(o, h);
            }
            End::Gone(h) => gone = gone.max(Some(h)),
            End::Unknown(o, next) => {
                return Ok(Live::Open(format!(
                    "the anchor {o} was spent by {}, which has to be accounted for first",
                    display_hex(&next)
                )))
            }
        }
    }
    for (first, _) in &firsts {
        let other = match end_of(first) {
            End::At(o, _) | End::Unknown(o, _) if !ends.contains_key(&o) => o,
            _ => continue,
        };
        return Ok(Live::Open(format!(
            "the wallet has a second anchor, {other}, on a chain that begins with {}: two hubs ran \
             on it, and the other can still pay from there. Stop it and spend that output, or, if \
             you made it yourself, --ignore-operator-spend {}",
            display_hex(first),
            display_hex(first)
        )));
    }
    if let Some(a) = current.filter(|a| ends.len() == 1 && ends.contains_key(a)) {
        return Ok(Live::At(a));
    }
    let wait = |what: String, h: u32| {
        Live::Open(format!(
            "{what} in block {h}: wait until that is {PAYMENT_FINALITY} blocks deep"
        ))
    };
    let mut ends = ends.into_iter();
    Ok(match (ends.next(), ends.next(), gone) {
        (Some((o, h)), None, _) if deep(all.tip, h) => Live::At(o),
        (Some((o, h)), None, _) => wait(format!("the wallet's anchor {o} was made"), h),
        (Some((a, _)), Some((b, _)), _) => Live::Open(format!(
            "the wallet has two anchors the database could pay from, {a} and {b}: two hubs ran on \
             it. Stop one and spend its anchor, or, if you made one yourself, \
             --ignore-operator-spend its transaction"
        )),
        (None, _, Some(h)) if deep(all.tip, h) => Live::Gone,
        (None, _, Some(h)) => wait(
            "the wallet's anchor was spent, and no other made,".into(),
            h,
        ),
        (None, _, None) => Live::None,
    })
}

/// A restored database would sign snapshot numbers the hub signed before: they go on from
/// past the highest known.
fn snapshot_numbers(
    store: &mut Store,
    state: &HubState,
    ask: &Ask,
    rep: &mut Report,
) -> Result<()> {
    let ours = [Path::Federation, Path::Upstream]
        .map(|p| state.path(p).next_snapshot_seq.saturating_sub(1))
        .into_iter()
        .max()
        .unwrap_or(0);
    let Some(seen) = ask.snapshot_seq else {
        rep.open.push(format!(
            "the ledger is frozen: this hub may have signed snapshots after {ours}, the last this \
             database has. Look up the highest a relay or a miner's auditor holds from it, and \
             pass it as --snapshot-seq ({ours} if there is none)"
        ));
        return Ok(());
    };
    rep.lines.push(format!(
        "snapshots go on from {}",
        seen.max(ours).saturating_add(1)
    ));
    if !ask.dry_run {
        store.skip_snapshots_past(seen)?;
    }
    Ok(())
}

impl WalletView for crate::bitcoind::BitcoindRpc {
    fn anchor_script(&self) -> Result<Vec<u8>> {
        crate::chain::ChainBackend::anchor_script(self)?.context("the wallet has no anchor")
    }
    fn scan(&self, ask: &ScanAsk) -> Result<WalletScan> {
        crate::chain::ChainBackend::scan_wallet(self, ask)
    }
    fn tx(&self, txid: &Hash32) -> Result<Option<(Vec<u8>, Option<u32>)>> {
        self.wallet_tx(txid)
    }
    fn is_mine(&self, script: &[u8]) -> Result<bool> {
        self.script_is_mine(script)
    }
}

impl WalletView for crate::wallet::HubWallet {
    fn anchor_script(&self) -> Result<Vec<u8>> {
        Ok(crate::wallet::HubWallet::anchor_script(self).into_bytes())
    }
    fn scan(&self, ask: &ScanAsk) -> Result<WalletScan> {
        crate::wallet::HubWallet::scan(self, ask)
    }
    fn tx(&self, txid: &Hash32) -> Result<Option<(Vec<u8>, Option<u32>)>> {
        Ok(self.known_tx(txid))
    }
    fn is_mine(&self, script: &[u8]) -> Result<bool> {
        Ok(self.owns(script))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{WalletSpend, ANCHOR_SATS};
    use crate::state::ScriptHex;
    use crate::store::{CandidateMeta, DistributionTx};
    use hubledger::btc::TxOut;
    use hubledger::scoring::ScoreLedger;

    const HUB: Key32 = Key32([0x42; 32]);
    const ALICE: Key32 = Key32([0xa1; 32]);
    const BOB: Key32 = Key32([0xb0; 32]);

    fn script(n: u8) -> Vec<u8> {
        [&[0x00, 0x14][..], &[n; 20]].concat()
    }

    fn anchor_script() -> Vec<u8> {
        script(0xaa)
    }

    fn coin(n: u8) -> OutPoint {
        OutPoint {
            txid: [n; 32],
            vout: 0,
        }
    }

    fn out(raw: &[u8], vout: u32) -> OutPoint {
        OutPoint {
            txid: id(raw).0,
            vout,
        }
    }

    fn id(raw: &[u8]) -> Key32 {
        Key32(tx_of(raw).unwrap().txid)
    }

    /// A transaction spending `inputs` to `outputs`.
    fn tx(inputs: &[OutPoint], outputs: &[(Vec<u8>, u64)]) -> Vec<u8> {
        let mut t = 2u32.to_le_bytes().to_vec();
        t.push(inputs.len() as u8);
        for i in inputs {
            t.extend_from_slice(&i.txid);
            t.extend_from_slice(&i.vout.to_le_bytes());
            t.push(0);
            t.extend_from_slice(&0xffff_fffdu32.to_le_bytes());
        }
        t.push(outputs.len() as u8);
        for (s, v) in outputs {
            t.extend_from_slice(&v.to_le_bytes());
            t.push(s.len() as u8);
            t.extend_from_slice(s);
        }
        t.extend_from_slice(&0u32.to_le_bytes());
        t
    }

    /// A payment's transaction: the next anchor, then `pays`.
    fn payment(inputs: &[OutPoint], pays: &[(Vec<u8>, u64)]) -> Vec<u8> {
        let mut outputs = vec![(anchor_script(), ANCHOR_SATS)];
        outputs.extend_from_slice(pays);
        tx(inputs, &outputs)
    }

    /// The wallet: its transactions, each with its block's height and whether it spends the
    /// wallet's coins.
    #[derive(Default)]
    struct Wallet {
        tip: u32,
        txs: Vec<(Vec<u8>, Option<u32>, bool)>,
    }

    impl Wallet {
        fn mined(&mut self, raw: &[u8], height: u32) {
            self.txs.push((raw.to_vec(), Some(height), true));
            self.tip = self.tip.max(height);
        }
    }

    impl WalletView for Wallet {
        fn anchor_script(&self) -> Result<Vec<u8>> {
            Ok(anchor_script())
        }
        fn scan(&self, ask: &ScanAsk) -> Result<WalletScan> {
            let spender = |a: &OutPoint| {
                self.txs
                    .iter()
                    .find(|(raw, ..)| tx_inputs(raw).unwrap().contains(a))
            };
            Ok(WalletScan {
                tip: self.tip,
                tip_hash: [self.tip as u8; 32],
                spends: self
                    .txs
                    .iter()
                    .filter(|(_, h, ours)| {
                        *ours && ask.since.is_none_or(|s| h.is_none_or(|h| h > s))
                    })
                    .map(|(raw, height, _)| WalletSpend {
                        txid: id(raw).0,
                        height: *height,
                    })
                    .collect(),
                touched: self
                    .txs
                    .iter()
                    .filter(|(raw, ..)| {
                        ask.history && !anchor_outputs(raw, &ask.anchor_script).is_empty()
                    })
                    .map(|(raw, ..)| id(raw).0)
                    .collect(),
                anchor: ask.anchor.map(|a| match spender(&a) {
                    Some((raw, ..)) => AnchorSeen::SpentBy(id(raw).0),
                    None if self.txs.iter().any(|(raw, ..)| id(raw).0 == a.txid) => {
                        AnchorSeen::Unspent
                    }
                    None => AnchorSeen::Missing,
                }),
            })
        }
        fn tx(&self, txid: &Hash32) -> Result<Option<(Vec<u8>, Option<u32>)>> {
            Ok(self
                .txs
                .iter()
                .find(|(raw, ..)| id(raw).0 == *txid)
                .map(|(raw, h, _)| (raw.clone(), *h)))
        }
        fn is_mine(&self, s: &[u8]) -> Result<bool> {
            Ok(s == script(0xcc))
        }
    }

    /// A hub's database whose wallet made its first anchor in `init`, at height 10.
    struct Db {
        store: Store,
        state: HubState,
        meta: Meta,
        witness: Option<std::path::PathBuf>,
        cold: Option<Vec<u8>>,
    }

    impl Db {
        fn new() -> Self {
            let mut store = Store::open(None, "full", HUB).unwrap();
            let (mut state, meta) = store.load(ScoreLedger::new(1u128 << 63, 40)).unwrap();
            store.put_anchor_script(&anchor_script()).unwrap();
            for (npub, n) in [(ALICE, 1), (BOB, 2)] {
                state.pay_scripts.insert(npub, ScriptHex(script(n)));
            }
            Self {
                store,
                state,
                meta,
                witness: None,
                cold: None,
            }
        }

        fn anchored(wallet: &mut Wallet) -> (Self, Vec<u8>) {
            let mut db = Self::new();
            let init = payment(&[coin(1)], &[]);
            let k = "anchor_init";
            db.store
                .put_wallet_tx(&id(&init), &init, k, 0, Some(CandidateMeta::default()))
                .unwrap();
            db.store.put_anchor_outpoint(&out(&init, 0)).unwrap();
            wallet.mined(&init, 10);
            (db, init)
        }

        /// Record a payment of `sats` to Alice as `raw`, in no block.
        fn pay(&mut self, raw: &[u8], sats: u64) -> Key32 {
            let txid = id(raw);
            let entry = |kind, sats| LedgerEntry {
                npub: ALICE,
                path: Path::Federation,
                kind,
                sats,
                block_hash: None,
                snapshot_seq: None,
                txid: Some(txid),
                created_ms: 0,
                period_day: None,
            };
            let d = Distribution {
                txid,
                created_ms: 0,
                outputs: vec![DistributionOutput {
                    vout: 1,
                    npub: ALICE,
                    script: script(1),
                    sats,
                }],
            };
            let entries = [
                entry(EntryKind::Credit, sats as i64),
                entry(EntryKind::Payout, -(sats as i64)),
            ];
            let (signed, meta) = (Some(DistributionTx::Wallet(raw)), self.meta);
            self.store
                .put_distribution_with(
                    &d,
                    &entries,
                    &[(ALICE, Path::Federation, sats as i64)],
                    signed,
                    meta,
                    Some(CandidateMeta::default()),
                )
                .unwrap();
            self.state.distributions.push(d);
            self.state.push_entries(entries);
            txid
        }

        fn run(&mut self, wallet: &Wallet, ask: &Ask) -> Result<Report> {
            let own = Own {
                payout_script: &script(0xcc),
                cold_script: self.cold.as_deref(),
                witness_file: self.witness.as_deref(),
                now_ms: 1,
            };
            reconcile(
                &mut self.store,
                &mut self.state,
                self.meta,
                wallet,
                &own,
                ask,
            )
        }

        /// What the database says an account has, on disk.
        fn balance(&self, npub: &Key32) -> i64 {
            self.store
                .conn()
                .query_row(
                    "SELECT COALESCE(SUM(sats), 0) FROM ledger_entries WHERE npub = ?1",
                    [&npub.0[..]],
                    |r| r.get(0),
                )
                .unwrap()
        }

        fn status(&self, txid: &Key32) -> String {
            self.store
                .conn()
                .query_row(
                    "SELECT status FROM distributions WHERE txid = ?1",
                    [&txid.0[..]],
                    |r| r.get(0),
                )
                .unwrap()
        }
    }

    fn adopt() -> Ask {
        Ask {
            adopt: true,
            ..Default::default()
        }
    }

    /// A payment one block deep can be reorganised away, which nothing would then undo: it is
    /// adopted, and its anchor taken, six blocks deep and no sooner.
    #[test]
    fn a_payment_is_adopted_once_it_is_final() {
        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        let d = payment(&[out(&init, 0)], &[(script(1), 5_000)]);
        w.mined(&d, 30);
        for tip in 30..35 {
            w.tip = tip;
            let rep = db.run(&w, &adopt()).unwrap();
            assert!(rep.open[0].contains("6 blocks deep"), "{tip}: {rep:?}");
            assert_eq!(db.balance(&ALICE), 0);
            assert!(!db.store.knows_spend(&id(&d)).unwrap());
            assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&init, 0)));
        }
        w.tip = 35;
        let rep = db.run(&w, &adopt()).unwrap();
        assert!(rep.open.is_empty(), "{rep:?}");
        assert_eq!(db.balance(&ALICE), -5_000);
        assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&d, 0)));
    }

    /// Anyone can pay 1,000 sats to the anchor's address. The next payment spends the end of the
    /// chain of anchors, whatever came later; an output outside the chain is never it.
    #[test]
    fn a_deposit_to_the_anchors_address_is_no_anchor() {
        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        let d = payment(&[out(&init, 0)], &[(script(1), 5_000)]);
        w.mined(&d, 30);
        let deposit = tx(&[coin(9)], &[(anchor_script(), ANCHOR_SATS)]);
        w.txs.push((deposit.clone(), Some(40), false));
        w.tip = 60;
        assert!(db.run(&w, &adopt()).unwrap().open.is_empty());
        assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&d, 0)));

        // Nor is it one for a database that knows of no anchor.
        let mut bare = Db::new();
        let mut w = Wallet {
            tip: 60,
            ..Default::default()
        };
        w.txs.push((deposit, Some(40), false));
        bare.run(&w, &adopt()).unwrap();
        assert_eq!(bare.store.anchor_outpoint().unwrap(), None);
    }

    /// The first anchor is one once it is final; and with two chains of anchors, or a payment on
    /// the chain unaccounted for, the hub does not guess.
    #[test]
    fn an_anchor_not_final_or_not_certain_is_not_taken() {
        let init = payment(&[coin(1)], &[]);
        let mut db = Db::new();
        db.store
            .put_wallet_tx(&id(&init), &init, "anchor_init", 0, None)
            .unwrap();
        let mut w = Wallet::default();
        w.mined(&init, 20);
        let rep = db.run(&w, &adopt()).unwrap();
        assert!(rep.open[0].contains("6 blocks deep"), "{rep:?}");
        assert_eq!(db.store.anchor_outpoint().unwrap(), None);
        w.tip = 25;
        assert!(db.run(&w, &adopt()).unwrap().open.is_empty());
        assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&init, 0)));

        // Two hubs, each with a first anchor of its own that it paid from.
        let mut w = Wallet::default();
        for n in [1, 2] {
            let init = payment(&[coin(n)], &[]);
            w.mined(&init, 20);
            let pays = payment(&[out(&init, 0)], &[(script(n), 5_000)]);
            w.mined(&pays, 21);
        }
        w.tip = 60;
        let mut lost = Db::new();
        // Nor does asking again, with both hubs' payments adopted by now, settle it.
        for _ in 0..2 {
            let rep = lost.run(&w, &adopt()).unwrap();
            assert!(rep.open.iter().any(|o| o.contains("two hubs")), "{rep:?}");
            assert_eq!(lost.store.anchor_outpoint().unwrap(), None);
        }
    }

    /// A fee bump spends the first transaction's coins and one more. That one spent elsewhere,
    /// the first can still confirm, and is not voided; its own coin spent for good, it is.
    #[test]
    fn a_conflict_with_a_fee_bump_alone_voids_nothing() {
        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        let first = payment(&[out(&init, 0), coin(2)], &[(script(1), 5_000)]);
        let origin = db.pay(&first, 5_000);
        let inputs = [out(&init, 0), coin(2), coin(3)];
        let bump = payment(&inputs, &[(script(1), 5_000)]);
        db.store
            .put_bump(
                &origin,
                "distribution",
                &id(&bump),
                &bump,
                Default::default(),
                1,
            )
            .unwrap();
        // The coin the bump added goes to a transaction the hub knows, long final.
        let sweep = tx(&[coin(3)], &[(script(0xcc), 9)]);
        db.store
            .put_wallet_tx(&id(&sweep), &sweep, "sweep", 1, None)
            .unwrap();
        w.mined(&sweep, 30);
        w.tip = 60;
        let void = Ask {
            void_conflicted: vec![origin],
            ..Default::default()
        };
        let err = db.run(&w, &void).unwrap_err().to_string();
        assert!(err.contains("can still confirm"), "{err}");
        assert_eq!(db.balance(&ALICE), 0);
        assert_ne!(db.status(&origin), "replaced");

        // Now a coin both spend, one block deep, then six.
        let other = tx(&[coin(2)], &[(script(0xcc), 9)]);
        db.store
            .put_wallet_tx(&id(&other), &other, "sweep", 1, None)
            .unwrap();
        w.mined(&other, 61);
        let rep = db.run(&w, &void).unwrap();
        assert!(rep.open[0].contains("6 blocks deep"), "{rep:?}");
        assert_eq!(db.balance(&ALICE), 0);
        w.tip = 66;
        assert!(db.run(&w, &void).unwrap().open.is_empty());
        assert_eq!(db.balance(&ALICE), 5_000);
        assert_eq!(db.status(&origin), "replaced");
    }

    /// The operator names a payment by the transaction an explorer shows, its newest fee bump: its
    /// miners are credited what the payment debited, under whichever of its ids. So they are when
    /// a block had it, and was reorganised away with it.
    #[test]
    fn a_payment_is_voided_by_any_of_its_transactions() {
        for confirmed in [None, Some(false), Some(true)] {
            for by_bump in [false, true] {
                let mut w = Wallet::default();
                let (mut db, init) = Db::anchored(&mut w);
                let first = payment(&[out(&init, 0), coin(2)], &[(script(1), 5_000)]);
                let origin = db.pay(&first, 5_000);
                let bump = payment(
                    &[out(&init, 0), coin(2)],
                    &[(script(1), 5_000), (script(0xcc), 1)],
                );
                db.store
                    .put_bump(
                        &origin,
                        "distribution",
                        &id(&bump),
                        &bump,
                        Default::default(),
                        1,
                    )
                    .unwrap();
                // Confirmed at 20 as it was first signed, or as its bump, whose id it has then.
                let row = match confirmed {
                    None => origin,
                    Some(as_bump) => {
                        let (to, raw) = if as_bump {
                            (id(&bump), &bump)
                        } else {
                            (origin, &first)
                        };
                        db.store
                            .set_payment(&origin, &origin, &to, raw, raw, Some(20))
                            .unwrap();
                        assert_eq!(db.status(&to), "confirmed");
                        to
                    }
                };
                // What the chain has now: another payment of the anchor, to Bob.
                let rival = payment(&[out(&init, 0)], &[(script(2), 4_000)]);
                w.mined(&rival, 21);
                w.tip = 60;
                let named = if by_bump { id(&bump) } else { origin };
                let ask = Ask {
                    adopt: true,
                    void_conflicted: vec![named],
                    ..Default::default()
                };
                let rep = db.run(&w, &ask).unwrap();
                let case = format!("confirmed {confirmed:?}, by its bump {by_bump}: {rep:?}");
                assert!(rep.open.is_empty(), "{case}");
                assert_eq!(db.balance(&ALICE), 5_000, "{case}");
                assert_eq!(db.balance(&BOB), -4_000, "{case}");
                assert_eq!(db.status(&row), "replaced", "{case}");
                assert!(db.store.watched_payments().unwrap().is_empty(), "{case}");
                // Asked again, it credits nothing more.
                db.run(&w, &ask).unwrap();
                assert_eq!(db.balance(&ALICE), 5_000, "{case}");
                // What settles next settles nothing the rival did.
                let next = payment(&[out(&rival, 0)], &[(script(2), 1_000)]);
                db.pay(&next, 5_000);
                let ids: Vec<Key32> = db
                    .store
                    .miner_obligations(&ALICE)
                    .unwrap()
                    .iter()
                    .map(|o| o.2)
                    .collect();
                assert!(ids.windows(2).all(|p| p[0] == p[1]), "{case}: {ids:?}");
            }
        }
    }

    /// A transaction that is no payment to miners has nobody to credit: the operator is told so,
    /// and the hub stays frozen, rather than told that miners were.
    #[test]
    fn voiding_what_paid_no_miner_is_refused() {
        let mut w = Wallet::default();
        let (mut db, _) = Db::anchored(&mut w);
        let sweep = tx(&[coin(3)], &[(script(0xcc), 9)]);
        db.store
            .put_wallet_tx(&id(&sweep), &sweep, "sweep", 1, None)
            .unwrap();
        let other = tx(&[coin(3)], &[(script(0xcc), 8)]);
        db.store
            .put_wallet_tx(&id(&other), &other, "sweep", 1, None)
            .unwrap();
        w.mined(&other, 30);
        w.tip = 60;
        db.store.freeze("the test", false).unwrap();
        let ask = Ask {
            void_conflicted: vec![id(&sweep)],
            ..Default::default()
        };
        let err = db.run(&w, &ask).unwrap_err().to_string();
        assert!(err.contains("paid no miner"), "{err}");
        assert!(db.store.frozen().unwrap().0.is_some(), "still frozen");
    }

    /// A miner may be paid at an address of the hub's own: the payout address, the anchor's or
    /// cold storage. What the hub paid there is a payment, and is debited, or it is made twice.
    #[test]
    fn a_miner_on_an_address_of_the_hubs_is_debited() {
        let cold = script(0xdd);
        for own in [script(0xcc), anchor_script(), cold.clone()] {
            let mut w = Wallet::default();
            let (mut db, init) = Db::anchored(&mut w);
            db.cold = Some(cold.clone());
            db.state.pay_scripts.insert(ALICE, ScriptHex(own.clone()));
            let d = payment(&[out(&init, 0)], &[(own.clone(), 5_000)]);
            w.mined(&d, 30);
            w.tip = 60;
            // It is not the operator's own either: ignored, it would be paid again.
            let ignore = Ask {
                ignore_operator_spend: vec![id(&d)],
                ..Default::default()
            };
            assert!(db.run(&w, &ignore).is_err(), "{own:02x?}");
            let rep = db.run(&w, &adopt()).unwrap();
            assert!(rep.open.is_empty(), "{rep:?}");
            assert_eq!(db.balance(&ALICE), -5_000, "{own:02x?}: {rep:?}");
            assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&d, 0)));
        }
    }

    /// The anchor a payment makes is the hub's, whoever mines to its address; and a sweep to a
    /// cold address someone mines to may be theirs or the hub's: that is the operator's to say.
    #[test]
    fn the_anchor_and_a_sweep_are_no_miners_payout() {
        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        db.state
            .pay_scripts
            .insert(ALICE, ScriptHex(anchor_script()));
        let d = payment(&[out(&init, 0)], &[(script(2), 4_000)]);
        w.mined(&d, 30);
        w.tip = 60;
        assert!(db.run(&w, &adopt()).unwrap().open.is_empty());
        assert_eq!((db.balance(&ALICE), db.balance(&BOB)), (0, -4_000));

        db.cold = Some(script(0xdd));
        db.state.pay_scripts.insert(ALICE, ScriptHex(script(0xdd)));
        let sweep = tx(&[coin(5)], &[(script(0xdd), 90_000)]);
        w.mined(&sweep, 61);
        w.tip = 70;
        let rep = db.run(&w, &adopt()).unwrap();
        assert!(
            rep.open
                .iter()
                .any(|o| o.contains("--ignore-operator-spend")),
            "{rep:?}"
        );
        assert_eq!(db.balance(&ALICE), 0, "no guess");
        let ignore = Ask {
            adopt: true,
            ignore_operator_spend: vec![id(&sweep)],
            ..Default::default()
        };
        let rep = db.run(&w, &ignore).unwrap();
        assert!(rep.open.is_empty(), "{rep:?}");
        assert_eq!(db.balance(&ALICE), 0);
    }

    /// The hub bumped a payment twice before its database was restored. One bump confirmed; the
    /// wallet still lists the other, as paying the anchor's script. It holds `reconcile` up only
    /// until the one in the block is final.
    #[test]
    fn a_rival_that_never_can_confirm_is_nothing_to_account_for() {
        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        let first = payment(&[out(&init, 0), coin(2)], &[(script(1), 5_000)]);
        let origin = db.pay(&first, 5_000);
        let won = payment(&[out(&init, 0), coin(3)], &[(script(1), 5_000)]);
        let lost = payment(&[out(&init, 0), coin(4)], &[(script(1), 5_000)]);
        // As Bitcoin Core lists one a block's transaction conflicts with: no spend any longer.
        w.txs.push((lost.clone(), None, false));
        w.mined(&won, 30);
        let ask = Ask {
            adopt: true,
            void_conflicted: vec![origin],
            ..Default::default()
        };
        let rep = db.run(&w, &ask).unwrap();
        let shown = display_hex(&id(&lost).0);
        assert!(
            rep.open
                .iter()
                .any(|o| o.starts_with(&shown) && o.contains("was replaced by")),
            "{rep:?}"
        );
        w.tip = 60;
        let rep = db.run(&w, &ask).unwrap();
        assert!(rep.open.is_empty(), "{rep:?}");
        assert!(rep.lines.iter().any(|l| l.contains("it never can confirm")));
        assert!(!db.store.knows_spend(&id(&lost)).unwrap());
        assert_eq!(db.balance(&ALICE), 0, "paid once");
        assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&won, 0)));

        // One nothing in a block conflicts with may still confirm.
        let next = payment(&[out(&won, 0)], &[(script(1), 1_000)]);
        w.txs.push((next, None, false));
        let rep = db.run(&w, &adopt()).unwrap();
        assert!(rep.open[0].contains("is in no block"), "{rep:?}");
    }

    /// A restored database holds a payment whose fee bump confirmed, and lost a later payment too.
    /// Whether the operator voids the first or not, every payment settles an obligation of its
    /// own from then on: rule 5 has no two of one id to take for a double payment.
    #[test]
    fn adopted_payments_never_share_an_obligation() {
        for void in [true, false] {
            let mut w = Wallet::default();
            let (mut db, init) = Db::anchored(&mut w);
            let first = payment(&[out(&init, 0), coin(2)], &[(script(1), 2_000)]);
            let origin = db.pay(&first, 2_000);
            let bump = payment(&[out(&init, 0), coin(3)], &[(script(1), 2_000)]);
            w.mined(&bump, 30);
            let later = payment(&[out(&bump, 0)], &[(script(1), 1_000)]);
            w.mined(&later, 31);
            w.tip = 60;
            let ask = Ask {
                adopt: true,
                void_conflicted: if void { vec![origin] } else { Vec::new() },
                ..Default::default()
            };
            let rep = db.run(&w, &ask).unwrap();
            assert!(rep.open.is_empty(), "{rep:?}");
            // The hub goes on paying, through every total the accounts could have come to.
            let mut anchor = out(&later, 0);
            for _ in 0..4 {
                let next = payment(&[anchor], &[(script(1), 1_000)]);
                db.pay(&next, 1_000);
                db.store
                    .set_distribution_mined(&id(&next), Some(61))
                    .unwrap();
                anchor = out(&next, 0);
            }
            let settled = db.store.miner_obligations(&ALICE).unwrap();
            let of = |t: &Key32| settled.iter().find(|s| s.0 == *t).unwrap().2;
            // The bump settles what the payment it replaced did.
            assert_eq!(of(&id(&bump)), of(&origin));
            let ids: BTreeSet<Key32> = settled
                .iter()
                .filter(|s| s.0 != origin)
                .map(|s| s.2)
                .collect();
            assert_eq!(ids.len(), 6, "voided: {void}");
        }
    }

    /// The external signer may still sign, or have sent, a fee bump the hub only wrote out: while
    /// that one can confirm the payment is not voided, and once it has it was paid.
    #[test]
    fn a_psbt_the_signer_holds_keeps_its_payment_alive() {
        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        let first = payment(&[out(&init, 0), coin(2)], &[(script(1), 5_000)]);
        let origin = db.pay(&first, 5_000);
        let bump = payment(&[out(&init, 0)], &[(script(1), 5_000)]);
        let psbt = wrap_psbt(&bump);
        db.store
            .put_psbt(&id(&bump), "bump", &origin, &psbt, Default::default(), 1)
            .unwrap();
        let other = tx(&[coin(2)], &[(script(0xcc), 9)]);
        db.store
            .put_wallet_tx(&id(&other), &other, "sweep", 1, None)
            .unwrap();
        w.mined(&other, 30);
        w.tip = 60;
        let void = Ask {
            void_conflicted: vec![origin],
            ..Default::default()
        };
        let err = db.run(&w, &void).unwrap_err().to_string();
        assert!(err.contains("can still confirm"), "{err}");
        w.mined(&bump, 61);
        w.tip = 80;
        let err = db.run(&w, &void).unwrap_err().to_string();
        assert!(err.contains("it was paid"), "{err}");
        assert_eq!(db.balance(&ALICE), 0);
    }

    /// `raw` as an unsigned PSBT with nothing said of its coins.
    fn wrap_psbt(raw: &[u8]) -> Vec<u8> {
        let inputs = tx_inputs(raw).unwrap().len();
        let outputs = tx_of(raw).unwrap().outputs.len();
        let mut p = b"psbt\xff".to_vec();
        p.extend_from_slice(&[1, 0, raw.len() as u8]);
        p.extend_from_slice(raw);
        p.extend(std::iter::repeat_n(0, 1 + inputs + outputs));
        p
    }

    fn witness(name: &str, txid: &Key32, allocations: Vec<Witnessed>) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "hb-witness-{name}-{}-{}",
            std::process::id(),
            hubledger::util::now_ms()
        ));
        std::fs::write(&p, crate::store::witness_line_for(txid, &allocations)).unwrap();
        p
    }

    fn allocation(npub: &Key32, sats: i64, script: Option<Vec<u8>>) -> Witnessed {
        Witnessed {
            npub: *npub,
            path: Path::Federation,
            sats,
            script,
        }
    }

    /// Two miners on one script share an output. Each is debited its own part, and each has a
    /// row that rule 5 reads: neither's settlement is put down to the other.
    #[test]
    fn a_shared_output_is_split_as_the_witness_file_says() {
        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        db.state.pay_scripts.insert(BOB, ScriptHex(script(1)));
        let d = payment(&[out(&init, 0)], &[(script(1), 5_000)]);
        w.mined(&d, 30);
        w.tip = 60;
        // Without the witness file, whose the output is cannot be told.
        let rep = db.run(&w, &adopt()).unwrap();
        assert!(
            rep.open.iter().any(|o| o.contains("not one miner's")),
            "{rep:?}"
        );
        assert_eq!((db.balance(&ALICE), db.balance(&BOB)), (0, 0));

        let file = witness(
            "shared",
            &id(&d),
            vec![
                allocation(&ALICE, 1_500, None),
                allocation(&BOB, 3_500, None),
            ],
        );
        db.witness = Some(file.clone());
        let rep = db.run(&w, &adopt()).unwrap();
        assert!(rep.open.is_empty(), "{rep:?}");
        assert_eq!((db.balance(&ALICE), db.balance(&BOB)), (-1_500, -3_500));
        let rows: Vec<(Vec<u8>, i64)> = db
            .store
            .conn()
            .prepare("SELECT npub, sats FROM distribution_outputs WHERE txid = ?1 ORDER BY sats")
            .unwrap()
            .query_map([&id(&d).0[..]], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(rows, [(ALICE.0.to_vec(), 1_500), (BOB.0.to_vec(), 3_500)]);
        for (npub, sats) in [(ALICE, 1_500), (BOB, 3_500)] {
            // Both were paid by output 1: the transaction has no third.
            let paid = db.store.miner_payouts(&npub).unwrap();
            assert_eq!(paid, [(id(&d), 1, sats as u64, Some(30))]);
            let ids = db.store.miner_obligations(&npub).unwrap();
            assert_eq!(ids.len(), 1);
            assert_eq!((ids[0].0, ids[0].3), (id(&d), sats));
        }
        std::fs::remove_file(file).unwrap();
    }

    /// Amounts that add up to the payment's total and are not what each miner got are refused.
    #[test]
    fn a_witness_right_in_total_alone_is_refused() {
        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        let d = payment(&[out(&init, 0)], &[(script(1), 6_000), (script(2), 4_000)]);
        w.mined(&d, 30);
        w.tip = 60;
        let (a, b) = (Some(script(1)), Some(script(2)));
        for (name, wrong) in [
            ("swapped", [(4_000, a.clone()), (6_000, b.clone())]),
            ("legacy", [(4_000, None), (6_000, None)]),
            ("short", [(6_000, a.clone()), (3_999, b.clone())]),
        ] {
            let file = witness(
                name,
                &id(&d),
                vec![
                    allocation(&ALICE, wrong[0].0, wrong[0].1.clone()),
                    allocation(&BOB, wrong[1].0, wrong[1].1.clone()),
                ],
            );
            db.witness = Some(file.clone());
            let rep = db.run(&w, &adopt()).unwrap();
            assert!(
                rep.open.iter().any(|o| o.contains("not what it paid")),
                "{name}: {rep:?}"
            );
            assert_eq!((db.balance(&ALICE), db.balance(&BOB)), (0, 0));
            std::fs::remove_file(file).unwrap();
        }
        let file = witness(
            "right",
            &id(&d),
            vec![allocation(&ALICE, 6_000, a), allocation(&BOB, 4_000, b)],
        );
        db.witness = Some(file.clone());
        assert!(db.run(&w, &adopt()).unwrap().open.is_empty());
        assert_eq!((db.balance(&ALICE), db.balance(&BOB)), (-6_000, -4_000));
        std::fs::remove_file(file).unwrap();
    }

    /// Miners whose scripts the database does not know, from a line that does not name them:
    /// placed by amount where only one fits, and otherwise not at all.
    #[test]
    fn unknown_scripts_are_placed_by_amount_or_not_at_all() {
        let of = |npub, sats| Witnessed {
            npub,
            path: Path::Federation,
            sats,
            script: None,
        };
        let outputs = |a: u64, b: u64| {
            vec![
                (
                    1,
                    TxOut {
                        value: a,
                        script: script(7),
                    },
                ),
                (
                    2,
                    TxOut {
                        value: b,
                        script: script(8),
                    },
                ),
            ]
        };
        let none = BTreeMap::new();
        let ok =
            place_witnessed(vec![of(ALICE, 10), of(BOB, 20)], &outputs(20, 10), &none).unwrap();
        assert_eq!(ok[0].script, Some(script(8)));
        assert_eq!(ok[1].script, Some(script(7)));
        let why = place_witnessed(vec![of(ALICE, 10), of(BOB, 10)], &outputs(10, 10), &none);
        assert!(why.unwrap_err().contains("do not tell"));
    }

    /// The witness file puts each miner's payment down to the other: the amounts are what the
    /// scripts got, and the scripts are not the miners'. Nor is a line taken whose miner was
    /// changed after the hub wrote it, though the database knows none of its scripts.
    #[test]
    fn a_witness_that_switches_two_miners_is_refused() {
        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        let d = payment(&[out(&init, 0)], &[(script(1), 6_000), (script(2), 4_000)]);
        w.mined(&d, 30);
        w.tip = 60;
        for named in [true, false] {
            let of = |n| named.then(|| script(n));
            let file = witness(
                "switched",
                &id(&d),
                vec![
                    allocation(&BOB, 6_000, of(1)),
                    allocation(&ALICE, 4_000, of(2)),
                ],
            );
            db.witness = Some(file.clone());
            let rep = db.run(&w, &adopt()).unwrap();
            assert!(!rep.open.is_empty(), "{rep:?}");
            if named {
                assert!(rep.open[0].contains("another miner's"), "{rep:?}");
            }
            assert_eq!((db.balance(&ALICE), db.balance(&BOB)), (0, 0));
            assert!(!db.store.knows_spend(&id(&d)).unwrap());
            std::fs::remove_file(file).unwrap();
        }

        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        let d = payment(&[out(&init, 0)], &[(script(7), 6_000)]);
        w.mined(&d, 30);
        w.tip = 60;
        let file = witness(
            "altered",
            &id(&d),
            vec![allocation(&ALICE, 6_000, Some(script(7)))],
        );
        let line = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, line.replace(&ALICE.hex(), &BOB.hex())).unwrap();
        db.witness = Some(file.clone());
        let err = db.run(&w, &adopt()).unwrap_err().to_string();
        assert!(err.contains("altered"), "{err}");
        assert_eq!(db.balance(&BOB), 0);
        std::fs::write(&file, line).unwrap();
        assert!(db.run(&w, &adopt()).unwrap().open.is_empty());
        assert_eq!(db.balance(&ALICE), -6_000);
        std::fs::remove_file(file).unwrap();
    }

    /// The database knows its own chain of anchors, and a second hub on the same wallet has one of
    /// its own, paid from or not yet. While that has an end the second hub can pay, and nothing
    /// opens; with it spent for good, there is one chain again.
    #[test]
    fn a_second_chain_of_anchors_is_never_passed_over() {
        for pays in [true, false] {
            let mut w = Wallet::default();
            let (mut db, init) = Db::anchored(&mut w);
            db.store.freeze("a test", false).unwrap();
            let other = payment(&[coin(2)], &[]);
            w.mined(&other, 20);
            let mut end = other.clone();
            if pays {
                end = payment(&[out(&other, 0)], &[(script(2), 5_000)]);
                w.mined(&end, 21);
            }
            w.tip = 60;
            // Nor does asking again, with all of the other's payments adopted by now.
            for _ in 0..2 {
                let rep = db.run(&w, &adopt()).unwrap();
                assert!(
                    rep.open.iter().any(|o| o.contains("second anchor")),
                    "paid: {pays}: {rep:?}"
                );
                assert!(db.store.frozen().unwrap().0.is_some());
                assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&init, 0)));
            }
            // The other hub stopped, its anchor is spent back to the wallet.
            let mut closed = w.txs.clone();
            closed.push((tx(&[out(&end, 0)], &[(script(0xcc), 900)]), Some(61), true));
            w.txs = closed;
            w.tip = 80;
            let rep = db.run(&w, &adopt()).unwrap();
            assert!(rep.open.is_empty(), "{rep:?}");
            assert!(db.store.frozen().unwrap().0.is_none());
            assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&init, 0)));
        }

        // One the operator says they made, and nothing was paid from, is no hub's.
        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        let theirs = payment(&[coin(2)], &[]);
        w.mined(&theirs, 20);
        w.tip = 60;
        let ask = Ask {
            ignore_operator_spend: vec![id(&theirs)],
            ..Default::default()
        };
        assert!(db.run(&w, &ask).unwrap().open.is_empty());
        assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&init, 0)));
        // Nor is it one when the hub is reconciled again and it is not named.
        for ask in [Ask::default(), adopt()] {
            db.store.freeze("a test", false).unwrap();
            let rep = db.run(&w, &ask).unwrap();
            assert!(rep.open.is_empty(), "{rep:?}");
            assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&init, 0)));
        }
    }

    /// An output the operator said is theirs stays so. Adopted first, it can still be said to be;
    /// and a database with no anchor of its own does not take it for one, nor for a second beside
    /// the one the hub makes.
    #[test]
    fn what_the_operator_ignored_stays_ignored() {
        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        let theirs = payment(&[coin(2)], &[]);
        w.mined(&theirs, 20);
        w.tip = 60;
        let ignoring = |t: &[u8]| Ask {
            ignore_operator_spend: vec![id(t)],
            ..Default::default()
        };
        assert!(!db.run(&w, &adopt()).unwrap().open.is_empty(), "adopted");
        assert!(!db.run(&w, &Ask::default()).unwrap().open.is_empty());
        let dry = Ask {
            dry_run: true,
            ..ignoring(&theirs)
        };
        assert!(db.run(&w, &dry).unwrap().open.is_empty());
        assert!(!db.run(&w, &Ask::default()).unwrap().open.is_empty());
        assert!(db.run(&w, &ignoring(&theirs)).unwrap().open.is_empty());
        assert!(db.run(&w, &Ask::default()).unwrap().open.is_empty());
        assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&init, 0)));
        assert_eq!(db.store.check_journal().unwrap(), None);

        // The hub's own is not the operator's to ignore.
        db.run(&w, &ignoring(&init)).unwrap();
        assert_eq!(db.store.ignored_spends().unwrap(), vec![id(&theirs)]);
        assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&init, 0)));

        // A database that has no anchor yet.
        let mut w = Wallet::default();
        let mut db = Db::new();
        w.mined(&theirs, 20);
        w.tip = 60;
        for ask in [ignoring(&theirs), Ask::default(), adopt()] {
            let rep = db.run(&w, &ask).unwrap();
            assert!(rep.open.is_empty(), "{rep:?}");
            assert_eq!(db.store.anchor_outpoint().unwrap(), None, "{rep:?}");
        }
    }

    /// The database's own chain ended with its anchor spent, and the wallet has another's: that is
    /// not taken for the database's.
    #[test]
    fn another_hubs_anchor_does_not_stand_in_for_one_that_is_gone() {
        let mut w = Wallet::default();
        let (mut db, init) = Db::anchored(&mut w);
        w.mined(&tx(&[out(&init, 0)], &[(script(0xcc), 900)]), 30);
        w.mined(&payment(&[coin(2)], &[]), 31);
        w.tip = 60;
        let rep = db.run(&w, &adopt()).unwrap();
        assert!(
            rep.open.iter().any(|o| o.contains("second anchor")),
            "{rep:?}"
        );
        assert_eq!(db.store.anchor_outpoint().unwrap(), Some(out(&init, 0)));
    }
}
