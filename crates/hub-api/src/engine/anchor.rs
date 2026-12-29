//! The payment guard (B9, amendment 62). A hub whose database is older than its wallet, a
//! backup restored, would pay again what it had paid. Every distribution therefore spends the
//! wallet's anchor output and makes the next, so that two made from different databases
//! cannot both confirm; and before the hub pays, it reads what its wallet spent and holds it
//! to its own records. What it cannot account for freezes payments, and with them the
//! ledger, whose snapshot numbers an older database would sign a second time, until an
//! operator reconciles them (`hb-hub reconcile`).
//!
//! The wallet and the chain are read by the wallet's driver, off the engine's lock
//! (`core_wallet`, `wallet`); what they say is judged here.

use super::*;
use crate::chain::{AnchorSeen, OutPoint, ScanAsk, WalletScan, ANCHOR_SATS, PAYMENT_FINALITY};

/// How long a hub that has just started waits for its wallet to be read before it says that its
/// jobs wait for it. They go on waiting: a hub that cannot read what its wallet spent cannot
/// tell whether its database is older than itself, and would sign snapshot numbers twice.
const STARTUP_ALERT_MS: u64 = 120_000;

/// How long it holds them for its relays to answer: one that is gone does not stop the hub.
const PROBE_HOLD_MS: u64 = 30_000;

/// What a wallet needs before it is worth making an anchor from: the anchor and its fee.
pub const ANCHOR_INIT_MIN_SATS: u64 = 10_000;

/// `wallet_txs.kind` of the transaction that makes the first anchor.
pub const ANCHOR_INIT: &str = "anchor_init";

/// What the guard knows, beside `hub_meta`.
#[derive(Debug, Default)]
pub(super) struct PaymentGuard {
    /// The wallet was read since the hub started, and all it spent is accounted for.
    verified: bool,
    /// The wallet was read since the hub started, whatever was found.
    read: bool,
    /// The wallet holds less than its first anchor needs.
    unfunded: bool,
    /// The block it was last read at, and the anchor it was read for. A height alone would take
    /// the wallet for read after a reorganisation to a branch as high.
    verified_at: Option<(u32, Hash32)>,
    verified_for: Option<OutPoint>,
    /// The wallet has no anchor: a simulated chain's.
    simulated: bool,
    /// The anchor script, from `hub_meta` or the wallet.
    script: Option<Vec<u8>>,
    anchor: Option<OutPoint>,
    payments_frozen: Option<String>,
    ledger_frozen: Option<String>,
    /// Why nothing can be paid for now.
    waiting: Option<String>,
    /// That is a payment of the hub's own on its way, which holds nothing up that it should not.
    own_payment: bool,
    /// Jobs wait for the wallet to be read, since then.
    hold_since: Option<u64>,
    /// That the wallet is still unread was alerted.
    held_out: bool,
    /// The relays still to be asked for snapshots this hub signed.
    probes: std::collections::BTreeSet<String>,
}

/// What the wallet's driver is to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardStep {
    /// The wallet's spends are accounted for: payments may be followed, and made when
    /// [`Engine::anchor_spend`] names an anchor.
    Open,
    /// Read the wallet for this, and hand it to [`Engine::guard_scanned`].
    Scan(ScanAsk),
    /// Make the first anchor ([`Engine::record_anchor_init`]).
    MakeAnchor,
    /// Nothing is paid, followed or sent again.
    Shut,
}

impl Engine {
    pub(super) fn load_payment_guard(&mut self) -> anyhow::Result<()> {
        let (payments, ledger) = self.store.frozen()?;
        for r in payments.iter() {
            self.alert(format!("payments are frozen: {r}; run `hb-hub reconcile`"));
        }
        self.guard = PaymentGuard {
            script: self.store.anchor_script()?,
            anchor: self.store.anchor_outpoint()?,
            payments_frozen: payments,
            ledger_frozen: ledger,
            ..Default::default()
        };
        self.store
            .set_witness_file(self.cfg.wallet.witness_file.as_ref().map(Into::into));
        Ok(())
    }

    /// Hold jobs back until the wallet has been read, however long that takes, and the relays
    /// were asked what this hub signed (at most half a minute). On an empty database too: it
    /// may be all that is left of a hub that signed and paid. Called once, before anything of
    /// the hub runs.
    pub fn hold_until_reconciled(&mut self) {
        self.guard.probes = self.cfg.identity.relays.iter().cloned().collect();
        self.guard.hold_since = Some(self.now());
    }

    /// The relay at `url` was asked for this hub's snapshots, or could not be.
    pub fn relay_probed(&mut self, url: &str) {
        self.guard.probes.remove(url);
    }

    /// Which of the hub's snapshots a relay is asked for: its newest.
    pub fn snapshot_probe(&self) -> Value {
        let authors: Vec<String> = self.store.keys().all().iter().map(|k| k.hex()).collect();
        json!({
            "kinds": [hubledger::nostr::kinds::SNAPSHOT_HEADER],
            "authors": authors,
            "limit": 50,
        })
    }

    /// A snapshot header a relay holds as this hub's: counted if the hub's key signed it.
    pub fn snapshot_event_seen(&mut self, ev: &hubledger::nostr::Event) {
        let signer = hubledger::keys::parse_pubkey(&ev.pubkey).ok();
        if ev.kind != hubledger::nostr::kinds::SNAPSHOT_HEADER
            || !signer.is_some_and(|k| self.store.keys().contains(&k))
            || ev.tag("chain").is_some_and(|c| c != self.cfg.network.chain)
            || !ev.verify()
        {
            return;
        }
        let path = ev.tag("path").and_then(Path::parse);
        let seq = ev.tag("seq").and_then(|s| s.parse::<u32>().ok());
        if let (Some(p), Some(s)) = (path, seq) {
            self.snapshot_seen(p, s);
        }
    }

    /// The node mines on a root the hub sent it before it restarted. Whose number is past the
    /// database's: the hub took that snapshot, and the database does not have it.
    pub(super) fn node_snapshot_seen(&mut self, seq: u32) {
        self.snapshot_seen(Path::Federation, seq);
    }

    /// Whether a job that takes no snapshot now may go out: one a pool took or sent, whose own was
    /// taken when the hub declared it, or that has none.
    pub(crate) fn may_issue_job(&mut self, what: &str) -> bool {
        if self.storage_error.is_some() {
            return false;
        }
        match self.check_ledger_open() {
            Ok(()) => true,
            Err(e) => {
                tracing::info!("{what} is not issued: {e:#}");
                false
            }
        }
    }

    /// Refuses a new snapshot or job while the ledger is frozen, or the hub has just started
    /// and its wallet has not been read.
    pub(crate) fn check_ledger_open(&mut self) -> anyhow::Result<()> {
        if let Some(r) = &self.guard.ledger_frozen {
            anyhow::bail!("the ledger is frozen: {r}; run `hb-hub reconcile`");
        }
        if let Some(why) = self.blocks_backlogged() {
            anyhow::bail!("no new job: {why}");
        }
        if let Some(since) = self.guard.hold_since {
            let held = self.now().saturating_sub(since);
            // A hub with no wallet has nothing to read.
            let wallet =
                self.cfg.wallet.descriptor_file.is_some() || self.cfg.bitcoind.wallet.is_some();
            if wallet && !self.guard.read {
                let why = self
                    .guard
                    .waiting
                    .as_ref()
                    .map(|w| format!(": {w}"))
                    .unwrap_or_default();
                if held >= STARTUP_ALERT_MS && !std::mem::replace(&mut self.guard.held_out, true) {
                    self.alert(format!(
                        "the wallet could not be read two minutes after the hub started, and the \
                         hub makes no job until it is{why}"
                    ));
                }
                anyhow::bail!("jobs wait for the wallet's spends to be read{why}");
            }
            if !self.guard.probes.is_empty() && held < PROBE_HOLD_MS {
                anyhow::bail!("jobs wait for the relays to say what this hub signed");
            }
            self.guard.hold_since = None;
        }
        Ok(())
    }

    pub fn payments_frozen(&self) -> Option<&str> {
        self.guard.payments_frozen.as_deref()
    }

    pub fn ledger_frozen(&self) -> Option<&str> {
        self.guard.ledger_frozen.as_deref()
    }

    /// The freezes, as `/health` always shows them.
    pub(super) fn guard_alerts(&self) -> Vec<&str> {
        self.guard
            .payments_frozen
            .iter()
            .map(|r| r.as_str())
            .collect()
    }

    /// Freeze payments for `reason`, and the ledger with them when the database may be older
    /// than the hub (`stale`): what it would sign, it may have signed before.
    pub fn freeze_payments(&mut self, reason: String, stale: bool) {
        if self.guard.payments_frozen.is_some() && (!stale || self.guard.ledger_frozen.is_some()) {
            return;
        }
        let r = self.store.freeze(&reason, stale);
        self.check_store("payment freeze", r);
        self.guard.payments_frozen.get_or_insert(reason.clone());
        if stale {
            self.guard.ledger_frozen.get_or_insert(reason.clone());
            // Nobody mines on under a ledger the hub may not own.
            self.jobs.clear();
        }
        self.alert(format!(
            "payments are frozen: {reason}; run `hb-hub reconcile`"
        ));
    }

    /// A relay or the node holds a snapshot this hub signed that this database never made.
    pub fn snapshot_seen(&mut self, path: Path, seq: u32) {
        let ours = match self.store.max_snapshot_seq(path) {
            Ok(m) => m,
            Err(e) => {
                tracing::error!("reading the newest snapshot: {e:#}");
                return;
            }
        };
        if seq > ours {
            self.freeze_payments(
                format!(
                    "this hub signed {} snapshot {seq} and its database ends at {ours}: the \
                     database is older than the hub",
                    path.as_str()
                ),
                true,
            );
        }
    }

    /// The wallet has no anchor to spend: a simulated chain's.
    pub fn guard_simulated(&mut self) {
        self.guard.simulated = true;
        self.guard.read = true;
        self.guard.verified = true;
        self.guard.waiting = None;
    }

    /// The engine's own payments under its lock (`Engine::tick`) are for simulated chains: a
    /// wallet with an anchor is paid from by its driver alone.
    pub(super) fn guard_for_simulated(&mut self) -> bool {
        if !self.guard.simulated {
            match self.chain.anchor_script() {
                Ok(None) => self.guard_simulated(),
                Ok(Some(_)) => self.guard_blocked("the wallet's driver has yet to run".into()),
                Err(e) => self.guard_blocked(format!("{e:#}")),
            }
        }
        self.guard.simulated && self.guard.payments_frozen.is_none()
    }

    /// Whether the wallet has not told its anchor yet.
    pub fn guard_unread(&self) -> bool {
        !self.guard.simulated && self.guard.script.is_none()
    }

    pub fn guard_is_simulated(&self) -> bool {
        self.guard.simulated
    }

    /// Whether what the hub recorded may be sent again: the wallet was read since the start,
    /// and nothing froze payments.
    pub fn payments_open(&self) -> bool {
        self.storage_error.is_none() && self.guard.payments_frozen.is_none() && self.guard.verified
    }

    /// The wallet could not be read, for now.
    pub fn guard_blocked(&mut self, why: String) {
        tracing::debug!("reading the wallet: {why}");
        self.guard.waiting = Some(why);
        self.guard.own_payment = false;
    }

    /// The anchor the next distribution spends.
    pub fn anchor_spend(&self) -> Option<(OutPoint, Vec<u8>)> {
        self.guard.anchor.zip(self.guard.script.clone())
    }

    pub fn anchor_script(&self) -> Option<&[u8]> {
        self.guard.script.as_deref()
    }

    /// The anchor the wallet derives. Another than the one the database knows is another
    /// wallet, or another seed.
    pub fn set_anchor_script(&mut self, script: Vec<u8>) -> bool {
        match &self.guard.script {
            Some(s) if *s == script => true,
            Some(_) => {
                self.guard_blocked(
                    "the wallet derives another anchor than the one this database holds: it is \
                     not the wallet the hub paid from"
                        .into(),
                );
                self.alert_once(
                    "nothing is paid: the wallet is not the one this database paid from".into(),
                );
                false
            }
            None => {
                let r = self.store.put_anchor_script(&script);
                self.check_store("payment anchor", r);
                self.guard.script = Some(script);
                true
            }
        }
    }

    /// What the wallet's driver does at `tip` (its height and hash), the wallet's anchor script
    /// being known. `spendable`: what the wallet can pay with, when known.
    pub fn guard_step(&mut self, tip: (u32, Hash32), spendable: Option<u64>) -> GuardStep {
        if self.storage_error.is_some() {
            return GuardStep::Shut;
        }
        // Frozen since before a restart, the wallet is still read once: what it holds may say
        // that the ledger must be frozen too.
        let frozen = self.guard.payments_frozen.is_some();
        if frozen && (self.guard.read || self.guard.ledger_frozen.is_some()) {
            return GuardStep::Shut;
        }
        if self.guard.simulated {
            return if frozen {
                GuardStep::Shut
            } else {
                GuardStep::Open
            };
        }
        let Some(script) = self.guard.script.clone() else {
            return GuardStep::Shut;
        };
        // The database's own: a payment confirmed since moved it on.
        match self.store.anchor_outpoint() {
            Ok(a) => self.guard.anchor = a,
            Err(e) => {
                self.storage_failed("payment anchor", e);
                return GuardStep::Shut;
            }
        }
        let since = match self.store.reconciled_height() {
            Ok(h) => h,
            Err(e) => {
                self.storage_failed("reconciled height", e);
                return GuardStep::Shut;
            }
        };
        let ask = |anchor, history| {
            GuardStep::Scan(ScanAsk {
                anchor_script: script.clone(),
                since,
                anchor,
                history,
            })
        };
        // Once a block: a payment of another copy of the hub is seen when it confirms, though
        // nothing of this one's waits for it but a PSBT.
        let fresh = self.guard.verified
            && self.guard.verified_at == Some(tip)
            && self.guard.verified_for == self.guard.anchor;
        if self.guard.anchor.is_some() {
            return if fresh {
                GuardStep::Open
            } else {
                ask(self.guard.anchor, false)
            };
        }
        match self.anchor_init_row() {
            Some((_, _, false)) => {
                self.guard.waiting = Some(format!(
                    "the wallet's first anchor output waits for {PAYMENT_FINALITY} confirmations"
                ));
                if fresh {
                    GuardStep::Open
                } else {
                    ask(None, false)
                }
            }
            Some((txid, raw, true)) => {
                let Some(vout) = crate::chain::anchor_outputs(&raw, &script).first().copied()
                else {
                    self.guard.waiting = Some("the first anchor made no anchor output".into());
                    return GuardStep::Shut;
                };
                ask(Some(OutPoint { txid: txid.0, vout }), false)
            }
            None => {
                // The whole of the wallet's history is read when the hub starts, whatever the
                // wallet holds, and again to make the first one, once it has something to make
                // it from. Meanwhile each block is read for what spends its coins: another hub
                // may pay from them.
                self.guard.unfunded =
                    spendable.is_some_and(|s| s < ANCHOR_INIT_MIN_SATS + ANCHOR_SATS);
                if self.guard.unfunded {
                    self.guard.waiting = Some(
                        "the wallet has yet to receive what its first anchor output needs".into(),
                    );
                    if fresh {
                        return GuardStep::Shut;
                    }
                }
                ask(None, !(self.guard.unfunded && self.guard.verified))
            }
        }
    }

    /// Nothing was ever paid from this database.
    fn nothing_paid(&self) -> bool {
        self.store.distribution_count().is_ok_and(|n| n == 0)
    }

    /// The transaction that makes the first anchor: `(txid, raw, final)`.
    fn anchor_init_row(&self) -> Option<(Key32, Vec<u8>, bool)> {
        // One the external signer has yet to sign.
        if let Some(p) = self
            .pending_psbts()
            .into_iter()
            .find(|p| p.kind == ANCHOR_INIT)
        {
            return Some((p.txid, Vec::new(), false));
        }
        let rows = self.store.wallet_txs_of(ANCHOR_INIT).unwrap_or_else(|e| {
            tracing::error!("reading the first anchor: {e:#}");
            Vec::new()
        });
        let (txid, raw, _, confirmed) = rows.into_iter().next_back()?;
        let watched = self
            .watched_payments()
            .iter()
            .any(|(_, key, _, _)| *key == txid);
        Some((txid, raw, confirmed && !watched))
    }

    /// Judge what the wallet's driver read for `ask`.
    pub fn guard_scanned(&mut self, ask: &ScanAsk, scan: &WalletScan) -> GuardStep {
        if self.storage_error.is_some() {
            return GuardStep::Shut;
        }
        self.guard.read = true;
        let frozen = self.guard.payments_frozen.is_some();
        let shown = |t: &Hash32| btc::display_hex(t);
        let knows = |e: &Self, t: &Hash32| {
            e.store.knows_spend(&Key32(*t)).unwrap_or_else(|err| {
                tracing::error!("reading payments: {err:#}");
                false
            })
        };
        let baseline = self.store.anchor_baseline().unwrap_or(false);
        let unknown = scan.spends.iter().find(|s| !knows(self, &s.txid));
        if ask.anchor.is_none() && (ask.history || self.anchor_init_row().is_none()) {
            // What the wallet did before the hub first pays from it is not the hub's to
            // account for. What it does after a height accounted for is, an anchor or none.
            if let Some(s) = unknown.filter(|_| ask.since.is_some()) {
                return self.freeze_for_spend(s);
            }
            if !baseline {
                if let Some(t) = scan.touched.iter().find(|t| !knows(self, t)) {
                    self.freeze_payments(
                        format!(
                            "the wallet's anchor address was used before, by {}, and this \
                             database holds no anchor: it is from before the hub's first payment",
                            shown(t)
                        ),
                        true,
                    );
                    return GuardStep::Shut;
                }
                if !self.nothing_paid() {
                    // No sign of an older database: this one paid before anchors were.
                    self.freeze_payments(
                        "this database paid before the hub kept a payment anchor: check its \
                         payments and adopt them (`hb-hub reconcile --adopt`)"
                            .into(),
                        false,
                    );
                    return GuardStep::Shut;
                }
            }
            if frozen {
                return GuardStep::Shut;
            }
            self.guard.verified = true;
            self.guard.verified_at = Some((scan.tip, scan.tip_hash));
            self.guard.verified_for = ask.anchor;
            if ask.since.is_some() {
                self.reconciled_to(ask, scan);
            }
            if self.guard.unfunded || !ask.history {
                return GuardStep::Shut;
            }
            // All the wallet does from here on is the hub's.
            if ask.since.is_none() {
                let r = self.store.put_reconciled_height(scan.tip);
                self.check_store("reconciled height", r);
            }
            return GuardStep::MakeAnchor;
        }
        if let Some(s) = unknown {
            return self.freeze_for_spend(s);
        }
        match (ask.anchor, scan.anchor) {
            (Some(a), Some(AnchorSeen::Unspent)) => {
                if !knows(self, &a.txid) {
                    self.freeze_payments(
                        format!("the anchor {a} is of no payment this database holds"),
                        true,
                    );
                    return GuardStep::Shut;
                }
                if self.guard.anchor.is_none() && !frozen {
                    // The first one, final now.
                    let r = self.store.put_anchor_outpoint(&a);
                    self.check_store("payment anchor", r);
                    self.guard.anchor = Some(a);
                    tracing::info!(anchor = %a, "the wallet's payment anchor is set");
                }
                self.guard.waiting = None;
                self.guard.own_payment = false;
            }
            (Some(a), Some(AnchorSeen::SpentBy(t))) => {
                if !knows(self, &t) {
                    self.freeze_payments(
                        format!(
                            "the anchor {a} was spent by {}, which this database has no record of",
                            shown(&t)
                        ),
                        true,
                    );
                    return GuardStep::Shut;
                }
                if self.distribution_was_replaced(&Key32(t)) {
                    self.freeze_payments(
                        format!(
                            "{} spends the anchor, and its miners were credited again as if it \
                             never would confirm",
                            shown(&t)
                        ),
                        true,
                    );
                    return GuardStep::Shut;
                }
                self.guard.waiting = Some(format!("the anchor is spent by {}", shown(&t)));
                self.guard.own_payment = true;
            }
            (Some(a), _) => {
                // Its own transaction is in no block for now: a reorganisation, after which it
                // is sent again.
                self.guard.waiting = Some(format!(
                    "the anchor {a} is neither in the chain nor the mempool"
                ));
                self.guard.own_payment = false;
                if self.guard.anchor.is_none() {
                    return GuardStep::Shut;
                }
            }
            (None, _) => {}
        }
        if frozen {
            return GuardStep::Shut;
        }
        self.guard.verified = true;
        self.guard.verified_at = Some((scan.tip, scan.tip_hash));
        self.guard.verified_for = ask.anchor;
        self.reconciled_to(ask, scan);
        GuardStep::Open
    }

    /// The wallet's spends to `scan`'s tip are accounted for. A block deep enough stays: nothing
    /// before it is read again.
    fn reconciled_to(&mut self, ask: &ScanAsk, scan: &WalletScan) {
        let settled = scan.tip.saturating_sub(PAYMENT_FINALITY);
        if ask.since.is_none_or(|s| s < settled) {
            let r = self.store.put_reconciled_height(settled);
            self.check_store("reconciled height", r);
        }
    }

    fn freeze_for_spend(&mut self, s: &crate::chain::WalletSpend) -> GuardStep {
        self.freeze_payments(
            format!(
                "{} spends the wallet's coins and this database has no record of it{}: the \
                 database is older than the hub, or the wallet was used outside it",
                btc::display_hex(&s.txid),
                s.height
                    .map(|h| format!(" (block {h})"))
                    .unwrap_or_default()
            ),
            true,
        );
        GuardStep::Shut
    }

    /// Whether the distribution one of whose transactions `txid` is was given up and its
    /// miners credited again.
    fn distribution_was_replaced(&self, txid: &Key32) -> bool {
        self.store
            .conn()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM distributions d
                   LEFT JOIN tx_candidates c ON c.origin = d.txid
                   LEFT JOIN spend_journal j ON j.origin_txid = d.txid
                   WHERE d.status = 'replaced'
                     AND (d.txid = ?1 OR c.txid = ?1 OR j.candidate_txid = ?1))",
                [&txid.0[..]],
                |r| r.get(0),
            )
            .unwrap_or(false)
    }

    /// Whether the next distribution waits only for the last, whose anchor it spends: how every
    /// payment goes, and no failure to alert. One that stays unconfirmed has its own alert.
    pub(super) fn follows_own_payment(&self) -> bool {
        self.guard.payments_frozen.is_none()
            && self.guard.verified
            && self.guard.waiting.is_some()
            && self.guard.own_payment
    }

    /// Why no distribution may be planned now; `None` when one may.
    pub(super) fn payments_shut(&self) -> Option<String> {
        if let Some(r) = &self.guard.payments_frozen {
            return Some(format!("payments are frozen: {r}"));
        }
        if !self.guard.verified {
            return Some(format!(
                "payments wait for the wallet's spends to be read{}",
                self.guard
                    .waiting
                    .as_ref()
                    .map(|w| format!(": {w}"))
                    .unwrap_or_default()
            ));
        }
        if !self.guard.simulated {
            if let Some(w) = &self.guard.waiting {
                return Some(w.clone());
            }
            if self.guard.anchor.is_none() {
                return Some("payments wait for the wallet's first anchor output".to_string());
            }
        }
        if let Err(e) = self.store.witness_ready() {
            return Some(format!("payments wait for the witness file: {e:#}"));
        }
        None
    }

    /// Record the transaction that makes the first anchor, before it is sent. Whether it was
    /// written.
    #[must_use]
    pub fn record_anchor_init(&mut self, txid: &Key32, raw: &[u8], meta: CandidateMeta) -> bool {
        if self.anchor_init_row().is_some() {
            return false;
        }
        let written = self.record_wallet_tx(txid, raw, ANCHOR_INIT, Some(meta));
        if written {
            tracing::info!(
                txid = %btc::display_hex(&txid.0),
                "making the wallet's first payment anchor"
            );
        }
        written
    }

    /// The recorded distribution `origin` can never confirm: `by`, at `height`, spends the
    /// wallet's anchor too. Recorded here, it is another of the hub's payments, and once it is
    /// final `origin`'s miners are owed again. Not recorded, it is a payment from a database
    /// this one is older than: what it paid is not known, and nothing is credited. And if the
    /// journal has `by` as one of `origin`'s own, a fee bump whose PSBT the external signer
    /// signed and sent without answering, `by` (`raw`) is the payment, and nothing is owed again.
    /// `None` while `origin` still waits; else what it dropped that waited for a signer.
    pub fn anchored_conflict(
        &mut self,
        origin: &Key32,
        by: &Key32,
        raw: &[u8],
        height: u32,
        tip: u32,
    ) -> Option<Vec<(String, Key32)>> {
        let of = |t: &Key32| self.store.journal_origin(t);
        match (of(by), of(origin)) {
            (Ok(Some(b)), Ok(o)) if b == o.unwrap_or(*origin) => {
                return self
                    .record_replacement(origin, by, raw)
                    .then(|| self.payment_confirmed(origin, by, raw, height));
            }
            (Ok(_), Ok(_)) => {}
            (Err(e), _) | (_, Err(e)) => {
                tracing::error!("reading the spend journal: {e:#}");
                return None;
            }
        }
        if !self.store.knows_spend(by).unwrap_or(false) {
            self.freeze_payments(
                format!(
                    "distribution {} was replaced by {}, a payment spending the same anchor that \
                     this database has no record of",
                    btc::display_hex(&origin.0),
                    btc::display_hex(&by.0)
                ),
                true,
            );
            return None;
        }
        (tip.saturating_add(1) >= height.saturating_add(PAYMENT_FINALITY))
            .then(|| self.recredit_replaced_payment(origin))
    }

    pub(super) fn guard_json(&self) -> Value {
        json!({
            "payments_frozen": self.guard.payments_frozen,
            "ledger_frozen": self.guard.ledger_frozen,
            "verified": self.guard.verified,
            "anchor": self.guard.anchor.map(|a| a.to_string()),
            "waiting": self.guard.waiting,
        })
    }

    pub(super) fn guard_metrics(&self) -> String {
        format!(
            "# TYPE hb_payments_frozen gauge\nhb_payments_frozen {}\n\
             # TYPE hb_ledger_frozen gauge\nhb_ledger_frozen {}\n",
            self.guard.payments_frozen.is_some() as u8,
            self.guard.ledger_frozen.is_some() as u8
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::WalletSpend;

    fn engine() -> (Engine, Clock) {
        let clock = Clock::starting_at(20_400 * DAY_MS + 3_600_000);
        let mut e = split_auto::test_engine_on(clock.clone(), Default::default(), None);
        e.cfg.bitcoind.wallet = Some("hub".into());
        assert!(e.set_anchor_script(vec![0x51, 0x01]));
        (e, clock)
    }

    fn scan(tip: (u32, Hash32)) -> WalletScan {
        WalletScan {
            tip: tip.0,
            tip_hash: tip.1,
            spends: Vec::new(),
            touched: Vec::new(),
            anchor: None,
        }
    }

    /// A wallet that cannot be read holds jobs back for as long as it cannot: no timeout opens a
    /// hub that does not know what it paid.
    #[test]
    fn b9_a_wallet_not_read_never_opens_the_ledger() {
        let (mut e, clock) = engine();
        e.hold_until_reconciled();
        e.guard_blocked("bitcoind is still reading the chain".into());
        for _ in 0..48 {
            clock.advance_ms(3_600_000);
            let why = e.check_ledger_open().unwrap_err().to_string();
            assert!(why.contains("still reading the chain"), "{why}");
        }
        let said = |e: &Engine| {
            let of = |a: &&String| a.contains("could not be read two minutes after");
            e.alerts.iter().filter(of).count()
        };
        assert_eq!(said(&e), 1);
        assert!(!e.payments_open());
        // Read, it opens.
        let tip = (100, [1; 32]);
        let GuardStep::Scan(ask) = e.guard_step(tip, Some(1_000_000)) else {
            panic!("the wallet is to be read");
        };
        e.guard_scanned(&ask, &scan(tip));
        e.check_ledger_open().unwrap();
        assert!(e.payments_open());
    }

    /// A database with no snapshot and a wallet with no money may be all that is left of a hub
    /// that signed and paid: both are held to what the node and the wallet say.
    #[test]
    fn b9_an_empty_database_and_an_empty_wallet_are_checked_too() {
        let (mut e, _) = engine();
        assert_eq!(e.store.max_snapshot_seq(Path::Federation).unwrap(), 0);
        e.hold_until_reconciled();
        assert!(e.check_ledger_open().is_err(), "held at once");
        e.node_snapshot_seen(7);
        assert!(e.ledger_frozen().unwrap().contains("snapshot 7"));

        let (mut e, _) = engine();
        let tip = (100, [1; 32]);
        let GuardStep::Scan(ask) = e.guard_step(tip, Some(0)) else {
            panic!("an empty wallet is read too");
        };
        assert!(ask.history);
        let mut found = scan(tip);
        found.touched.push([9; 32]);
        assert_eq!(e.guard_scanned(&ask, &found), GuardStep::Shut);
        assert!(e.ledger_frozen().unwrap().contains("used before"));

        // Read and found clean, it waits for money and makes no anchor meanwhile.
        let (mut e, _) = engine();
        let GuardStep::Scan(ask) = e.guard_step(tip, Some(0)) else {
            panic!("read");
        };
        assert_eq!(e.guard_scanned(&ask, &scan(tip)), GuardStep::Shut);
        assert_eq!(e.guard_step(tip, Some(0)), GuardStep::Shut);
        assert!(e.payments_frozen().is_none());
        let GuardStep::Scan(ask) = e.guard_step(tip, Some(1_000_000)) else {
            panic!("read again to make the first anchor");
        };
        assert_eq!(e.guard_scanned(&ask, &scan(tip)), GuardStep::MakeAnchor);
    }

    /// The first anchor lost its coins to a transfer of the hub's own, now final: the hub makes
    /// another, rather than wait for an output that never will be.
    #[test]
    fn b9_a_first_anchor_replaced_for_good_is_made_again() {
        let (mut e, _) = engine();
        let (init, by) = (Key32([3; 32]), Key32([4; 32]));
        assert!(e.record_wallet_tx(&init, &[1], ANCHOR_INIT, None));
        assert!(e.record_wallet_tx(&by, &[2], "consolidation", None));
        assert!(e.anchored_conflict(&init, &by, &[2], 100, 104).is_none());
        assert_eq!(e.store.wallet_txs_of(ANCHOR_INIT).unwrap().len(), 1);
        assert!(e.anchored_conflict(&init, &by, &[2], 100, 105).is_some());
        let tip = (105, [1; 32]);
        let GuardStep::Scan(ask) = e.guard_step(tip, Some(1_000_000)) else {
            panic!("the wallet is to be read");
        };
        assert_eq!((ask.anchor, ask.history), (None, true));
        assert_eq!(e.guard_scanned(&ask, &scan(tip)), GuardStep::MakeAnchor);
    }

    /// Payments frozen before a restart: the wallet is read once all the same, since it may show
    /// that the ledger is to be frozen with them.
    #[test]
    fn b9_a_frozen_hub_still_reads_its_wallet() {
        let (mut e, _) = engine();
        e.freeze_payments("a test".into(), false);
        let tip = (100, [1; 32]);
        let GuardStep::Scan(ask) = e.guard_step(tip, Some(1_000_000)) else {
            panic!("read once");
        };
        let mut found = scan(tip);
        found.touched.push([9; 32]);
        assert_eq!(e.guard_scanned(&ask, &found), GuardStep::Shut);
        assert!(e.ledger_frozen().is_some());
        assert_eq!(e.guard_step(tip, Some(1_000_000)), GuardStep::Shut);
    }

    /// Another block at the same height is another chain: what the wallet spent is read again.
    #[test]
    fn b9_a_reorganisation_at_one_height_is_read_again() {
        let (mut e, _) = engine();
        let a = OutPoint {
            txid: [3; 32],
            vout: 0,
        };
        assert!(e.record_wallet_tx(&Key32(a.txid), &[1], ANCHOR_INIT, None));
        e.store.put_anchor_outpoint(&a).unwrap();
        let tip = (100, [1; 32]);
        let GuardStep::Scan(ask) = e.guard_step(tip, None) else {
            panic!("read");
        };
        let mut seen = scan(tip);
        seen.anchor = Some(AnchorSeen::Unspent);
        assert_eq!(e.guard_scanned(&ask, &seen), GuardStep::Open);
        assert_eq!(e.guard_step(tip, None), GuardStep::Open);
        let other = (100, [2; 32]);
        let GuardStep::Scan(ask) = e.guard_step(other, None) else {
            panic!("the other block at 100 has yet to be read");
        };
        let mut seen = scan(other);
        seen.anchor = Some(AnchorSeen::Unspent);
        seen.spends.push(WalletSpend {
            txid: [8; 32],
            height: Some(100),
        });
        assert_eq!(e.guard_scanned(&ask, &seen), GuardStep::Shut);
        assert!(e.payments_frozen().is_some());
    }

    /// Frozen, the hub records nothing more to be sent: not a bump, a sweep, a merge or a PSBT,
    /// nor an answer the external signer gives. What left already it still takes note of.
    #[test]
    fn b9_a_frozen_hub_records_nothing_to_send() {
        let (mut e, _) = engine();
        let (t, m) = (Key32([5; 32]), CandidateMeta::default());
        assert!(e.record_wallet_tx(&t, &[1], "sweep", Some(m)));
        let p = PendingPsbt {
            txid: Key32([6; 32]),
            kind: "bump".into(),
            origin: t,
            psbt: vec![1],
            meta: m,
            created_ms: 0,
        };
        assert!(e.record_psbt(&p.txid, "bump", &t, &[1], m));
        e.freeze_payments("a test".into(), false);
        let new = Key32([7; 32]);
        assert!(!e.record_wallet_tx(&new, &[1], "sweep", Some(m)));
        assert!(!e.record_bump(&t, "sweep", &new, &[1], m));
        assert!(!e.record_psbt(&new, "sweep", &new, &[1], m));
        assert!(!e.record_consolidations(&[(new, &[1], Some(m))]));
        assert_eq!(e.finish_psbt(&p, &[1]), None);
        assert!(!e.store.knows_spend(&new).unwrap());
        assert_eq!(e.pending_psbts().len(), 1);
        assert!(e.storage_error.is_none());
        assert!(e.record_replacement(&t, &new, &[1]));
    }

    /// The operator adopted what the hub paid before it kept an anchor, and the wallet has too
    /// little for its first one. Each block is read all the same: another hub that pays from the
    /// wallet is seen, and freezes this one, before it makes its anchor or without one.
    #[test]
    fn b9_a_wallet_with_no_anchor_yet_is_read_at_each_block() {
        for spendable in [0, 1_000_000] {
            let (mut e, _) = engine();
            e.store.put_anchor_baseline(90).unwrap();
            e.store.put_reconciled_height(90).unwrap();
            if spendable == 0 {
                for h in 100..103 {
                    let tip = (h, [h as u8; 32]);
                    let GuardStep::Scan(ask) = e.guard_step(tip, Some(0)) else {
                        panic!("block {h} was not read");
                    };
                    // The UTXO set is searched once.
                    assert_eq!((ask.since.is_some(), ask.history), (true, h == 100));
                    assert_eq!(e.guard_scanned(&ask, &scan(tip)), GuardStep::Shut);
                    assert!(e.payments_open());
                    assert_eq!(e.guard_step(tip, Some(0)), GuardStep::Shut, "once a block");
                }
            }
            let tip = (103, [9; 32]);
            let GuardStep::Scan(ask) = e.guard_step(tip, Some(spendable)) else {
                panic!("read");
            };
            let mut found = scan(tip);
            found.spends.push(WalletSpend {
                txid: [8; 32],
                height: Some(103),
            });
            assert_eq!(e.guard_scanned(&ask, &found), GuardStep::Shut);
            assert!(e.payments_frozen().unwrap().contains("no record of it"));
            assert!(e.ledger_frozen().is_some());
            assert!(!e.payments_open());
        }

        // Before the hub ever paid, the wallet's own past is not the hub's.
        let (mut e, _) = engine();
        let tip = (100, [1; 32]);
        let GuardStep::Scan(ask) = e.guard_step(tip, Some(1_000_000)) else {
            panic!("read");
        };
        let mut found = scan(tip);
        found.spends.push(WalletSpend {
            txid: [8; 32],
            height: Some(50),
        });
        assert_eq!(e.guard_scanned(&ask, &found), GuardStep::MakeAnchor);
    }
}
