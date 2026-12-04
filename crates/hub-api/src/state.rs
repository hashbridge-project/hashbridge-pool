//! The hub's in-memory state, mirroring the Reference schemas' hub tables. The
//! SQLite store (`store.rs`) is the durable copy and rebuilds this at startup.
//! `shares` and `receipts` grow at the share rate, so they live only in the store;
//! `snapshots` here is a cache of the live job sets' snapshots.
//!
//! The hub keeps one ledger per path (spec §8, TDR 06 §5.1): its scores,
//! snapshot sequence and rescales are [`PathLedger`]s, one for the federation
//! and one for the upstream path. Everything else is shared by the paths.

use hubledger::nostr::Event;
use hubledger::scoring::ScoreLedger;
use hubledger::types::{LedgerLeaf, Path, Receipt, Rescale, SnapshotHeader};
use hubledger::util::{hex_vec, Key32};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

fn federation() -> Path {
    Path::Federation
}

fn one_u64() -> u64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinerRow {
    pub alias: Option<String>,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
}

/// A miner's payout binding: a kind-38380 event, or the implicit binding of a
/// miner that mines as its payout address (ADR-006 §6). That one has no event:
/// its `event_id` is the miner's address id, `raw_event` is `None`, it is
/// public and it never changes, since the id is the script's hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Binding {
    pub event_id: String,
    #[serde(with = "hex_vec")]
    pub payout_script: Vec<u8>,
    pub donation_bps: Option<u16>,
    pub alias: Option<String>,
    pub public: bool,
    pub created_at: u64,
    pub effective_block: u32,
    pub raw_event: Option<Event>,
    /// Mode A or B (B#8), from the event's `mode` tag: an address binding is A.
    #[serde(default)]
    pub payout_mode: hubledger::nostr::PayoutMode,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BindingState {
    pub active: Option<Binding>,
    pub pending: Option<Binding>,
}

/// A worker on one path: a miner's named worker, counted apart for the
/// federation and upstream paths (`workers` is unique by all three). A
/// worker on a split port has a row per path it mined, each with that
/// path's shares; `/miner` shows them as one worker (TDR 06 §5.3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WorkerId {
    pub npub: Key32,
    pub name: String,
    pub path: Path,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerStats {
    pub accepted: u64,
    pub stale: u64,
    pub rejected: u64,
    pub last_share_ms: u64,
    pub best_share_diff: f64,
    /// `(accepted_ms, weight)` over the last 24 h, for hashrate estimates.
    pub recent: VecDeque<(u64, u64)>,
    /// Work accepted on this path since 00:00 UTC, which a split port
    /// routes by (TDR 06 §5.3). Kept in memory, like `recent`.
    #[serde(skip)]
    pub today: crate::split::DayWork,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredReceipt {
    pub seq: u64,
    pub receipt: Receipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAccountReceipt {
    pub seq: u64,
    pub receipt: hubledger::account::AccountReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinerAccountRow {
    pub npub: Key32,
    pub account_id: Key32,
    pub pool: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPoolShareRow {
    pub share_hash: Key32,
    pub account_id: Key32,
    pub npub: Key32,
    pub job_id: u64,
    pub pool_job_id: u32,
    pub channel_id: u32,
    pub target: u32,
    pub seq: Option<u32>,
    pub verdict: PoolVerdict,
    pub code: Option<String>,
    pub ack_seq: Option<u32>,
    pub block: bool,
    pub created_ms: u64,
    pub updated_ms: u64,
    pub pool: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountOutageRow {
    pub id: i64,
    pub account_id: Key32,
    pub start_ms: u64,
    pub end_ms: Option<u64>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSnapshot {
    pub header: SnapshotHeader,
    pub leaves: Vec<LedgerLeaf>,
    pub template_id: u64,
    pub referenced_by: Option<Key32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubShareRow {
    pub share_hash: Key32,
    pub snapshot_seq: u32,
    pub height: u32,
    pub sent_ms: u64,
    pub accepted: Option<bool>,
    pub reason: Option<String>,
    pub block: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaidShareRow {
    pub share_hash: Key32,
    pub snapshot_seq: u32,
    pub sats: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowPayoutRow {
    pub block_hash: Key32,
    pub height: u32,
    pub total_sats: u64,
    pub donation_sats: u64,
    pub received_ms: u64,
    pub shares: Vec<PaidShareRow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Credit,
    HubFee,
    Donation,
    Payout,
    DustCarry,
    /// Mode B (B#8): a mint moves this much of a miner's balance to the eHash account.
    EhashMint,
    /// Mode B: a redemption moves this much out of the eHash account.
    EhashRedeem,
}

/// One movement of a miner's balance. Credits, fees and donations carry the
/// path that earned them. A miner has one balance across paths, which mode A
/// pays in one output (TDR 06 §5.1); its payout is written as one entry per
/// path, each clearing that path's part, so the parts add up to the output.
/// An upstream credit, fee or donation names the UTC day whose obligation it
/// is (`period_day`, days since the epoch; TDR 06 §5.5), and the closing
/// upstream snapshot that gave the miner's donation rate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub npub: Key32,
    #[serde(default = "federation")]
    pub path: Path,
    pub kind: EntryKind,
    pub sats: i64,
    pub block_hash: Option<Key32>,
    pub snapshot_seq: Option<u32>,
    pub txid: Option<Key32>,
    pub created_ms: u64,
    #[serde(default)]
    pub period_day: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistributionOutput {
    pub vout: u32,
    pub npub: Key32,
    #[serde(with = "hex_vec")]
    pub script: Vec<u8>,
    pub sats: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Distribution {
    pub txid: Key32,
    pub created_ms: u64,
    pub outputs: Vec<DistributionOutput>,
}

/// A payout script as hex in JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScriptHex(#[serde(with = "hex_vec")] pub Vec<u8>);

/// A block the hub found on its own template, paying its own script. On the
/// federation path (no sidecar, or the link down) it awaits maturity and then
/// pays the snapshot it committed. On the upstream path it is solo work the
/// hub keeps (TDR 06 §5.2): what the hub owes for upstream work does not
/// depend on blocks (U2, step 5), so nothing is split from it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StandaloneBlock {
    pub block_hash: Key32,
    pub height: u32,
    pub value: u64,
    pub snapshot_seq: u32,
    pub paid: bool,
    #[serde(default = "federation")]
    pub path: Path,
}

/// What became of a share the hub sent, or meant to send, to its upstream
/// pool (TDR 06 §5.2, TDR 06a §4.3). The pool answers rejections per share
/// and acceptances in batches, so a submitted share stays `Submitted` until a
/// batch covers it, and becomes `Unconfirmed` when none does in time or the
/// session ends first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolVerdict {
    /// Queued for the pool; not sent yet.
    Pending,
    /// Sent as `SubmitSharesExtended`; no verdict yet.
    Submitted,
    /// Covered by a `SubmitShares.Success` batch.
    Accepted,
    /// `SubmitShares.Error`, with the pool's code.
    Rejected,
    /// No verdict before the acknowledgement timeout or the session's end.
    Unconfirmed,
    /// Never sent (the job failed, the link was down, the tip moved, or the
    /// client's own check refused it), with the reason.
    Dropped,
}

impl PoolVerdict {
    pub const ALL: [PoolVerdict; 6] = [
        PoolVerdict::Pending,
        PoolVerdict::Submitted,
        PoolVerdict::Accepted,
        PoolVerdict::Rejected,
        PoolVerdict::Unconfirmed,
        PoolVerdict::Dropped,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            PoolVerdict::Pending => "pending",
            PoolVerdict::Submitted => "submitted",
            PoolVerdict::Accepted => "accepted",
            PoolVerdict::Rejected => "rejected",
            PoolVerdict::Unconfirmed => "unconfirmed",
            PoolVerdict::Dropped => "dropped",
        }
    }

    pub fn parse(s: &str) -> Option<PoolVerdict> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }

    /// No further verdict follows.
    pub fn is_final(self) -> bool {
        !matches!(self, PoolVerdict::Pending | PoolVerdict::Submitted)
    }
}

/// A `pool_shares` row: a hub share that met its upstream job's pool target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolShareRow {
    pub share_hash: Key32,
    /// The hub's job and the pool's id for it (`SetCustomMiningJob.Success`).
    pub job_id: u64,
    pub pool_job_id: u32,
    pub channel_id: u32,
    /// The target the pool bound to the job, compact.
    pub target: u32,
    /// `SubmitSharesExtended.sequence_number`, once sent (per channel).
    pub seq: Option<u32>,
    pub verdict: PoolVerdict,
    /// The pool's error code, or why the share was dropped or unconfirmed.
    pub code: Option<String>,
    /// `last_sequence_number` of the batch that accepted it.
    pub ack_seq: Option<u32>,
    /// The share met the Bitcoin target.
    pub block: bool,
    pub created_ms: u64,
    pub updated_ms: u64,
    /// The pool it was sent to, by its name in `[upstream]` (TDR 06b §4.8);
    /// `None` on rows from before backup pools.
    pub pool: Option<String>,
}

/// An `upstream_pool_periods` row (TDR 06b §4.8): the hub mined for `pool`
/// from its first custom job at `start_ms` until it left the pool, or an
/// outage began, at `end_ms`. With the outages, the periods tile the hub's
/// upstream time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolPeriodRow {
    pub id: i64,
    pub pool: String,
    pub start_ms: u64,
    pub end_ms: Option<u64>,
    /// Why the hub left it: `outage: <reason>`, `failing over to <name>`,
    /// `failing back to <name>`, `hub stopped`.
    pub end_reason: Option<String>,
}

/// An `upstream_outages` row (TDR 06 §5.2): the pool or its JDS was
/// unreachable, or refused custom jobs, from `start_ms` until a custom job
/// was active again at `end_ms`. Upstream jobs were solo jobs paying the hub
/// from the start, and from `routed_ms` (after `outage_solo_secs`) every port
/// routed all work to the federation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutageRow {
    pub id: i64,
    pub start_ms: u64,
    pub end_ms: Option<u64>,
    pub routed_ms: Option<u64>,
    pub reason: String,
}

/// A `federation_fallbacks` row: the hub mined standalone, its node or sidecar gone,
/// from `start_ms` until `end_ms`, and these are the federation snapshots its
/// standalone jobs paid, ascending. Rule 7 leaves the work credited on them out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackRow {
    pub id: i64,
    pub start_ms: u64,
    pub end_ms: Option<u64>,
    pub reason: String,
    pub snapshots: Vec<u32>,
}

/// An `upstream_days` row: what the hub owes one miner for one UTC day's
/// upstream receipts under one terms version (TDR 06 §5.7, U2), as it
/// credited it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamDayRow {
    /// Days since the Unix epoch, UTC.
    pub day: u64,
    pub npub: Key32,
    pub terms_seq: u32,
    /// `W`: the receipts' `share_weight` sum.
    #[serde(with = "hubledger::util::u128_str")]
    pub work: u128,
    pub receipts: u32,
    /// The upstream snapshot current at the day's close, whose leaf gave the
    /// donation rate; `None` when the hub had none.
    pub snapshot_seq: Option<u32>,
    pub donation_bps: u16,
    pub value_sats: u64,
    pub gross_sats: u64,
    pub donation_sats: u64,
    pub fee_sats: u64,
    pub net_sats: u64,
    pub settled_ms: u64,
}

/// An `upstream_payments` row: an output paying the hub's upstream payout
/// script in a main-chain block, outside a coinbase (TDR 06 §5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPaymentRow {
    pub txid: Key32,
    pub vout: u32,
    pub sats: u64,
    pub height: u32,
    pub block_hash: Key32,
    /// The block's header time, Unix seconds; `day` is its UTC day.
    pub block_time: u32,
    pub day: u64,
    pub seen_ms: u64,
}

/// A `split_auto` row: a UTC day's `split=auto` federation fraction with
/// its inputs (TDR 06 §5.4), the terms version whose split parameters it
/// used, and when the hub computed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoDayRow {
    pub auto: hubledger::split_auto::AutoDay,
    pub terms_seq: u32,
    pub computed_ms: u64,
}

/// One path's ledger: its scores, snapshot sequence and rescales.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathLedger {
    pub ledger: ScoreLedger,
    pub next_snapshot_seq: u32,
    /// Snapshots of the path's live job sets; older ones are read from the store.
    pub snapshots: BTreeMap<u32, StoredSnapshot>,
    pub rescales: Vec<Rescale>,
}

impl PathLedger {
    pub fn new(ledger: ScoreLedger) -> Self {
        Self {
            ledger,
            next_snapshot_seq: 1,
            snapshots: BTreeMap::new(),
            rescales: Vec::new(),
        }
    }

    /// The newest snapshot taken on this path (0 before the first).
    pub fn newest_seq(&self) -> u32 {
        self.next_snapshot_seq.saturating_sub(1)
    }
}

/// How one entry moves an account's `positive_since` (B#8): a balance rising from zero
/// or less starts it at the entry's time, one falling to zero or less clears it, and
/// anything else (a partial mint, a credit to a positive balance) leaves it. The store
/// applies the same rule entry by entry ([`crate::store::Store`]).
pub fn next_positive_since(
    map: &mut std::collections::HashMap<Key32, u64>,
    npub: &Key32,
    before: i64,
    after: i64,
    at_ms: u64,
) {
    if after <= 0 {
        map.remove(npub);
    } else if before <= 0 {
        map.insert(*npub, at_ms);
    }
}

/// Maximum number of recent [`LedgerEntry`] rows kept in RAM on [`HubState`].
/// Current balances always live in [`HubState::balances`] (backed durably by
/// SQLite `account_balances`), and per-account/per-block history queries read
/// SQLite via indexes, so bounding this queue prevents unbounded RAM growth on
/// long-running hubs.
pub const MAX_IN_MEMORY_LEDGER_ENTRIES: usize = 4_096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubState {
    pub federation: PathLedger,
    pub upstream: PathLedger,
    pub next_receipt_seq: u64,
    #[serde(default = "one_u64")]
    pub next_account_receipt_seq: u64,
    pub miners: BTreeMap<Key32, MinerRow>,
    pub bindings: BTreeMap<Key32, BindingState>,
    pub aliases: BTreeMap<String, Key32>,
    pub workers: BTreeMap<WorkerId, WorkerStats>,
    pub window_payouts: Vec<WindowPayoutRow>,
    /// Recent ledger entries kept in RAM (bounded by [`MAX_IN_MEMORY_LEDGER_ENTRIES`]);
    /// add through [`HubState::push_entries`] so `balances` follows.
    pub ledger_entries: VecDeque<LedgerEntry>,
    /// Running balance per account and path (durable in SQLite `account_balances`).
    #[serde(skip)]
    pub balances: std::collections::HashMap<(Key32, Path), i64>,
    pub distributions: Vec<Distribution>,
    pub standalone_blocks: Vec<StandaloneBlock>,
    /// Latest committed payout script per miner (from the leaf of the last paid snapshot).
    pub pay_scripts: BTreeMap<Key32, ScriptHex>,
    /// Since when each account's balance (both paths) has been above zero (B#8): set
    /// when it rises from zero or less, cleared when it falls back to zero or less.
    /// Durable in SQLite `account_positive_since`, written with the entries.
    #[serde(skip)]
    pub positive_since: std::collections::HashMap<Key32, u64>,
    pub last_distribution_ms: u64,
    pub next_template_id: u64,
}

impl HubState {
    /// Fresh state: both paths start from `ledger`'s parameters.
    pub fn new(ledger: ScoreLedger) -> Self {
        Self {
            federation: PathLedger::new(ledger.clone()),
            upstream: PathLedger::new(ledger),
            next_receipt_seq: 1,
            next_account_receipt_seq: 1,
            miners: BTreeMap::new(),
            bindings: BTreeMap::new(),
            aliases: BTreeMap::new(),
            workers: BTreeMap::new(),
            window_payouts: Vec::new(),
            ledger_entries: VecDeque::new(),
            balances: Default::default(),
            distributions: Vec::new(),
            standalone_blocks: Vec::new(),
            pay_scripts: BTreeMap::new(),
            positive_since: Default::default(),
            last_distribution_ms: 0,
            next_template_id: 1,
        }
    }

    pub fn path(&self, path: Path) -> &PathLedger {
        match path {
            Path::Federation => &self.federation,
            Path::Upstream => &self.upstream,
        }
    }

    pub fn path_mut(&mut self, path: Path) -> &mut PathLedger {
        match path {
            Path::Federation => &mut self.federation,
            Path::Upstream => &mut self.upstream,
        }
    }

    /// The account's balance, both paths together: what mode A pays.
    pub fn balance(&self, npub: &Key32) -> i64 {
        [Path::Federation, Path::Upstream]
            .iter()
            .map(|p| self.path_balance(npub, *p))
            .sum()
    }

    /// The part of the account's balance that `path` earned.
    pub fn path_balance(&self, npub: &Key32, path: Path) -> i64 {
        self.balances.get(&(*npub, path)).copied().unwrap_or(0)
    }

    /// Append ledger entries and update the per-account balances.
    pub fn push_entries(&mut self, entries: impl IntoIterator<Item = LedgerEntry>) {
        for e in entries {
            let before = self.balance(&e.npub);
            *self.balances.entry((e.npub, e.path)).or_default() += e.sats;
            let after = self.balance(&e.npub);
            next_positive_since(
                &mut self.positive_since,
                &e.npub,
                before,
                after,
                e.created_ms,
            );
            self.push_recent_entry(e);
        }
    }

    /// Append a ledger entry to the bounded in-memory ring without mutating `balances`
    /// (used by startup reload when `balances` was already loaded from `account_balances`).
    pub fn push_recent_entry(&mut self, e: LedgerEntry) {
        self.ledger_entries.push_back(e);
        if self.ledger_entries.len() > MAX_IN_MEMORY_LEDGER_ENTRIES {
            self.ledger_entries.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hubledger::scoring::DEFAULT_ALPHA_FP;

    fn entry(npub: Key32, path: Path, kind: EntryKind, sats: i64) -> LedgerEntry {
        LedgerEntry {
            npub,
            path,
            kind,
            sats,
            block_hash: None,
            snapshot_seq: None,
            txid: None,
            created_ms: 0,
            period_day: None,
        }
    }

    /// Each path has its own ledger and snapshot sequence.
    #[test]
    fn paths_keep_their_own_ledgers() {
        let mut st = HubState::new(ScoreLedger::new(DEFAULT_ALPHA_FP, 32));
        let m = Key32([1; 32]);
        st.path_mut(Path::Upstream).ledger.credit(m, 5);
        st.path_mut(Path::Upstream).next_snapshot_seq = 7;
        assert_eq!(
            st.upstream.ledger.stored(&m),
            st.path(Path::Upstream).ledger.stored(&m)
        );
        assert!(st.upstream.ledger.stored(&m) > 0);
        assert_eq!(st.federation.ledger.stored(&m), 0);
        assert_eq!(st.federation.ledger.total_stored, 0);
        assert_eq!(
            (
                st.path(Path::Federation).newest_seq(),
                st.upstream.newest_seq()
            ),
            (0, 6)
        );
        assert_eq!(st.federation.ledger.alpha_fp, st.upstream.ledger.alpha_fp);
    }

    /// A miner's balance is the sum of its paths' parts (TDR 06 §5.1): a
    /// payout that clears each part leaves nothing, and nothing is counted
    /// twice.
    #[test]
    fn balances_add_across_paths() {
        let mut st = HubState::new(ScoreLedger::new(DEFAULT_ALPHA_FP, 32));
        let m = Key32([1; 32]);
        st.push_entries([
            entry(m, Path::Federation, EntryKind::Credit, 1_000),
            entry(m, Path::Federation, EntryKind::HubFee, -10),
            entry(m, Path::Upstream, EntryKind::Credit, 500),
            entry(Key32([2; 32]), Path::Upstream, EntryKind::Credit, 7),
        ]);
        assert_eq!(st.path_balance(&m, Path::Federation), 990);
        assert_eq!(st.path_balance(&m, Path::Upstream), 500);
        assert_eq!(st.balance(&m), 1_490);
        st.push_entries([
            entry(m, Path::Federation, EntryKind::Payout, -990),
            entry(m, Path::Upstream, EntryKind::Payout, -500),
        ]);
        assert_eq!(st.balance(&m), 0);
        assert_eq!(st.path_balance(&m, Path::Upstream), 0);
        assert_eq!(st.balance(&Key32([2; 32])), 7);
    }

    /// In-memory `ledger_entries` stays bounded while `balances` remains exact across all
    /// pushed entries.
    #[test]
    fn in_memory_ledger_entries_are_bounded_while_balances_stay_exact() {
        let mut st = HubState::new(ScoreLedger::new(DEFAULT_ALPHA_FP, 32));
        let m = Key32([9; 32]);
        let total = MAX_IN_MEMORY_LEDGER_ENTRIES + 250;
        st.push_entries((0..total).map(|i| {
            let mut e = entry(m, Path::Federation, EntryKind::Credit, 3);
            e.created_ms = i as u64;
            e
        }));
        assert_eq!(st.ledger_entries.len(), MAX_IN_MEMORY_LEDGER_ENTRIES);
        assert_eq!(st.ledger_entries.front().unwrap().created_ms, 250);
        assert_eq!(
            st.ledger_entries.back().unwrap().created_ms,
            (total - 1) as u64
        );
        assert_eq!(st.balance(&m), (total as i64) * 3);
    }
}
