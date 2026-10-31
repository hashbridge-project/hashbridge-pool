//! The hub's in-memory state, mirroring the Reference schemas' hub tables. The
//! SQLite store (`store.rs`) is the durable copy and rebuilds this at startup.
//! `shares` and `receipts` grow at the share rate, so they live only in the store;
//! `snapshots` here is a cache of the live job sets' snapshots.

use hubledger::nostr::Event;
use hubledger::scoring::ScoreLedger;
use hubledger::types::{LedgerLeaf, Receipt, Rescale, SnapshotHeader};
use hubledger::util::{hex_vec, Key32};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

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
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BindingState {
    pub active: Option<Binding>,
    pub pending: Option<Binding>,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredReceipt {
    pub seq: u64,
    pub receipt: Receipt,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub npub: Key32,
    pub kind: EntryKind,
    pub sats: i64,
    pub block_hash: Option<Key32>,
    pub snapshot_seq: Option<u32>,
    pub txid: Option<Key32>,
    pub created_ms: u64,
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

/// A block the hub found while running standalone (no sidecar), awaiting maturity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StandaloneBlock {
    pub block_hash: Key32,
    pub height: u32,
    pub value: u64,
    pub snapshot_seq: u32,
    pub paid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubState {
    pub ledger: ScoreLedger,
    pub next_snapshot_seq: u32,
    /// Snapshots of the live job sets; older ones are read from the store.
    pub snapshots: BTreeMap<u32, StoredSnapshot>,
    pub next_receipt_seq: u64,
    pub miners: BTreeMap<Key32, MinerRow>,
    pub bindings: BTreeMap<Key32, BindingState>,
    pub aliases: BTreeMap<String, Key32>,
    pub workers: BTreeMap<String, WorkerStats>,
    pub rescales: Vec<Rescale>,
    pub hub_shares: Vec<HubShareRow>,
    pub window_payouts: Vec<WindowPayoutRow>,
    /// Append-only; add through [`HubState::push_entries`] so `balances` follows.
    pub ledger_entries: Vec<LedgerEntry>,
    /// Sum of `ledger_entries` per account, kept in step with it.
    #[serde(skip)]
    pub balances: std::collections::HashMap<Key32, i64>,
    pub distributions: Vec<Distribution>,
    pub standalone_blocks: Vec<StandaloneBlock>,
    /// Latest committed payout script per miner (from the leaf of the last paid snapshot).
    pub pay_scripts: BTreeMap<Key32, ScriptHex>,
    pub last_distribution_ms: u64,
    pub next_template_id: u64,
}

impl HubState {
    pub fn new(ledger: ScoreLedger) -> Self {
        Self {
            ledger,
            next_snapshot_seq: 1,
            snapshots: BTreeMap::new(),
            next_receipt_seq: 1,
            miners: BTreeMap::new(),
            bindings: BTreeMap::new(),
            aliases: BTreeMap::new(),
            workers: BTreeMap::new(),
            rescales: Vec::new(),
            hub_shares: Vec::new(),
            window_payouts: Vec::new(),
            ledger_entries: Vec::new(),
            balances: Default::default(),
            distributions: Vec::new(),
            standalone_blocks: Vec::new(),
            pay_scripts: BTreeMap::new(),
            last_distribution_ms: 0,
            next_template_id: 1,
        }
    }

    pub fn balance(&self, npub: &Key32) -> i64 {
        self.balances.get(npub).copied().unwrap_or(0)
    }

    /// Append ledger entries and update the per-account balances.
    pub fn push_entries(&mut self, entries: impl IntoIterator<Item = LedgerEntry>) {
        for e in entries {
            *self.balances.entry(e.npub).or_default() += e.sats;
            self.ledger_entries.push(e);
        }
    }
}
